/*
 * mali_mt6878.c - QEMU Option C device model skeleton for the MediaTek
 * MT6878 Mali-G615 MC2 GPU (Kbase-NG emulation bench).
 *
 * This is the C2 MMIO/register skeleton: it maps the 4.5 MiB Mali register
 * window at the target address (default 0x13000000), seeds the configuration
 * registers from the attempt-9 hardware oracle, tracks power/reset state,
 * exposes five IRQ lines, and emits JSONL MMIO traces for the P2/P5 parity
 * gates.  GPU MMU/DMA/firmware modelling is layered on in C3/C4.
 */
#include "qemu/osdep.h"
#include "hw/sysbus.h"
#include "hw/qdev-properties.h"
#include "qemu/log.h"
#include "qemu/timer.h"
#include "qemu/bswap.h"
#include "qapi/error.h"
#include "hw/misc/mali_mt6878.h"

#define MALI_MT6878_NUM_IRQS 5
#define MALI_MT6878_MAX_REGS 0x480000u

struct MaliMt6878State {
    SysBusDevice parent_obj;

    MemoryRegion mmio;
    qemu_irq irq[MALI_MT6878_NUM_IRQS];
    uint8_t *regs;
    uint32_t reg_size;
    uint32_t base_addr;
    char *tracefile;
    FILE *trace_fp;
    uint64_t trace_seq;
    uint32_t power_state;
    uint32_t last_write_off;
    uint32_t last_write_val;
    bool trace_unknown_only;
};

static void mali_reg32_set(MaliMt6878State *s, uint32_t off, uint32_t val)
{
    uint32_t v = cpu_to_le32(val);
    if (off + 4 > s->reg_size) {
        return;
    }
    memcpy(s->regs + off, &v, 4);
}

/* Register model table for the C2 static oracle values.  Every register here
 * is taken from the target DDK r44p1 register map and/or the attempt-9
 * on-device oracle capture.  C3 extends this table with control/MMU/CSF regs. */
static const struct {
    uint32_t off;
    uint32_t val;
    const char *name;
} mali_static_regs[] = {
    { 0x000, 0xb8a31030u, "GPU_ID" },
    { 0x004, 0x07120306u, "L2_FEATURES" },
    { 0x008, 0x00000004u, "CORE_FEATURES" },
    { 0x00c, 0x00000809u, "TILER_FEATURES" },
    { 0x010, 0x00000101u, "MEM_FEATURES" },
    { 0x014, 0x00002830u, "MMUF" },
    { 0x018, 0x000000ffu, "AS_PRESENT" },
    { 0x060, 0x0000000bu, "GPU_FEATURES_LO" },
    { 0x064, 0x00000000u, "GPU_FEATURES_HI" },
    { 0x0a0, 0x00000800u, "THREAD_MAX_THREADS" },
    { 0x0a4, 0x00000400u, "THREAD_MAX_WORKGROUP_SIZE" },
    { 0x0a8, 0x00000400u, "THREAD_MAX_BARRIER_SIZE" },
    { 0x0ac, 0x04010000u, "THREAD_FEATURES" },
    { 0x0b0, 0xc7fe001eu, "TEXTURE_FEATURES_0" },
    { 0x0b4, 0x00000000u, "TEXTURE_FEATURES_1" },
    { 0x0b8, 0x00000000u, "TEXTURE_FEATURES_2" },
    { 0x0bc, 0x00000000u, "TEXTURE_FEATURES_3" },
    { 0x100, 0x00000005u, "SHADER_PRESENT_LO" },
    { 0x104, 0x00000000u, "SHADER_PRESENT_HI" },
    { 0x110, 0x00000001u, "TILER_PRESENT_LO" },
    { 0x114, 0x00000000u, "TILER_PRESENT_HI" },
    { 0x120, 0x00000001u, "L2_PRESENT_LO" },
    { 0x124, 0x00000000u, "L2_PRESENT_HI" },
    { 0x300, 0x0000001fu, "COHERENCY_FEATURES" },
    { 0x310, 0x00000000u, "THREAD_TLS_ALLOC" },
    { 0xe00, 0x00000005u, "STACK_PRESENT_LO" },
    { 0xe04, 0x00000000u, "STACK_PRESENT_HI" },
};

static bool mali_addr_known(const MaliMt6878State *s, uint32_t off, unsigned size)
{
    unsigned i;
    if (size == 4) {
        for (i = 0; i < ARRAY_SIZE(mali_static_regs); i++) {
            if (mali_static_regs[i].off == off) {
                return true;
            }
        }
    }
    return false;
}

static const char *mali_addr_name(const MaliMt6878State *s, uint32_t off)
{
    unsigned i;
    for (i = 0; i < ARRAY_SIZE(mali_static_regs); i++) {
        if (mali_static_regs[i].off == off) {
            return mali_static_regs[i].name;
        }
    }
    return "unmodeled";
}

static void mali_trace(MaliMt6878State *s, const char *op, uint32_t off,
                       unsigned size, uint64_t val)
{
    if (!s->trace_fp) {
        return;
    }
    fprintf(s->trace_fp,
            "{\"seq\":%" PRIu64 ",\"t\":%" PRId64 ",\"op\":\"%s\","
            "\"off\":\"0x%06x\",\"size\":%u,\"val\":\"0x%" PRIx64 "\","
            "\"name\":\"%s\",\"known\":%s,\"power\":%u}\n",
            s->trace_seq++,
            qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL),
            op, off, size, val,
            mali_addr_name(s, off),
            mali_addr_known(s, off, size) ? "true" : "false",
            s->power_state);
    fflush(s->trace_fp);
}

static uint64_t mali_mt6878_read(void *opaque, hwaddr addr, unsigned size)
{
    MaliMt6878State *s = opaque;
    uint64_t val = 0;
    unsigned i;

    if (addr + size > s->reg_size) {
        mali_trace(s, "R", (uint32_t)addr, size, 0);
        return 0;
    }
    for (i = 0; i < size; i++) {
        val |= (uint64_t)s->regs[addr + i] << (8 * i);
    }
    mali_trace(s, "R", (uint32_t)addr, size, val);
    return val;
}

static void mali_mt6878_write(void *opaque, hwaddr addr, uint64_t val,
                              unsigned size)
{
    MaliMt6878State *s = opaque;
    unsigned i;

    mali_trace(s, "W", (uint32_t)addr, size, val);
    if (addr + size > s->reg_size) {
        return;
    }
    for (i = 0; i < size; i++) {
        s->regs[addr + i] = (uint8_t)(val >> (8 * i));
    }
    s->last_write_off = (uint32_t)addr;
    s->last_write_val = (uint32_t)val;
    if (addr == 0x0 && size == 4) {
        /* C3 hooks power/reset/reset-ack here. */
        s->power_state = (uint32_t)val;
    }
}

static const MemoryRegionOps mali_mt6878_ops = {
    .read = mali_mt6878_read,
    .write = mali_mt6878_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = {
        .min_access_size = 1,
        .max_access_size = 8,
        .unaligned = false,
    },
    .impl = {
        .min_access_size = 4,
        .max_access_size = 4,
    },
};

static void mali_mt6878_reset(DeviceState *dev)
{
    MaliMt6878State *s = MALI_MT6878(dev);
    unsigned i;

    memset(s->regs, 0, s->reg_size);
    for (i = 0; i < ARRAY_SIZE(mali_static_regs); i++) {
        mali_reg32_set(s, mali_static_regs[i].off, mali_static_regs[i].val);
    }
    s->power_state = 0;
    s->last_write_off = 0;
    s->last_write_val = 0;
}

static void mali_mt6878_realize(DeviceState *dev, Error **errp)
{
    MaliMt6878State *s = MALI_MT6878(dev);
    SysBusDevice *sbd = SYS_BUS_DEVICE(dev);

    if (s->reg_size == 0) {
        s->reg_size = MALI_MT6878_MAX_REGS;
    }
    s->regs = g_malloc0(s->reg_size);
    if (s->tracefile && *s->tracefile) {
        s->trace_fp = fopen(s->tracefile, "w");
        if (!s->trace_fp) {
            error_setg_errno(errp, errno, "cannot open tracefile %s",
                             s->tracefile);
            return;
        }
        setvbuf(s->trace_fp, NULL, _IONBF, 0);
    }
    memory_region_init_io(&s->mmio, OBJECT(s), &mali_mt6878_ops, s,
                          "mali-mt6878", s->reg_size);
    sysbus_init_mmio(sbd, &s->mmio);
    for (int i = 0; i < MALI_MT6878_NUM_IRQS; i++) {
        sysbus_init_irq(sbd, &s->irq[i]);
    }
    mali_mt6878_reset(dev);
}

static void mali_mt6878_finalize(Object *obj)
{
    MaliMt6878State *s = MALI_MT6878(obj);

    if (s->trace_fp) {
        fclose(s->trace_fp);
        s->trace_fp = NULL;
    }
    g_free(s->regs);
    s->regs = NULL;
}

static Property mali_mt6878_properties[] = {
    DEFINE_PROP_UINT32("base-addr", MaliMt6878State, base_addr, 0x13000000),
    DEFINE_PROP_UINT32("reg-size", MaliMt6878State, reg_size, MALI_MT6878_MAX_REGS),
    DEFINE_PROP_STRING("tracefile", MaliMt6878State, tracefile),
};

static void mali_mt6878_class_init(ObjectClass *oc, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(oc);

    dc->realize = mali_mt6878_realize;
    dc->reset = mali_mt6878_reset;
    dc->desc = "MediaTek MT6878 Mali-G615 MC2 (Kbase-NG Option C model)";
    device_class_set_props(dc, mali_mt6878_properties);
}

static const TypeInfo mali_mt6878_info = {
    .name = TYPE_MALI_MT6878,
    .parent = TYPE_SYS_BUS_DEVICE,
    .instance_size = sizeof(MaliMt6878State),
    .instance_finalize = mali_mt6878_finalize,
    .class_init = mali_mt6878_class_init,
};

static void mali_mt6878_register_types(void)
{
    type_register_static(&mali_mt6878_info);
}

type_init(mali_mt6878_register_types)
