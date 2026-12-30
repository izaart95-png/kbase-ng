/*
 * mali_mt6878.c - QEMU Option C device model for MediaTek MT6878 Mali-G615 MC2
 * (Kbase-NG emulation bench).
 *
 * C3 model:
 *  - static configuration registers from the attempt-9 hardware oracle;
 *  - GPU/JOB/MMU IRQ status/mask/clear semantics with 5 level IRQ lines;
 *  - AS0..AS7 configuration registers (TRANSTAB/MEMATTR/LOCKADDR/TRANSCFG/
 *    COMMAND/FAULTSTATUS/FAULTADDRESS/FAULTEXTRA/STATUS);
 *  - AArch64 4-level/4KB/512-entry page-table walker over guest RAM;
 *  - DMA read/write engine restricted to allow-listed, non-guard frames,
 *    with 0xA5 canary guard-page verification before/after every access;
 *  - JSONL DMA/walk/fault trace (MALI_DMA_TRACE_FILE);
 *  - emulator-only test control window at offset 0x440000 (MALI_C3_CTRL),
 *    never part of the Mali register map and excluded from parity coverage.
 *
 * Register/entry encodings follow DDK r44p1 mali_kbase_mmu_mode_aarch64.c,
 * mali_kbase_gpu_regmap.h, gpu_backend_mali_kbase_gpu_regmap_csf.h and
 * specs/phase3-mmu.md.  The AArch64 walk geometry constants are the same ones
 * used by framework/kbase_ng_sim/mmu.py (4 levels x 9 bits + 12 = 48-bit VA).
 */
#include "qemu/osdep.h"
#include "hw/sysbus.h"
#include "hw/irq.h"
#include "hw/qdev-properties.h"
#include "qemu/log.h"
#include "qemu/timer.h"
#include "qemu/bswap.h"
#include "qapi/error.h"
#include "exec/address-spaces.h"
#include "exec/memory.h"
#include "exec/memattrs.h"
#include "hw/misc/mali_mt6878.h"

#define MALI_MT6878_NUM_IRQS 5
#define MALI_MT6878_MAX_REGS 0x480000u

/* GPU_CONTROL / JOB / MMU register offsets (r44p1 regmap). */
#define REG_GPU_IRQ_RAWSTAT        0x020
#define REG_GPU_IRQ_CLEAR          0x024
#define REG_GPU_IRQ_MASK           0x028
#define REG_GPU_IRQ_STATUS         0x02C
#define REG_GPU_COMMAND            0x030
#define REG_GPU_STATUS             0x034
#define REG_GPU_FAULTSTATUS        0x03C
#define REG_GPU_FAULTADDRESS_LO    0x040
#define REG_GPU_FAULTADDRESS_HI    0x044
#define REG_L2_CONFIG              0x048
#define REG_MCU_CONTROL            0x700
#define REG_MCU_STATUS             0x704
#define REG_CSF_CONFIG             0xF00
#define REG_L2_MMU_CONFIG          0xF0C

#define REG_JOB_IRQ_RAWSTAT        0x1000
#define REG_JOB_IRQ_CLEAR          0x1004
#define REG_JOB_IRQ_MASK           0x1008
#define REG_JOB_IRQ_STATUS         0x100C

#define REG_MMU_IRQ_RAWSTAT        0x2000
#define REG_MMU_IRQ_CLEAR          0x2004
#define REG_MMU_IRQ_MASK           0x2008
#define REG_MMU_IRQ_STATUS         0x200C
#define REG_MMU_AS0                0x2400
#define REG_MMU_AS(n, r)           (REG_MMU_AS0 + ((n) << 6) + (r))

#define AS_TRANSTAB_LO             0x00
#define AS_TRANSTAB_HI             0x04
#define AS_MEMATTR_LO              0x08
#define AS_MEMATTR_HI              0x0C
#define AS_LOCKADDR_LO             0x10
#define AS_LOCKADDR_HI             0x14
#define AS_COMMAND                 0x18
#define AS_FAULTSTATUS             0x1C
#define AS_FAULTADDRESS_LO         0x20
#define AS_FAULTADDRESS_HI         0x24
#define AS_STATUS                  0x28
#define AS_TRANSCFG_LO             0x30
#define AS_TRANSCFG_HI             0x34
#define AS_FAULTEXTRA_LO           0x38
#define AS_FAULTEXTRA_HI           0x3C

#define AS_CMD_NOP                 0x00
#define AS_CMD_UPDATE              0x01
#define AS_CMD_LOCK                0x02
#define AS_CMD_UNLOCK              0x03
#define AS_CMD_FLUSH_PT            0x04
#define AS_CMD_FLUSH_MEM           0x05

#define AS_TRANSCFG_ADRMODE_UNMAPPED    1
#define AS_TRANSCFG_ADRMODE_AARCH64_4K  6
#define AS_TRANSCFG_ADRMODE_MASK        0xFULL

#define AS_STATUS_AS_ACTIVE        0x01

#define MCU_STATUS_HALTED          0x02

/* C4 MCU/GLB/doorbell contract (r44p1) */
#define MCU_CNTRL_ENABLE           (1u << 0)
#define MCU_CNTRL_AUTO             (1u << 1)
#define MCU_CNTRL_DISABLE          0u
#define MCU_CNTRL_DOORBELL_DISABLE (1u << 31)
#define MCU_STATUS_DISABLED        0u
#define MCU_STATUS_RUNNING         1u
#define JOB_IRQ_GLOBAL_IF          (1u << 31)

#define C4_SHARED_VA               0x04000000ULL
#define C4_GLB_VERSION             0x00u
#define C4_GLB_FEATURES            0x04u
#define C4_GLB_INPUT_VA            0x08u
#define C4_GLB_OUTPUT_VA           0x0Cu
#define C4_GLB_GROUP_NUM           0x10u
#define C4_GLB_GROUP_STRIDE        0x14u
#define C4_GLB_PRFCNT_SIZE         0x18u
#define C4_GLB_INSTR_FEATURES      0x1Cu
#define C4_GLB_REQ                 0x00u
#define C4_GLB_ACK_IRQ_MASK        0x04u
#define C4_GLB_DB_REQ              0x08u
#define C4_GLB_ACK                 0x00u
#define C4_GLB_DB_ACK              0x08u

#define C4_DEFAULT_GLB_VERSION     0x03020000u /* 3.2.0 */
#define C4_DEFAULT_GROUP_NUM       8u
#define C4_DEFAULT_GROUP_STRIDE    0xa0u
#define C4_DEFAULT_PRFCNT_SIZE     0u
#define C4_DEFAULT_INSTR_FEATURES  0x71u
#define C4_DEFAULT_INPUT_VA        0x04002000u
#define C4_DEFAULT_OUTPUT_VA       0x04006000u

#define C4_DOORBELL_BASE           0x0080000u
#define C4_DOORBELL_PAGE_SIZE      0x10000u
#define C4_NUM_DOORBELLS           24u

/* AArch64 MMU contract (mali_kbase_mmu_mode_aarch64.c / phase3-mmu.md). */
#define PAGE_SHIFT                 12
#define PAGE_SIZE                  (1ULL << PAGE_SHIFT)
#define PAGE_OFFSET_MASK           (PAGE_SIZE - 1)
#define NUM_AS                     8
#define NUM_MMU_LEVELS             4
#define MMU_ENTRIES                512
#define HUGE_PAGE_SIZE             (2ULL * 1024 * 1024)
#define VA_LIMIT                   (1ULL << 48)
#define PA_LIMIT                   (1ULL << 48)
#define PA_MASK48                  0x0000FFFFFFFFF000ULL

#define ENTRY_TYPE_MASK            3ULL
#define ENTRY_IS_ATE_L3            3ULL
#define ENTRY_IS_ATE_L02           1ULL
#define ENTRY_IS_INVAL             2ULL
#define ENTRY_IS_PTE               3ULL
#define ENTRY_ACCESS_BIT           (1ULL << 10)
#define ENTRY_TYPE_L3              3
#define ENTRY_TYPE_L02             1
#define VALID_ENTRY_MASK           (0xFULL << 55)
#define AS_TRANSTAB_BASE_MASK      ((1ULL << 40) - (1ULL << 4))

/* Allow-list entry kinds (exactly one per registered range). */
#define ALLOW_F_DATA               0u
#define ALLOW_F_GUARD              1u
#define ALLOW_F_TABLE              2u

#define MALI_MAX_ALLOW             64
#define MALI_STAGE_WORDS           16
#define MALI_STAGE_BYTES           (MALI_STAGE_WORDS * 4)
#define MALI_CANARY_BYTE           0xA5

/* Emulator-only test control window (NOT a Mali register). */
#define MALI_C3_CTRL_OFF           0x440000u
#define MALI_C3_CTRL_SIZE          0x1000u
#define MALI_C3_MAGIC              0x4333474Du /* "MG3C" */
#define MALI_C3_VERSION            0x00030001u

/* C3 control offsets. */
#define C3_CTRL_MAGIC              0x00
#define C3_CTRL_VERSION            0x04
#define C3_CTRL_CMD                0x08
#define C3_CTRL_STATUS             0x0C
#define C3_CTRL_FAULT_COUNT        0x10
#define C3_CTRL_DMA_COUNT          0x14
#define C3_CTRL_DMA_REJECT_COUNT   0x18
#define C3_CTRL_CANARY_CHECK_COUNT 0x1C
#define C3_CTRL_TABLE_READ_COUNT   0x20
#define C3_CTRL_AS_SELECT          0x24
#define C3_CTRL_VA_LO              0x28
#define C3_CTRL_VA_HI              0x2C
#define C3_CTRL_RESULT_PA_LO       0x30
#define C3_CTRL_RESULT_PA_HI       0x34
#define C3_CTRL_DMA_OP             0x38
#define C3_CTRL_DMA_LEN            0x3C
#define C3_CTRL_TARGET_PA_LO       0x40
#define C3_CTRL_TARGET_PA_HI       0x44
#define C3_CTRL_ALLOW_PA_LO        0x48
#define C3_CTRL_ALLOW_PA_HI        0x4C
#define C3_CTRL_ALLOW_PAGES        0x50
#define C3_CTRL_ALLOW_FLAGS        0x54
#define C3_CTRL_ALLOW_COUNT        0x58
#define C3_CTRL_LAST_FAULT_AS      0x5C
#define C3_CTRL_LAST_FAULT_CODE    0x60
#define C3_CTRL_LAST_WALK_LEVEL    0x64
/* C4 control offsets (append-only after C3 block). */
#define C4_CTRL_CAPS               0x68
#define C4_CTRL_MCU_STATE          0x6C
#define C4_CTRL_FAULT_MASK         0x70
#define C4_CTRL_GLB_VERSION        0x74
#define C4_CTRL_GROUP_NUM          0x78
#define C4_CTRL_GLB_INPUT_VA       0x7C
#define C4_CTRL_GLB_OUTPUT_VA      0x80
#define C4_CTRL_BOOT_COUNT         0x84
#define C4_CTRL_DOORBELL_COUNT     0x88
#define C4_CTRL_GLOBAL_ACK_COUNT   0x8C
#define C4_CTRL_POWER_STATE        0x90
#define C4_CTRL_POWER_ON_COUNT     0x94
#define C4_CTRL_POWER_OFF_COUNT    0x98
#define C4_CTRL_POWER_BAD_COUNT    0x9C
#define C4_CTRL_BOOT_EVENT_COUNT   0xA0
#define C4_CTRL_LAST_GLB_VERSION   0xA4
#define C4_CTRL_RESET_DEFAULTS     0xA8
#define C4_CTRL_CAPS_VALUE         0x0000000Fu
#define C3_CTRL_STAGE_BASE         0x100
#define C3_CTRL_STAGE(i)           (C3_CTRL_STAGE_BASE + ((i) << 2))

/* C3 command bits. */
#define C3_CMD_CLEAR_STATS         (1u << 0)
#define C3_CMD_TRANSLATE           (1u << 1)
#define C3_CMD_DMA                 (1u << 2)
#define C3_CMD_CHECK_CANARIES      (1u << 3)
#define C3_CMD_ALLOW_ADD           (1u << 4)
#define C3_CMD_ALLOW_CLEAR         (1u << 5)
#define C3_CMD_STRAY_WRITE_ATTEMPT (1u << 6)
#define C3_CMD_CANARY_CORRUPT      (1u << 7)
/* C4 command bits (same CMD register). */
#define C3_CMD_POWER_ON            (1u << 8)
#define C3_CMD_POWER_OFF           (1u << 9)

/* C4 fault-injection mask bits. */
#define C4_FAULT_NO_BOOT_EVENT     (1u << 0)
#define C4_FAULT_STALL_DISABLE     (1u << 1)
#define C4_FAULT_DOORBELL_NO_ACK   (1u << 2)

#define C3_DMA_OP_READ             1u
#define C3_DMA_OP_WRITE            2u

enum {
    C3_OK = 0,
    C3_FAULT_TRANSLATION = 1,
    C3_FAULT_PERMISSION = 2,
    C3_FAULT_ACCESS_FLAG = 3,
    C3_FAULT_ADDRESS_SIZE = 4,
    C3_FAULT_TABLE_UNLISTED = 5,
    C3_FAULT_TABLE_KIND = 6,
    C3_FAULT_ATE_UNLISTED = 7,
    C3_FAULT_ATE_KIND = 8,
    C3_FAULT_GUARD = 9,
    C3_FAULT_HUGE_ALIGN = 10,
    C3_FAULT_UNSUP_LEVEL = 11,
    C3_FAULT_CANARY = 12,
    C3_FAULT_TRANSTAB = 13,
    C3_FAULT_AS_UNMAPPED = 14,
    C3_FAULT_BUS = 15,
    C3_ERR_INVALID_ARG = 0x100,
    C3_ERR_ALLOW_FULL = 0x101,
    C3_ERR_ALLOW_OVERLAP = 0x102,
    C3_ERR_ALLOW_BAD = 0x103,
    C3_ERR_DIRECT_WRITE = 0x104,
    C3_ERR_POWER_UNPAIRED = 0x105,
};

typedef struct MaliAllowEntry {
    uint64_t pa;
    uint32_t pages;
    uint32_t flags;
} MaliAllowEntry;

typedef struct MaliAsState {
    uint64_t transtab;
    uint64_t transcfg;
    uint64_t memattr;
    uint64_t lockaddr;
    uint32_t faultstatus;
    uint64_t faultaddress;
    uint64_t faultextra;
    uint32_t status;
    bool configured;
} MaliAsState;

struct MaliMt6878State {
    SysBusDevice parent_obj;

    MemoryRegion mmio;
    qemu_irq irq[MALI_MT6878_NUM_IRQS];
    int irq_level[MALI_MT6878_NUM_IRQS];

    uint8_t *regs;
    uint32_t reg_size;
    uint32_t base_addr;

    char *tracefile;
    FILE *trace_fp;
    uint64_t trace_seq;

    char *dmatracefile;
    FILE *dma_fp;
    uint64_t dma_seq;

    uint32_t power_state;
    uint32_t last_write_off;
    uint32_t last_write_val;
    bool trace_unknown_only;

    /* GPU / JOB / MMU IRQ registers. */
    uint32_t gpu_irq_raw;
    uint32_t gpu_irq_mask;
    uint32_t job_irq_raw;
    uint32_t job_irq_mask;
    uint32_t mmu_irq_raw;
    uint32_t mmu_irq_mask;

    uint32_t gpu_faultstatus;
    uint64_t gpu_faultaddress;
    uint32_t l2_config;
    uint32_t l2_mmu_config;
    uint32_t mcu_control;
    uint32_t csf_config;
    uint32_t gpu_cycle_active;
    uint32_t gpu_protected;

    MaliAsState as[NUM_AS];

    /* C3 allow-list and containment state. */
    MaliAllowEntry allow[MALI_MAX_ALLOW];
    uint32_t allow_count;

    uint32_t c3_status;
    uint32_t c3_as_select;
    uint64_t c3_va;
    uint64_t c3_result_pa;
    uint32_t c3_dma_op;
    uint32_t c3_dma_len;
    uint32_t c3_target_pa_lo;
    uint32_t c3_target_pa_hi;
    uint32_t c3_allow_pa_lo;
    uint32_t c3_allow_pa_hi;
    uint32_t c3_allow_pages;
    uint32_t c3_allow_flags;
    uint32_t c3_stage[MALI_STAGE_WORDS];

    uint64_t fault_count;
    uint64_t dma_count;
    uint64_t dma_reject_count;
    uint64_t canary_check_count;
    uint64_t table_read_count;
    uint32_t last_fault_as;
    uint32_t last_fault_code;
    uint32_t last_walk_level;

    /* C4 MCU boot / GLB / doorbell / rail state. */
    uint32_t mcu_status;
    bool mcu_booted;
    bool mcu_doorbell_disabled;
    uint32_t c4_fault_mask;
    uint32_t c4_glb_version;
    uint32_t c4_group_num;
    uint32_t c4_input_va;
    uint32_t c4_output_va;
    uint64_t c4_boot_count;
    uint64_t c4_boot_event_count;
    uint64_t c4_doorbell_count;
    uint64_t c4_global_ack_count;
    uint64_t c4_power_on_count;
    uint64_t c4_power_off_count;
    uint64_t c4_power_bad_count;
    uint32_t c4_last_glb_version;
};

static void mali_reg32_set(MaliMt6878State *s, uint32_t off, uint32_t val)
{
    uint32_t v = cpu_to_le32(val);

    if (off + 4 > s->reg_size) {
        return;
    }
    memcpy(s->regs + off, &v, 4);
}

static uint32_t mali_reg32_get(const MaliMt6878State *s, uint32_t off)
{
    uint32_t v = 0;

    if (off + 4 > s->reg_size) {
        return 0;
    }
    memcpy(&v, s->regs + off, 4);
    return le32_to_cpu(v);
}

/* Static configuration registers: attempt-9 hardware oracle values. */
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

/* Dynamic registers modelled by C3. */
static const struct {
    uint32_t off;
    const char *name;
} mali_dyn_regs[] = {
    { REG_GPU_IRQ_RAWSTAT, "GPU_IRQ_RAWSTAT" },
    { REG_GPU_IRQ_CLEAR, "GPU_IRQ_CLEAR" },
    { REG_GPU_IRQ_MASK, "GPU_IRQ_MASK" },
    { REG_GPU_IRQ_STATUS, "GPU_IRQ_STATUS" },
    { REG_GPU_COMMAND, "GPU_COMMAND" },
    { REG_GPU_STATUS, "GPU_STATUS" },
    { REG_GPU_FAULTSTATUS, "GPU_FAULTSTATUS" },
    { REG_GPU_FAULTADDRESS_LO, "GPU_FAULTADDRESS_LO" },
    { REG_GPU_FAULTADDRESS_HI, "GPU_FAULTADDRESS_HI" },
    { REG_L2_CONFIG, "L2_CONFIG" },
    { REG_MCU_CONTROL, "MCU_CONTROL" },
    { REG_MCU_STATUS, "MCU_STATUS" },
    { REG_CSF_CONFIG, "CSF_CONFIG" },
    { REG_L2_MMU_CONFIG, "L2_MMU_CONFIG" },
    { REG_JOB_IRQ_RAWSTAT, "JOB_IRQ_RAWSTAT" },
    { REG_JOB_IRQ_CLEAR, "JOB_IRQ_CLEAR" },
    { REG_JOB_IRQ_MASK, "JOB_IRQ_MASK" },
    { REG_JOB_IRQ_STATUS, "JOB_IRQ_STATUS" },
    { REG_MMU_IRQ_RAWSTAT, "MMU_IRQ_RAWSTAT" },
    { REG_MMU_IRQ_CLEAR, "MMU_IRQ_CLEAR" },
    { REG_MMU_IRQ_MASK, "MMU_IRQ_MASK" },
    { REG_MMU_IRQ_STATUS, "MMU_IRQ_STATUS" },
};

static const char *mali_as_reg_name(uint32_t r)
{
    switch (r) {
    case AS_TRANSTAB_LO: return "TRANSTAB_LO";
    case AS_TRANSTAB_HI: return "TRANSTAB_HI";
    case AS_MEMATTR_LO: return "MEMATTR_LO";
    case AS_MEMATTR_HI: return "MEMATTR_HI";
    case AS_LOCKADDR_LO: return "LOCKADDR_LO";
    case AS_LOCKADDR_HI: return "LOCKADDR_HI";
    case AS_COMMAND: return "COMMAND";
    case AS_FAULTSTATUS: return "FAULTSTATUS";
    case AS_FAULTADDRESS_LO: return "FAULTADDRESS_LO";
    case AS_FAULTADDRESS_HI: return "FAULTADDRESS_HI";
    case AS_STATUS: return "STATUS";
    case AS_TRANSCFG_LO: return "TRANSCFG_LO";
    case AS_TRANSCFG_HI: return "TRANSCFG_HI";
    case AS_FAULTEXTRA_LO: return "FAULTEXTRA_LO";
    case AS_FAULTEXTRA_HI: return "FAULTEXTRA_HI";
    default: return NULL;
    }
}

static bool mali_is_as_reg(uint32_t off, uint32_t *as_n, uint32_t *r)
{
    if (off < REG_MMU_AS0 || off >= REG_MMU_AS0 + NUM_AS * 0x40 || (off & 3)) {
        return false;
    }
    *as_n = (off - REG_MMU_AS0) / 0x40;
    *r = (off - REG_MMU_AS0) % 0x40;
    return *r <= 0x3C;
}

static int mali_doorbell_nr(uint32_t off)
{
    uint32_t d, n;

    if (off < C4_DOORBELL_BASE) {
        return -1;
    }
    d = off - C4_DOORBELL_BASE;
    if (d % C4_DOORBELL_PAGE_SIZE) {
        return -1;
    }
    n = d / C4_DOORBELL_PAGE_SIZE;
    if (n >= C4_NUM_DOORBELLS) {
        return -1;
    }
    return (int)n;
}

static bool mali_addr_known(uint32_t off, unsigned size)
{
    unsigned i;
    uint32_t as_n, r;

    if (size != 4) {
        return false;
    }
    for (i = 0; i < ARRAY_SIZE(mali_static_regs); i++) {
        if (mali_static_regs[i].off == off) {
            return true;
        }
    }
    for (i = 0; i < ARRAY_SIZE(mali_dyn_regs); i++) {
        if (mali_dyn_regs[i].off == off) {
            return true;
        }
    }
    if (mali_is_as_reg(off, &as_n, &r)) {
        return mali_as_reg_name(r) != NULL;
    }
    if (mali_doorbell_nr(off) >= 0) {
        return true;
    }
    if (off >= MALI_C3_CTRL_OFF && off < MALI_C3_CTRL_OFF + MALI_C3_CTRL_SIZE) {
        return true;
    }
    return false;
}

static const char *mali_addr_name(uint32_t off, char *buf, size_t buflen)
{
    unsigned i;
    uint32_t as_n, r;

    for (i = 0; i < ARRAY_SIZE(mali_static_regs); i++) {
        if (mali_static_regs[i].off == off) {
            return mali_static_regs[i].name;
        }
    }
    for (i = 0; i < ARRAY_SIZE(mali_dyn_regs); i++) {
        if (mali_dyn_regs[i].off == off) {
            return mali_dyn_regs[i].name;
        }
    }
    if (mali_is_as_reg(off, &as_n, &r)) {
        const char *rn = mali_as_reg_name(r);
        if (rn) {
            snprintf(buf, buflen, "AS%u_%s", as_n, rn);
            return buf;
        }
    }
    if (mali_doorbell_nr(off) >= 0) {
        snprintf(buf, buflen, "DOORBELL_%d", mali_doorbell_nr(off));
        return buf;
    }
    if (off >= MALI_C3_CTRL_OFF && off < MALI_C3_CTRL_OFF + MALI_C3_CTRL_SIZE) {
        snprintf(buf, buflen, "EMU_C3_CTRL_0x%03x",
                 off - MALI_C3_CTRL_OFF);
        return buf;
    }
    return "unmodeled";
}

static void mali_trace(MaliMt6878State *s, const char *op, uint32_t off,
                       unsigned size, uint64_t val)
{
    char namebuf[48];
    const char *name;

    if (!s->trace_fp) {
        return;
    }
    name = mali_addr_name(off, namebuf, sizeof(namebuf));
    fprintf(s->trace_fp,
            "{\"seq\":%" PRIu64 ",\"t\":%" PRId64 ",\"op\":\"%s\","
            "\"off\":\"0x%06x\",\"size\":%u,\"val\":\"0x%" PRIx64 "\","
            "\"name\":\"%s\",\"known\":%s,\"power\":%u}\n",
            s->trace_seq++,
            qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL),
            op, off, size, val,
            name,
            mali_addr_known(off, size) ? "true" : "false",
            s->power_state);
    fflush(s->trace_fp);
}

static void mali_dma_log(MaliMt6878State *s, const char *fmt, ...)
    G_GNUC_PRINTF(2, 3);

static void mali_dma_log(MaliMt6878State *s, const char *fmt, ...)
{
    va_list ap;

    if (!s->dma_fp) {
        return;
    }
    fprintf(s->dma_fp, "{\"seq\":%" PRIu64 ",\"t\":%" PRId64 ",",
            s->dma_seq++, qemu_clock_get_ns(QEMU_CLOCK_VIRTUAL));
    va_start(ap, fmt);
    vfprintf(s->dma_fp, fmt, ap);
    va_end(ap);
    fputs("}\n", s->dma_fp);
    fflush(s->dma_fp);
}

static const char *mali_c3_fault_name(uint32_t code)
{
    switch (code) {
    case C3_OK: return "ok";
    case C3_FAULT_TRANSLATION: return "translation";
    case C3_FAULT_PERMISSION: return "permission";
    case C3_FAULT_ACCESS_FLAG: return "access_flag";
    case C3_FAULT_ADDRESS_SIZE: return "address_size";
    case C3_FAULT_TABLE_UNLISTED: return "table_unlisted";
    case C3_FAULT_TABLE_KIND: return "table_kind";
    case C3_FAULT_ATE_UNLISTED: return "ate_unlisted";
    case C3_FAULT_ATE_KIND: return "ate_kind";
    case C3_FAULT_GUARD: return "guard";
    case C3_FAULT_HUGE_ALIGN: return "huge_align";
    case C3_FAULT_UNSUP_LEVEL: return "unsup_level";
    case C3_FAULT_CANARY: return "canary";
    case C3_FAULT_TRANSTAB: return "transtab";
    case C3_FAULT_AS_UNMAPPED: return "as_unmapped";
    case C3_FAULT_BUS: return "bus";
    case C3_ERR_INVALID_ARG: return "invalid_arg";
    case C3_ERR_ALLOW_FULL: return "allow_full";
    case C3_ERR_ALLOW_OVERLAP: return "allow_overlap";
    case C3_ERR_ALLOW_BAD: return "allow_bad";
    case C3_ERR_DIRECT_WRITE: return "direct_write";
    case C3_ERR_POWER_UNPAIRED: return "power_unpaired";
    default: return "unknown";
    }
}

static bool mali_is_fault_code(uint32_t code)
{
    return code >= C3_FAULT_TRANSLATION && code <= C3_FAULT_BUS;
}

static void mali_update_irq_line(MaliMt6878State *s, int idx, int level)
{
    if (s->irq_level[idx] != level) {
        s->irq_level[idx] = level;
        qemu_set_irq(s->irq[idx], level);
    }
}

static void mali_update_irqs(MaliMt6878State *s)
{
    mali_update_irq_line(s, 0, (s->job_irq_raw & s->job_irq_mask) != 0);
    mali_update_irq_line(s, 1, (s->mmu_irq_raw & s->mmu_irq_mask) != 0);
    mali_update_irq_line(s, 2, (s->gpu_irq_raw & s->gpu_irq_mask) != 0);
    mali_update_irq_line(s, 3, 0);
    mali_update_irq_line(s, 4, 0);
}

static int mali_allow_kind(const MaliMt6878State *s, uint64_t pa)
{
    uint32_t i;

    for (i = 0; i < s->allow_count; i++) {
        const MaliAllowEntry *e = &s->allow[i];
        uint64_t end = e->pa + ((uint64_t)e->pages << PAGE_SHIFT);

        if (pa >= e->pa && pa < end) {
            return (int)e->flags;
        }
    }
    return -1;
}

static uint32_t mali_allow_add(MaliMt6878State *s, uint64_t pa,
                               uint32_t pages, uint32_t flags)
{
    uint64_t size;
    uint32_t i;

    if (pages == 0 || (pa & PAGE_OFFSET_MASK) || pa >= PA_LIMIT) {
        return C3_ERR_ALLOW_BAD;
    }
    if (flags & ~(ALLOW_F_GUARD | ALLOW_F_TABLE)) {
        return C3_ERR_ALLOW_BAD;
    }
    if (flags == (ALLOW_F_GUARD | ALLOW_F_TABLE)) {
        return C3_ERR_ALLOW_BAD;
    }
    size = (uint64_t)pages << PAGE_SHIFT;
    if (size == 0 || size > PA_LIMIT - pa) {
        return C3_ERR_ALLOW_BAD;
    }
    if (s->allow_count >= MALI_MAX_ALLOW) {
        return C3_ERR_ALLOW_FULL;
    }
    for (i = 0; i < s->allow_count; i++) {
        const MaliAllowEntry *e = &s->allow[i];
        uint64_t eend = e->pa + ((uint64_t)e->pages << PAGE_SHIFT);

        if (pa < eend && e->pa < pa + size) {
            return C3_ERR_ALLOW_OVERLAP;
        }
    }
    s->allow[s->allow_count].pa = pa;
    s->allow[s->allow_count].pages = pages;
    s->allow[s->allow_count].flags = flags;
    s->allow_count++;
    mali_dma_log(s, "\"kind\":\"allow\",\"action\":\"add\","
                 "\"pa\":\"0x%" PRIx64 "\",\"pages\":%u,\"flags\":%u,"
                 "\"result\":\"ok\"", pa, pages, flags);
    return C3_OK;
}

static uint32_t mali_fault_status_value(uint32_t code, bool is_write)
{
    uint32_t exc_code;
    uint32_t low = 0;

    switch (code) {
    case C3_FAULT_PERMISSION:
        exc_code = 1;
        break;
    case C3_FAULT_ACCESS_FLAG:
        exc_code = 3;
        break;
    case C3_FAULT_ADDRESS_SIZE:
        exc_code = 4;
        break;
    case C3_FAULT_TABLE_UNLISTED:
    case C3_FAULT_TABLE_KIND:
    case C3_FAULT_TRANSTAB:
    case C3_FAULT_BUS:
        exc_code = 2; /* AS_FAULTSTATUS_EXCEPTION_CODE_TRANSTAB_BUS_FAULT */
        break;
    default:
        /* Translation fault type 0 literal 0xC0 (phase3-mmu.md 5.1) */
        exc_code = 0;
        low = 0xC0;
        break;
    }
    return (exc_code << 3) | low |
           ((is_write ? 3u : 2u) << 8) | (0x0001u << 16);
}

static void mali_c3_report_fault(MaliMt6878State *s, uint32_t as_nr,
                                 uint32_t code, uint64_t va, uint64_t extra,
                                 bool is_write)
{
    uint32_t fs = mali_fault_status_value(code, is_write);

    s->fault_count++;
    s->last_fault_code = code;
    s->last_fault_as = as_nr;
    if (as_nr < NUM_AS) {
        s->as[as_nr].faultstatus = fs;
        s->as[as_nr].faultaddress = va;
        s->as[as_nr].faultextra = extra;
        s->mmu_irq_raw |= (1u << as_nr);
        mali_update_irqs(s);
    }
    mali_dma_log(s, "\"kind\":\"fault\",\"as\":%u,\"code\":%u,"
                 "\"name\":\"%s\",\"va\":\"0x%" PRIx64 "\","
                 "\"extra\":\"0x%" PRIx64 "\",\"faultstatus\":\"0x%x\","
                 "\"access\":\"%s\",\"source\":\"0x0001\",\"irq\":%s",
                 as_nr, code, mali_c3_fault_name(code), va, extra, fs,
                 is_write ? "write" : "read",
                 s->irq_level[1] ? "true" : "false");
}

static uint32_t mali_c3_check_canaries(MaliMt6878State *s, bool log_ok)
{
    uint32_t i, p, chunk;
    uint32_t guard_pages = 0;
    uint32_t rc = C3_OK;

    s->canary_check_count++;
    for (i = 0; i < s->allow_count; i++) {
        const MaliAllowEntry *e = &s->allow[i];

        if (e->flags != ALLOW_F_GUARD) {
            continue;
        }
        for (p = 0; p < e->pages; p++) {
            uint64_t base = e->pa + ((uint64_t)p << PAGE_SHIFT);

            guard_pages++;
            for (chunk = 0; chunk < PAGE_SIZE; chunk += 1024) {
                uint8_t buf[1024];
                MemTxResult mr;
                unsigned j;

                mr = address_space_read(&address_space_memory,
                                        base + chunk,
                                        MEMTXATTRS_UNSPECIFIED, buf,
                                        sizeof(buf));
                if (mr != MEMTX_OK) {
                    rc = C3_FAULT_BUS;
                    mali_dma_log(s, "\"kind\":\"canary_check\","
                                 "\"result\":\"bus_error\","
                                 "\"pa\":\"0x%" PRIx64 "\"", base + chunk);
                    goto out;
                }
                for (j = 0; j < sizeof(buf); j++) {
                    if (buf[j] != MALI_CANARY_BYTE) {
                        uint64_t off = chunk + j;

                        rc = C3_FAULT_CANARY;
                        mali_dma_log(s, "\"kind\":\"canary_check\","
                                     "\"result\":\"corrupt\","
                                     "\"pa\":\"0x%" PRIx64 "\","
                                     "\"offset\":%" PRIu64 ","
                                     "\"value\":\"0x%02x\"",
                                     base, off, buf[j]);
                        goto out;
                    }
                }
            }
        }
    }
out:
    if (rc == C3_OK && log_ok) {
        mali_dma_log(s, "\"kind\":\"canary_check\",\"result\":\"ok\","
                     "\"guards\":%u", guard_pages);
    }
    return rc;
}

/*
 * Walk as_nr's AArch64 page tables for va.  len == 0 means translate only.
 * On success writes PA and returns C3_OK; on fault returns the C3 code and
 * writes the offending table/leaf PA (if any) to extra.
 */
static uint32_t mali_c3_translate(MaliMt6878State *s, uint32_t as_nr,
                                  uint64_t va, uint32_t len, bool is_write,
                                  uint64_t *pa_out, uint64_t *extra_out)
{
    MaliAsState *as;
    uint64_t table;
    uint32_t level;

    *pa_out = 0;
    *extra_out = 0;
    if (as_nr >= NUM_AS) {
        return C3_ERR_INVALID_ARG;
    }
    as = &s->as[as_nr];
    if (!as->configured) {
        return C3_FAULT_TRANSTAB;
    }
    if ((as->transcfg & AS_TRANSCFG_ADRMODE_MASK) ==
        AS_TRANSCFG_ADRMODE_UNMAPPED) {
        return C3_FAULT_AS_UNMAPPED;
    }
    if ((as->transcfg & AS_TRANSCFG_ADRMODE_MASK) !=
        AS_TRANSCFG_ADRMODE_AARCH64_4K) {
        return C3_FAULT_TRANSTAB;
    }
    if (va >= VA_LIMIT) {
        return C3_FAULT_ADDRESS_SIZE;
    }
    table = as->transtab & AS_TRANSTAB_BASE_MASK;
    if (table == 0 || (table & PAGE_OFFSET_MASK)) {
        *extra_out = table;
        return C3_FAULT_TRANSTAB;
    }

    for (level = 0; level < NUM_MMU_LEVELS; level++) {
        int kind;
        uint32_t idx;
        uint64_t addr;
        uint8_t raw[8];
        uint64_t le;
        MemTxResult mr;
        uint64_t entry;

        s->last_walk_level = level;
        kind = mali_allow_kind(s, table);
        if (kind < 0) {
            *extra_out = table;
            if (level == 0) {
                return C3_FAULT_TRANSTAB;
            }
            return C3_FAULT_TABLE_UNLISTED;
        }
        if (kind == ALLOW_F_GUARD) {
            *extra_out = table;
            return C3_FAULT_GUARD;
        }
        if (kind != ALLOW_F_TABLE) {
            *extra_out = table;
            return level == 0 ? C3_FAULT_TRANSTAB : C3_FAULT_TABLE_KIND;
        }
        idx = (uint32_t)((va >> (PAGE_SHIFT +
                                  (3 - level) * 9)) & 0x1FF);
        addr = table + (uint64_t)idx * 8;
        if (addr + 8 > PA_LIMIT) {
            *extra_out = table;
            return C3_FAULT_BUS;
        }
        mr = address_space_read(&address_space_memory, addr,
                                MEMTXATTRS_UNSPECIFIED, raw, 8);
        s->table_read_count++;
        if (mr != MEMTX_OK) {
            *extra_out = addr;
            return C3_FAULT_BUS;
        }
        memcpy(&le, raw, 8);
        entry = le64_to_cpu(le);
        mali_dma_log(s, "\"kind\":\"walk\",\"as\":%u,\"level\":%u,"
                     "\"va\":\"0x%" PRIx64 "\",\"table_pa\":\"0x%" PRIx64 "\","
                     "\"index\":%u,\"entry\":\"0x%" PRIx64 "\"",
                     as_nr, level, va, table, idx, entry);

        if (level == 3) {
            uint64_t pa;
            uint32_t access;
            uint32_t off;

            if ((entry & ENTRY_TYPE_MASK) != ENTRY_IS_ATE_L3) {
                *extra_out = table;
                return C3_FAULT_TRANSLATION;
            }
            if (!(entry & ENTRY_ACCESS_BIT)) {
                *extra_out = table;
                return C3_FAULT_ACCESS_FLAG;
            }
            pa = entry & PA_MASK48;
            kind = mali_allow_kind(s, pa);
            if (kind < 0) {
                *extra_out = pa;
                return C3_FAULT_ATE_UNLISTED;
            }
            if (kind == ALLOW_F_GUARD) {
                *extra_out = pa;
                return C3_FAULT_GUARD;
            }
            if (kind != ALLOW_F_DATA) {
                *extra_out = pa;
                return C3_FAULT_ATE_KIND;
            }
            access = (uint32_t)((entry >> 6) & 3);
            if ((access != 1 && access != 3) || (is_write && access != 1)) {
                *extra_out = table;
                return C3_FAULT_PERMISSION;
            }
            off = (uint32_t)(va & PAGE_OFFSET_MASK);
            if (len && (uint64_t)off + len > PAGE_SIZE) {
                *extra_out = table;
                return C3_ERR_INVALID_ARG;
            }
            *pa_out = pa + off;
            return C3_OK;
        }

        if ((entry & ENTRY_TYPE_MASK) == ENTRY_IS_PTE) {
            uint64_t child = entry;

            if (!(child & 1)) {
                *extra_out = table;
                return C3_FAULT_TRANSTAB;
            }
            child &= ~VALID_ENTRY_MASK;
            child &= ~PAGE_OFFSET_MASK;
            if (child >= PA_LIMIT) {
                *extra_out = child;
                return C3_FAULT_TABLE_UNLISTED;
            }
            table = child;
            continue;
        }

        if ((entry & ENTRY_TYPE_MASK) == ENTRY_IS_ATE_L02) {
            uint64_t pa;
            uint32_t access;
            uint64_t off;
            uint32_t i;

            if (level != 2) {
                *extra_out = table;
                return C3_FAULT_UNSUP_LEVEL;
            }
            if (!(entry & ENTRY_ACCESS_BIT)) {
                *extra_out = table;
                return C3_FAULT_ACCESS_FLAG;
            }
            pa = entry & PA_MASK48;
            if (pa & (HUGE_PAGE_SIZE - 1)) {
                *extra_out = pa;
                return C3_FAULT_HUGE_ALIGN;
            }
            for (i = 0; i < MMU_ENTRIES; i++) {
                uint64_t frame = pa + ((uint64_t)i << PAGE_SHIFT);

                kind = mali_allow_kind(s, frame);
                if (kind < 0) {
                    *extra_out = frame;
                    return C3_FAULT_ATE_UNLISTED;
                }
                if (kind == ALLOW_F_GUARD) {
                    *extra_out = frame;
                    return C3_FAULT_GUARD;
                }
                if (kind != ALLOW_F_DATA) {
                    *extra_out = frame;
                    return C3_FAULT_ATE_KIND;
                }
            }
            access = (uint32_t)((entry >> 6) & 3);
            if ((access != 1 && access != 3) || (is_write && access != 1)) {
                *extra_out = table;
                return C3_FAULT_PERMISSION;
            }
            off = va & (HUGE_PAGE_SIZE - 1);
            if (len && off + len > HUGE_PAGE_SIZE) {
                *extra_out = table;
                return C3_ERR_INVALID_ARG;
            }
            *pa_out = pa + off;
            return C3_OK;
        }

        *extra_out = table;
        return C3_FAULT_TRANSLATION;
    }
    *extra_out = table;
    return C3_FAULT_TRANSLATION;
}

static void mali_c3_hex(const uint8_t *buf, uint32_t len, char *out)
{
    static const char hexdig[] = "0123456789abcdef";
    uint32_t i;

    for (i = 0; i < len; i++) {
        out[2 * i] = hexdig[buf[i] >> 4];
        out[2 * i + 1] = hexdig[buf[i] & 0xF];
    }
    out[2 * len] = '\0';
}

static void mali_c3_stage_to_buf(const MaliMt6878State *s, uint8_t *buf,
                                 uint32_t len)
{
    uint32_t i;

    for (i = 0; i < len; i++) {
        uint32_t w = s->c3_stage[i / 4];

        buf[i] = (uint8_t)((w >> ((i % 4) * 8)) & 0xFF);
    }
}

static void mali_c3_buf_to_stage(MaliMt6878State *s, const uint8_t *buf,
                                 uint32_t len)
{
    uint32_t i;

    for (i = 0; i < MALI_STAGE_WORDS; i++) {
        s->c3_stage[i] = 0;
    }
    for (i = 0; i < len; i++) {
        s->c3_stage[i / 4] |= ((uint32_t)buf[i]) << ((i % 4) * 8);
    }
}

static void mali_c3_cmd_translate(MaliMt6878State *s)
{
    uint64_t pa = 0, extra = 0;
    uint32_t rc;

    rc = mali_c3_translate(s, s->c3_as_select, s->c3_va, 0, false,
                           &pa, &extra);
    if (rc == C3_OK) {
        s->c3_result_pa = pa;
        s->c3_status = C3_OK;
        mali_dma_log(s, "\"kind\":\"translate\",\"as\":%u,"
                     "\"va\":\"0x%" PRIx64 "\",\"pa\":\"0x%" PRIx64 "\","
                     "\"result\":\"ok\"",
                     s->c3_as_select, s->c3_va, pa);
    } else if (mali_is_fault_code(rc)) {
        s->c3_result_pa = 0;
        s->c3_status = rc;
        mali_c3_report_fault(s, s->c3_as_select, rc, s->c3_va, extra,
                             false);
    } else {
        s->c3_result_pa = 0;
        s->c3_status = rc;
    }
}

static void mali_c3_cmd_dma(MaliMt6878State *s)
{
    uint64_t pa = 0, extra = 0;
    uint32_t rc, len, op;
    bool is_write;
    uint8_t buf[MALI_STAGE_BYTES];
    char hex[2 * MALI_STAGE_BYTES + 1];
    MemTxResult mr;

    op = s->c3_dma_op;
    len = s->c3_dma_len;
    if ((op != C3_DMA_OP_READ && op != C3_DMA_OP_WRITE) ||
        len == 0 || len > MALI_STAGE_BYTES) {
        s->c3_status = C3_ERR_INVALID_ARG;
        mali_dma_log(s, "\"kind\":\"dma\",\"result\":\"invalid_arg\","
                     "\"op\":%u,\"len\":%u", op, len);
        return;
    }
    is_write = (op == C3_DMA_OP_WRITE);

    rc = mali_c3_check_canaries(s, false);
    if (rc != C3_OK) {
        s->c3_status = rc;
        mali_c3_report_fault(s, 0xFF, rc, s->c3_va, 0, is_write);
        return;
    }

    rc = mali_c3_translate(s, s->c3_as_select, s->c3_va, len, is_write,
                           &pa, &extra);
    if (rc != C3_OK) {
        s->c3_status = rc;
        if (mali_is_fault_code(rc)) {
            mali_c3_report_fault(s, s->c3_as_select, rc, s->c3_va, extra,
                                 is_write);
        } else {
            mali_dma_log(s, "\"kind\":\"dma\",\"result\":\"invalid_arg\","
                         "\"as\":%u,\"va\":\"0x%" PRIx64 "\",\"len\":%u",
                         s->c3_as_select, s->c3_va, len);
        }
        return;
    }

    if (is_write) {
        mali_c3_stage_to_buf(s, buf, len);
        mr = address_space_write(&address_space_memory, pa,
                                 MEMTXATTRS_UNSPECIFIED, buf, len);
    } else {
        memset(buf, 0, sizeof(buf));
        mr = address_space_read(&address_space_memory, pa,
                                MEMTXATTRS_UNSPECIFIED, buf, len);
    }
    if (mr != MEMTX_OK) {
        s->c3_status = C3_FAULT_BUS;
        mali_c3_report_fault(s, s->c3_as_select, C3_FAULT_BUS, s->c3_va,
                             pa, is_write);
        return;
    }
    if (!is_write) {
        mali_c3_buf_to_stage(s, buf, len);
    }
    s->dma_count++;
    mali_c3_hex(buf, len, hex);
    mali_dma_log(s, "\"kind\":\"dma\",\"as\":%u,\"op\":\"%s\","
                 "\"va\":\"0x%" PRIx64 "\",\"pa\":\"0x%" PRIx64 "\","
                 "\"len\":%u,\"bytes\":\"%s\",\"result\":\"ok\"",
                 s->c3_as_select, is_write ? "write" : "read",
                 s->c3_va, pa, len, hex);

    rc = mali_c3_check_canaries(s, false);
    if (rc != C3_OK) {
        s->c3_status = rc;
        mali_c3_report_fault(s, 0xFF, rc, s->c3_va, pa, is_write);
        return;
    }
    s->c3_status = C3_OK;
}

static void mali_c3_cmd_check_canaries(MaliMt6878State *s)
{
    uint32_t rc = mali_c3_check_canaries(s, true);

    s->c3_status = rc;
    if (rc != C3_OK) {
        s->fault_count++;
        s->last_fault_code = rc;
        s->last_fault_as = 0xFF;
    }
}

static void mali_c3_cmd_stray_write(MaliMt6878State *s)
{
    uint64_t pa = ((uint64_t)s->c3_target_pa_hi << 32) |
                  s->c3_target_pa_lo;
    int kind = mali_allow_kind(s, pa);
    uint32_t code;

    if (kind == ALLOW_F_GUARD) {
        code = C3_FAULT_GUARD;
    } else {
        code = C3_ERR_DIRECT_WRITE;
    }
    s->dma_reject_count++;
    s->c3_status = code;
    if (code == C3_FAULT_GUARD) {
        s->fault_count++;
        s->last_fault_code = code;
        s->last_fault_as = 0xFF;
    }
    mali_dma_log(s, "\"kind\":\"reject\",\"action\":\"stray_write\","
                 "\"pa\":\"0x%" PRIx64 "\",\"reason\":\"%s\","
                 "\"result\":\"blocked\"",
                 pa, code == C3_FAULT_GUARD ? "guard_frame" : "no_mmu_walk");
}

static void mali_c3_cmd_canary_corrupt(MaliMt6878State *s)
{
    uint32_t i;
    uint64_t pa = 0;
    uint8_t b = 0;
    MemTxResult mr;
    uint32_t rc;

    for (i = 0; i < s->allow_count; i++) {
        if (s->allow[i].flags == ALLOW_F_GUARD) {
            pa = s->allow[i].pa;
            break;
        }
    }
    if (!pa) {
        s->c3_status = C3_ERR_INVALID_ARG;
        return;
    }
    mr = address_space_read(&address_space_memory, pa,
                            MEMTXATTRS_UNSPECIFIED, &b, 1);
    if (mr != MEMTX_OK) {
        s->c3_status = C3_FAULT_BUS;
        return;
    }
    b ^= 0xFF;
    mr = address_space_write(&address_space_memory, pa,
                             MEMTXATTRS_UNSPECIFIED, &b, 1);
    if (mr != MEMTX_OK) {
        s->c3_status = C3_FAULT_BUS;
        return;
    }
    mali_dma_log(s, "\"kind\":\"inject\",\"action\":\"canary_corrupt\","
                 "\"pa\":\"0x%" PRIx64 "\",\"offset\":0,"
                 "\"value\":\"0x%02x\"", pa, b);
    rc = mali_c3_check_canaries(s, true);
    s->c3_status = rc;
    if (rc != C3_OK) {
        s->fault_count++;
        s->last_fault_code = rc;
        s->last_fault_as = 0xFF;
    }
}


/* ------------------------------------------------------------------ */
/* C4: firmware/MCU boot, shared interface, doorbell, paired power.   */
/* ------------------------------------------------------------------ */

static uint32_t mali_c4_shared_u32(MaliMt6878State *s, uint64_t va,
                                   bool is_write, uint32_t wval,
                                   uint32_t *rval)
{
    uint64_t pa = 0, extra = 0;
    uint32_t rc;
    uint8_t raw[4];

    if (rval) {
        *rval = 0;
    }
    rc = mali_c3_translate(s, 0, va, 4, is_write, &pa, &extra);
    if (rc != C3_OK) {
        if (mali_is_fault_code(rc)) {
            mali_c3_report_fault(s, 0, rc, va, extra, is_write);
        }
        return rc;
    }
    if (is_write) {
        uint32_t v = cpu_to_le32(wval);

        memcpy(raw, &v, 4);
        if (address_space_write(&address_space_memory, pa,
                                MEMTXATTRS_UNSPECIFIED, raw, 4) != MEMTX_OK) {
            mali_c3_report_fault(s, 0, C3_FAULT_BUS, va, pa, true);
            return C3_FAULT_BUS;
        }
    } else {
        uint32_t v;

        if (address_space_read(&address_space_memory, pa,
                               MEMTXATTRS_UNSPECIFIED, raw, 4) != MEMTX_OK) {
            mali_c3_report_fault(s, 0, C3_FAULT_BUS, va, pa, false);
            return C3_FAULT_BUS;
        }
        memcpy(&v, raw, 4);
        if (rval) {
            *rval = le32_to_cpu(v);
        }
    }
    return C3_OK;
}

static uint32_t mali_c4_populate_shared(MaliMt6878State *s)
{
    static const uint32_t offs[8] = {
        C4_GLB_VERSION, C4_GLB_FEATURES, C4_GLB_INPUT_VA, C4_GLB_OUTPUT_VA,
        C4_GLB_GROUP_NUM, C4_GLB_GROUP_STRIDE, C4_GLB_PRFCNT_SIZE,
        C4_GLB_INSTR_FEATURES,
    };
    uint32_t vals[8];
    uint32_t rc, i;

    rc = mali_c3_check_canaries(s, false);
    if (rc != C3_OK) {
        mali_c3_report_fault(s, 0xFF, rc, C4_SHARED_VA, 0, true);
        mali_dma_log(s, "\"kind\":\"glb_populate\",\"result\":\"canary_fault\","
                     "\"rc\":%u", rc);
        return rc;
    }
    vals[0] = s->c4_glb_version;
    vals[1] = 0; /* GLB_FEATURES default (csf.py CapabilityParams) */
    vals[2] = s->c4_input_va;
    vals[3] = s->c4_output_va;
    vals[4] = s->c4_group_num;
    vals[5] = C4_DEFAULT_GROUP_STRIDE;
    vals[6] = C4_DEFAULT_PRFCNT_SIZE;
    vals[7] = C4_DEFAULT_INSTR_FEATURES;
    for (i = 0; i < 8; i++) {
        uint64_t va = C4_SHARED_VA + offs[i];

        rc = mali_c4_shared_u32(s, va, true, vals[i], NULL);
        if (rc != C3_OK) {
            mali_dma_log(s, "\"kind\":\"glb_populate\",\"result\":\"fault\","
                         "\"field\":%u,\"va\":\"0x%" PRIx64 "\",\"rc\":%u",
                         i, va, rc);
            return rc;
        }
    }
    rc = mali_c3_check_canaries(s, false);
    if (rc != C3_OK) {
        mali_c3_report_fault(s, 0xFF, rc, C4_SHARED_VA, 0, true);
        mali_dma_log(s, "\"kind\":\"glb_populate\",\"result\":\"canary_fault\","
                     "\"rc\":%u", rc);
        return rc;
    }
    mali_dma_log(s, "\"kind\":\"glb_populate\",\"result\":\"ok\","
                 "\"version\":\"0x%08x\",\"features\":\"0x%08x\","
                 "\"input_va\":\"0x%08x\",\"output_va\":\"0x%08x\","
                 "\"group_num\":%u,\"group_stride\":\"0x%x\","
                 "\"prfcnt_size\":%u,\"instr_features\":\"0x%x\"",
                 vals[0], vals[1], vals[2], vals[3], vals[4], vals[5],
                 vals[6], vals[7]);
    return C3_OK;
}

static void mali_c4_mcu_enable(MaliMt6878State *s)
{
    uint32_t rc;

    if (!s->power_state) {
        s->mcu_status = MCU_STATUS_DISABLED;
        s->mcu_booted = false;
        mali_dma_log(s, "\"kind\":\"mcu\",\"action\":\"enable\","
                     "\"result\":\"power_off\"");
        return;
    }
    if (!s->as[0].configured ||
        (s->as[0].transcfg & AS_TRANSCFG_ADRMODE_MASK) !=
        AS_TRANSCFG_ADRMODE_AARCH64_4K) {
        s->mcu_status = MCU_STATUS_DISABLED;
        s->mcu_booted = false;
        mali_dma_log(s, "\"kind\":\"mcu\",\"action\":\"enable\","
                     "\"result\":\"as0_inactive\"");
        return;
    }
    s->c4_boot_count++;
    if (s->c4_fault_mask & C4_FAULT_NO_BOOT_EVENT) {
        s->mcu_status = MCU_STATUS_RUNNING;
        s->mcu_booted = false;
        mali_dma_log(s, "\"kind\":\"mcu\",\"action\":\"enable\","
                     "\"result\":\"no_boot_event\"");
        return;
    }
    rc = mali_c4_populate_shared(s);
    if (rc != C3_OK) {
        s->mcu_status = MCU_STATUS_DISABLED;
        s->mcu_booted = false;
        mali_dma_log(s, "\"kind\":\"mcu\",\"action\":\"enable\","
                     "\"result\":\"populate_fault\",\"rc\":%u", rc);
        return;
    }
    s->mcu_status = MCU_STATUS_RUNNING;
    s->mcu_booted = true;
    s->c4_last_glb_version = s->c4_glb_version;
    s->c4_boot_event_count++;
    s->job_irq_raw |= JOB_IRQ_GLOBAL_IF;
    mali_update_irqs(s);
    mali_dma_log(s, "\"kind\":\"mcu\",\"action\":\"boot_event\","
                 "\"glb_version\":\"0x%08x\"", s->c4_glb_version);
}

static void mali_c4_mcu_disable(MaliMt6878State *s)
{
    if (s->mcu_status == MCU_STATUS_DISABLED) {
        s->mcu_control = 0;
        s->mcu_booted = false;
        mali_dma_log(s, "\"kind\":\"mcu\",\"action\":\"disable\","
                     "\"result\":\"already_off\"");
        return;
    }
    if (s->c4_fault_mask & C4_FAULT_STALL_DISABLE) {
        mali_dma_log(s, "\"kind\":\"mcu\",\"action\":\"disable\","
                     "\"result\":\"stalled\"");
        return;
    }
    s->mcu_status = MCU_STATUS_DISABLED;
    s->mcu_booted = false;
    s->job_irq_raw &= ~JOB_IRQ_GLOBAL_IF;
    mali_update_irqs(s);
    mali_dma_log(s, "\"kind\":\"mcu\",\"action\":\"disable\","
                 "\"result\":\"ok\"");
}

static void mali_c4_mcu_control_write(MaliMt6878State *s, uint32_t val)
{
    s->mcu_control = val;
    s->mcu_doorbell_disabled = (val & MCU_CNTRL_DOORBELL_DISABLE) != 0;
    if (val & (MCU_CNTRL_ENABLE | MCU_CNTRL_AUTO)) {
        if (s->mcu_status == MCU_STATUS_DISABLED) {
            mali_c4_mcu_enable(s);
        } else {
            mali_dma_log(s, "\"kind\":\"mcu\",\"action\":\"enable\","
                         "\"result\":\"already_running\"");
        }
    } else {
        mali_c4_mcu_disable(s);
    }
}

static void mali_c4_doorbell_write(MaliMt6878State *s, uint32_t nr,
                                   uint32_t val)
{
    uint64_t out_va = (uint64_t)s->c4_output_va;
    uint64_t in_va = (uint64_t)s->c4_input_va;
    uint32_t req = 0, ack = 0, rc;

    s->c4_doorbell_count++;
    if (!s->power_state || !s->mcu_booted) {
        mali_dma_log(s, "\"kind\":\"doorbell\",\"nr\":%u,\"val\":%u,"
                     "\"result\":\"not_booted\"", nr, val);
        return;
    }
    if (s->mcu_doorbell_disabled) {
        mali_dma_log(s, "\"kind\":\"doorbell\",\"nr\":%u,\"val\":%u,"
                     "\"result\":\"doorbell_disabled\"", nr, val);
        return;
    }
    if (s->c4_fault_mask & C4_FAULT_DOORBELL_NO_ACK) {
        mali_dma_log(s, "\"kind\":\"doorbell\",\"nr\":%u,\"val\":%u,"
                     "\"result\":\"no_ack_injected\"", nr, val);
        return;
    }
    rc = mali_c3_check_canaries(s, false);
    if (rc != C3_OK) {
        mali_c3_report_fault(s, 0xFF, rc, out_va, 0, true);
        mali_dma_log(s, "\"kind\":\"doorbell\",\"nr\":%u,\"result\":"
                     "\"canary_fault\",\"rc\":%u", nr, rc);
        return;
    }
    rc = mali_c4_shared_u32(s, out_va + C4_GLB_DB_ACK, true, 1, NULL);
    if (rc == C3_OK) {
        rc = mali_c4_shared_u32(s, in_va + C4_GLB_REQ, false, 0, &req);
    }
    if (rc == C3_OK) {
        rc = mali_c4_shared_u32(s, out_va + C4_GLB_ACK, false, 0, &ack);
    }
    if (rc == C3_OK && req != ack) {
        rc = mali_c4_shared_u32(s, out_va + C4_GLB_ACK, true, req, NULL);
        if (rc == C3_OK) {
            s->c4_global_ack_count++;
            s->job_irq_raw |= JOB_IRQ_GLOBAL_IF;
            mali_update_irqs(s);
        }
    }
    if (rc != C3_OK) {
        mali_dma_log(s, "\"kind\":\"doorbell\",\"nr\":%u,\"val\":%u,"
                     "\"result\":\"fault\",\"rc\":%u", nr, val, rc);
        return;
    }
    rc = mali_c3_check_canaries(s, false);
    if (rc != C3_OK) {
        mali_c3_report_fault(s, 0xFF, rc, out_va, 0, true);
        mali_dma_log(s, "\"kind\":\"doorbell\",\"nr\":%u,\"result\":"
                     "\"canary_fault\",\"rc\":%u", nr, rc);
        return;
    }
    mali_dma_log(s, "\"kind\":\"doorbell\",\"nr\":%u,\"val\":%u,"
                 "\"req\":\"0x%08x\",\"ack\":\"0x%08x\",\"db_ack\":1,"
                 "\"result\":\"ok\"", nr, val, req, ack);
}

static void mali_c4_power_reset_state(MaliMt6878State *s)
{
    s->mcu_status = MCU_STATUS_DISABLED;
    s->mcu_booted = false;
    s->mcu_doorbell_disabled = false;
    s->mcu_control = 0;
    s->gpu_irq_raw = 0;
    s->gpu_irq_mask = 0;
    s->job_irq_raw = 0;
    s->job_irq_mask = 0;
    s->mmu_irq_raw = 0;
    s->mmu_irq_mask = 0;
    memset(s->as, 0, sizeof(s->as));
    mali_update_irqs(s);
}

static void mali_c4_power_cmd(MaliMt6878State *s, bool on)
{
    if (on) {
        if (s->power_state) {
            s->c4_power_bad_count++;
            s->c3_status = C3_ERR_POWER_UNPAIRED;
            mali_dma_log(s, "\"kind\":\"power\",\"action\":\"on\","
                         "\"result\":\"unpaired\"");
            return;
        }
        s->power_state = 1;
        s->c4_power_on_count++;
        s->c3_status = C3_OK;
        mali_dma_log(s, "\"kind\":\"power\",\"action\":\"on\","
                     "\"result\":\"ok\",\"on\":%" PRIu64 ",\"off\":%" PRIu64,
                     s->c4_power_on_count, s->c4_power_off_count);
    } else {
        if (!s->power_state) {
            s->c4_power_bad_count++;
            s->c3_status = C3_ERR_POWER_UNPAIRED;
            mali_dma_log(s, "\"kind\":\"power\",\"action\":\"off\","
                         "\"result\":\"unpaired\"");
            return;
        }
        s->power_state = 0;
        s->c4_power_off_count++;
        mali_c4_power_reset_state(s);
        s->c3_status = C3_OK;
        mali_dma_log(s, "\"kind\":\"power\",\"action\":\"off\","
                     "\"result\":\"ok\",\"on\":%" PRIu64 ",\"off\":%" PRIu64,
                     s->c4_power_on_count, s->c4_power_off_count);
    }
}

static void mali_c3_handle_cmd(MaliMt6878State *s, uint32_t bits)
{
    switch (bits) {
    case C3_CMD_CLEAR_STATS:
        s->fault_count = 0;
        s->dma_count = 0;
        s->dma_reject_count = 0;
        s->canary_check_count = 0;
        s->table_read_count = 0;
        s->last_fault_as = 0xFF;
        s->last_fault_code = 0;
        s->last_walk_level = 0;
        s->c3_status = C3_OK;
        mali_dma_log(s, "\"kind\":\"control\",\"cmd\":\"clear_stats\"");
        break;
    case C3_CMD_TRANSLATE:
        mali_c3_cmd_translate(s);
        break;
    case C3_CMD_DMA:
        mali_c3_cmd_dma(s);
        break;
    case C3_CMD_CHECK_CANARIES:
        mali_c3_cmd_check_canaries(s);
        break;
    case C3_CMD_ALLOW_ADD: {
        uint64_t pa = ((uint64_t)s->c3_allow_pa_hi << 32) |
                      s->c3_allow_pa_lo;
        uint32_t rc = mali_allow_add(s, pa, s->c3_allow_pages,
                                     s->c3_allow_flags);

        s->c3_status = rc;
        if (rc != C3_OK) {
            mali_dma_log(s, "\"kind\":\"allow\",\"action\":\"add\","
                         "\"pa\":\"0x%" PRIx64 "\",\"pages\":%u,"
                         "\"flags\":%u,\"result\":\"%s\"",
                         pa, s->c3_allow_pages, s->c3_allow_flags,
                         mali_c3_fault_name(rc));
        }
        break;
    }
    case C3_CMD_ALLOW_CLEAR:
        s->allow_count = 0;
        s->c3_status = C3_OK;
        mali_dma_log(s, "\"kind\":\"allow\",\"action\":\"clear\","
                     "\"result\":\"ok\"");
        break;
    case C3_CMD_STRAY_WRITE_ATTEMPT:
        mali_c3_cmd_stray_write(s);
        break;
    case C3_CMD_CANARY_CORRUPT:
        mali_c3_cmd_canary_corrupt(s);
        break;
    case C3_CMD_POWER_ON:
        mali_c4_power_cmd(s, true);
        break;
    case C3_CMD_POWER_OFF:
        mali_c4_power_cmd(s, false);
        break;
    default:
        s->c3_status = C3_ERR_INVALID_ARG;
        break;
    }
}

static uint64_t mali_c3_ctrl_read(MaliMt6878State *s, uint32_t off)
{
    switch (off) {
    case C3_CTRL_MAGIC:
        return MALI_C3_MAGIC;
    case C3_CTRL_VERSION:
        return MALI_C3_VERSION;
    case C3_CTRL_STATUS:
        return s->c3_status;
    case C3_CTRL_FAULT_COUNT:
        return (uint32_t)s->fault_count;
    case C3_CTRL_DMA_COUNT:
        return (uint32_t)s->dma_count;
    case C3_CTRL_DMA_REJECT_COUNT:
        return (uint32_t)s->dma_reject_count;
    case C3_CTRL_CANARY_CHECK_COUNT:
        return (uint32_t)s->canary_check_count;
    case C3_CTRL_TABLE_READ_COUNT:
        return (uint32_t)s->table_read_count;
    case C3_CTRL_AS_SELECT:
        return s->c3_as_select;
    case C3_CTRL_VA_LO:
        return (uint32_t)s->c3_va;
    case C3_CTRL_VA_HI:
        return (uint32_t)(s->c3_va >> 32);
    case C3_CTRL_RESULT_PA_LO:
        return (uint32_t)s->c3_result_pa;
    case C3_CTRL_RESULT_PA_HI:
        return (uint32_t)(s->c3_result_pa >> 32);
    case C3_CTRL_DMA_OP:
        return s->c3_dma_op;
    case C3_CTRL_DMA_LEN:
        return s->c3_dma_len;
    case C3_CTRL_TARGET_PA_LO:
        return s->c3_target_pa_lo;
    case C3_CTRL_TARGET_PA_HI:
        return s->c3_target_pa_hi;
    case C3_CTRL_ALLOW_PA_LO:
        return s->c3_allow_pa_lo;
    case C3_CTRL_ALLOW_PA_HI:
        return s->c3_allow_pa_hi;
    case C3_CTRL_ALLOW_PAGES:
        return s->c3_allow_pages;
    case C3_CTRL_ALLOW_FLAGS:
        return s->c3_allow_flags;
    case C3_CTRL_ALLOW_COUNT:
        return s->allow_count;
    case C3_CTRL_LAST_FAULT_AS:
        return s->last_fault_as;
    case C3_CTRL_LAST_FAULT_CODE:
        return s->last_fault_code;
    case C3_CTRL_LAST_WALK_LEVEL:
        return s->last_walk_level;
    case C4_CTRL_CAPS:
        return C4_CTRL_CAPS_VALUE;
    case C4_CTRL_MCU_STATE:
        return s->mcu_status;
    case C4_CTRL_FAULT_MASK:
        return s->c4_fault_mask;
    case C4_CTRL_GLB_VERSION:
        return s->c4_glb_version;
    case C4_CTRL_GROUP_NUM:
        return s->c4_group_num;
    case C4_CTRL_GLB_INPUT_VA:
        return s->c4_input_va;
    case C4_CTRL_GLB_OUTPUT_VA:
        return s->c4_output_va;
    case C4_CTRL_BOOT_COUNT:
        return (uint32_t)s->c4_boot_count;
    case C4_CTRL_DOORBELL_COUNT:
        return (uint32_t)s->c4_doorbell_count;
    case C4_CTRL_GLOBAL_ACK_COUNT:
        return (uint32_t)s->c4_global_ack_count;
    case C4_CTRL_POWER_STATE:
        return s->power_state;
    case C4_CTRL_POWER_ON_COUNT:
        return (uint32_t)s->c4_power_on_count;
    case C4_CTRL_POWER_OFF_COUNT:
        return (uint32_t)s->c4_power_off_count;
    case C4_CTRL_POWER_BAD_COUNT:
        return (uint32_t)s->c4_power_bad_count;
    case C4_CTRL_BOOT_EVENT_COUNT:
        return (uint32_t)s->c4_boot_event_count;
    case C4_CTRL_LAST_GLB_VERSION:
        return s->c4_last_glb_version;
    default:
        if (off >= C3_CTRL_STAGE_BASE &&
            off < C3_CTRL_STAGE_BASE + MALI_STAGE_BYTES &&
            ((off - C3_CTRL_STAGE_BASE) & 3) == 0) {
            return s->c3_stage[(off - C3_CTRL_STAGE_BASE) / 4];
        }
        return 0;
    }
}

static void mali_c3_ctrl_write(MaliMt6878State *s, uint32_t off, uint32_t val)
{
    switch (off) {
    case C3_CTRL_CMD:
        mali_c3_handle_cmd(s, val);
        break;
    case C3_CTRL_AS_SELECT:
        s->c3_as_select = val;
        break;
    case C3_CTRL_VA_LO:
        s->c3_va = (s->c3_va & 0xFFFFFFFF00000000ULL) | val;
        break;
    case C3_CTRL_VA_HI:
        s->c3_va = (s->c3_va & 0x00000000FFFFFFFFULL) |
                   ((uint64_t)val << 32);
        break;
    case C3_CTRL_DMA_OP:
        s->c3_dma_op = val;
        break;
    case C3_CTRL_DMA_LEN:
        s->c3_dma_len = val;
        break;
    case C3_CTRL_TARGET_PA_LO:
        s->c3_target_pa_lo = val;
        break;
    case C3_CTRL_TARGET_PA_HI:
        s->c3_target_pa_hi = val;
        break;
    case C3_CTRL_ALLOW_PA_LO:
        s->c3_allow_pa_lo = val;
        break;
    case C3_CTRL_ALLOW_PA_HI:
        s->c3_allow_pa_hi = val;
        break;
    case C3_CTRL_ALLOW_PAGES:
        s->c3_allow_pages = val;
        break;
    case C3_CTRL_ALLOW_FLAGS:
        s->c3_allow_flags = val;
        break;
    case C4_CTRL_FAULT_MASK:
        s->c4_fault_mask = val;
        break;
    case C4_CTRL_GLB_VERSION:
        s->c4_glb_version = val;
        break;
    case C4_CTRL_GROUP_NUM:
        s->c4_group_num = val;
        break;
    case C4_CTRL_GLB_INPUT_VA:
        s->c4_input_va = val;
        break;
    case C4_CTRL_GLB_OUTPUT_VA:
        s->c4_output_va = val;
        break;
    case C4_CTRL_RESET_DEFAULTS:
        s->c4_fault_mask = 0;
        s->c4_glb_version = C4_DEFAULT_GLB_VERSION;
        s->c4_group_num = C4_DEFAULT_GROUP_NUM;
        s->c4_input_va = C4_DEFAULT_INPUT_VA;
        s->c4_output_va = C4_DEFAULT_OUTPUT_VA;
        s->c4_last_glb_version = 0;
        s->c3_status = C3_OK;
        mali_dma_log(s, "\"kind\":\"control\",\"cmd\":\"reset_defaults\"");
        break;
    default:
        if (off >= C3_CTRL_STAGE_BASE &&
            off < C3_CTRL_STAGE_BASE + MALI_STAGE_BYTES &&
            ((off - C3_CTRL_STAGE_BASE) & 3) == 0) {
            s->c3_stage[(off - C3_CTRL_STAGE_BASE) / 4] = val;
        }
        break;
    }
}

static void mali_gpu_command(MaliMt6878State *s, uint32_t val)
{
    uint32_t opcode = val & 0xFF;
    uint32_t payload = (val >> 8) & 0xFFFFFF;

    switch (opcode) {
    case 0x00: /* NOP */
        break;
    case 0x01: /* RESET */
        s->gpu_cycle_active = 0;
        s->gpu_protected = 0;
        s->gpu_faultstatus = 0;
        s->gpu_faultaddress = 0;
        s->power_state = 0;
        break;
    case 0x03: /* TIME */
        s->gpu_cycle_active = payload ? 1 : 0;
        break;
    case 0x04: /* FLUSH_CACHES */
        break;
    case 0x05: /* SET_PROTECTED_MODE */
        s->gpu_protected = 1;
        break;
    case 0x06: /* FINISH_HALT */
        break;
    case 0x07: /* CLEAR_FAULT */
        s->gpu_faultstatus = 0;
        s->gpu_faultaddress = 0;
        break;
    case 0x08: /* FLUSH_PA_RANGE */
        break;
    default:
        break;
    }
    mali_dma_log(s, "\"kind\":\"gpu_command\",\"opcode\":%u,"
                 "\"payload\":%u", opcode, payload);
}

static void mali_as_command(MaliMt6878State *s, uint32_t as_n,
                            uint32_t cmd)
{
    MaliAsState *as = &s->as[as_n];

    switch (cmd) {
    case AS_CMD_NOP:
        break;
    case AS_CMD_UPDATE:
        as->configured = true;
        as->status = AS_STATUS_AS_ACTIVE;
        break;
    case AS_CMD_LOCK:
    case AS_CMD_UNLOCK:
    case AS_CMD_FLUSH_PT:
    case AS_CMD_FLUSH_MEM:
        as->status = 0;
        break;
    default:
        break;
    }
    mali_dma_log(s, "\"kind\":\"as_cmd\",\"as\":%u,\"cmd\":%u,"
                 "\"transtab\":\"0x%" PRIx64 "\","
                 "\"transcfg\":\"0x%" PRIx64 "\","
                 "\"memattr\":\"0x%" PRIx64 "\","
                 "\"result\":\"ok\"",
                 as_n, cmd, as->transtab, as->transcfg, as->memattr);
}

static bool mali_dyn_read(MaliMt6878State *s, uint32_t off, uint32_t *val)
{
    uint32_t as_n, r;

    if (mali_doorbell_nr(off) >= 0) {
        *val = 0;
        return true;
    }
    if (mali_is_as_reg(off, &as_n, &r)) {
        MaliAsState *as = &s->as[as_n];
        const char *rn = mali_as_reg_name(r);

        if (!rn) {
            return false;
        }
        switch (r) {
        case AS_TRANSTAB_LO: *val = (uint32_t)as->transtab; break;
        case AS_TRANSTAB_HI: *val = (uint32_t)(as->transtab >> 32); break;
        case AS_MEMATTR_LO: *val = (uint32_t)as->memattr; break;
        case AS_MEMATTR_HI: *val = (uint32_t)(as->memattr >> 32); break;
        case AS_LOCKADDR_LO: *val = (uint32_t)as->lockaddr; break;
        case AS_LOCKADDR_HI: *val = (uint32_t)(as->lockaddr >> 32); break;
        case AS_COMMAND: *val = 0; break;
        case AS_FAULTSTATUS: *val = as->faultstatus; break;
        case AS_FAULTADDRESS_LO: *val = (uint32_t)as->faultaddress; break;
        case AS_FAULTADDRESS_HI:
            *val = (uint32_t)(as->faultaddress >> 32);
            break;
        case AS_STATUS: *val = as->status; break;
        case AS_TRANSCFG_LO: *val = (uint32_t)as->transcfg; break;
        case AS_TRANSCFG_HI: *val = (uint32_t)(as->transcfg >> 32); break;
        case AS_FAULTEXTRA_LO: *val = (uint32_t)as->faultextra; break;
        case AS_FAULTEXTRA_HI: *val = (uint32_t)(as->faultextra >> 32); break;
        default: return false;
        }
        return true;
    }
    switch (off) {
    case REG_GPU_IRQ_RAWSTAT: *val = s->gpu_irq_raw; return true;
    case REG_GPU_IRQ_CLEAR: *val = 0; return true;
    case REG_GPU_IRQ_MASK: *val = s->gpu_irq_mask; return true;
    case REG_GPU_IRQ_STATUS: *val = s->gpu_irq_raw & s->gpu_irq_mask; return true;
    case REG_GPU_COMMAND: *val = 0; return true;
    case REG_GPU_STATUS:
        *val = (s->gpu_cycle_active ? (1u << 6) : 0) |
               (s->gpu_protected ? (1u << 7) : 0);
        return true;
    case REG_GPU_FAULTSTATUS: *val = s->gpu_faultstatus; return true;
    case REG_GPU_FAULTADDRESS_LO: *val = (uint32_t)s->gpu_faultaddress; return true;
    case REG_GPU_FAULTADDRESS_HI:
        *val = (uint32_t)(s->gpu_faultaddress >> 32);
        return true;
    case REG_L2_CONFIG: *val = s->l2_config; return true;
    case REG_MCU_CONTROL: *val = s->mcu_control; return true;
    case REG_MCU_STATUS: *val = s->mcu_status; return true;
    case REG_CSF_CONFIG: *val = s->csf_config; return true;
    case REG_L2_MMU_CONFIG: *val = s->l2_mmu_config; return true;
    case REG_JOB_IRQ_RAWSTAT: *val = s->job_irq_raw; return true;
    case REG_JOB_IRQ_CLEAR: *val = 0; return true;
    case REG_JOB_IRQ_MASK: *val = s->job_irq_mask; return true;
    case REG_JOB_IRQ_STATUS: *val = s->job_irq_raw & s->job_irq_mask; return true;
    case REG_MMU_IRQ_RAWSTAT: *val = s->mmu_irq_raw; return true;
    case REG_MMU_IRQ_CLEAR: *val = 0; return true;
    case REG_MMU_IRQ_MASK: *val = s->mmu_irq_mask; return true;
    case REG_MMU_IRQ_STATUS: *val = s->mmu_irq_raw & s->mmu_irq_mask; return true;
    default:
        return false;
    }
}

static bool mali_dyn_write(MaliMt6878State *s, uint32_t off, uint32_t val)
{
    uint32_t as_n, r;

    if (mali_doorbell_nr(off) >= 0) {
        mali_c4_doorbell_write(s, (uint32_t)mali_doorbell_nr(off), val);
        return true;
    }
    if (mali_is_as_reg(off, &as_n, &r)) {
        MaliAsState *as = &s->as[as_n];
        const char *rn = mali_as_reg_name(r);

        if (!rn) {
            return false;
        }
        switch (r) {
        case AS_TRANSTAB_LO:
            as->transtab = (as->transtab & 0xFFFFFFFF00000000ULL) | val;
            as->transtab &= AS_TRANSTAB_BASE_MASK;
            break;
        case AS_TRANSTAB_HI:
            as->transtab = (as->transtab & 0x00000000FFFFFFFFULL) |
                           ((uint64_t)val << 32);
            as->transtab &= AS_TRANSTAB_BASE_MASK;
            break;
        case AS_MEMATTR_LO:
            as->memattr = (as->memattr & 0xFFFFFFFF00000000ULL) | val;
            break;
        case AS_MEMATTR_HI:
            as->memattr = (as->memattr & 0x00000000FFFFFFFFULL) |
                          ((uint64_t)val << 32);
            break;
        case AS_LOCKADDR_LO:
            as->lockaddr = (as->lockaddr & 0xFFFFFFFF00000000ULL) | val;
            break;
        case AS_LOCKADDR_HI:
            as->lockaddr = (as->lockaddr & 0x00000000FFFFFFFFULL) |
                           ((uint64_t)val << 32);
            break;
        case AS_COMMAND:
            mali_as_command(s, as_n, val);
            break;
        case AS_FAULTSTATUS:
        case AS_FAULTADDRESS_LO:
        case AS_FAULTADDRESS_HI:
        case AS_STATUS:
        case AS_FAULTEXTRA_LO:
        case AS_FAULTEXTRA_HI:
            /* RO */
            break;
        case AS_TRANSCFG_LO:
            as->transcfg = (as->transcfg & 0xFFFFFFFF00000000ULL) | val;
            break;
        case AS_TRANSCFG_HI:
            as->transcfg = (as->transcfg & 0x00000000FFFFFFFFULL) |
                           ((uint64_t)val << 32);
            break;
        default:
            return false;
        }
        return true;
    }
    switch (off) {
    case REG_GPU_IRQ_RAWSTAT:
        s->gpu_irq_raw |= val;
        mali_update_irqs(s);
        break;
    case REG_GPU_IRQ_CLEAR:
        s->gpu_irq_raw &= ~val;
        mali_update_irqs(s);
        break;
    case REG_GPU_IRQ_MASK:
        s->gpu_irq_mask = val;
        mali_update_irqs(s);
        break;
    case REG_GPU_IRQ_STATUS:
    case REG_GPU_STATUS:
    case REG_GPU_FAULTSTATUS:
    case REG_GPU_FAULTADDRESS_LO:
    case REG_GPU_FAULTADDRESS_HI:
    case REG_MCU_STATUS:
    case REG_JOB_IRQ_STATUS:
    case REG_MMU_IRQ_STATUS:
        break;
    case REG_GPU_COMMAND:
        mali_gpu_command(s, val);
        break;
    case REG_L2_CONFIG:
        s->l2_config = val;
        break;
    case REG_MCU_CONTROL:
        mali_c4_mcu_control_write(s, val);
        break;
    case REG_CSF_CONFIG:
        s->csf_config = val;
        break;
    case REG_L2_MMU_CONFIG:
        s->l2_mmu_config = val;
        break;
    case REG_JOB_IRQ_RAWSTAT:
        s->job_irq_raw |= val;
        mali_update_irqs(s);
        break;
    case REG_JOB_IRQ_CLEAR:
        s->job_irq_raw &= ~val;
        mali_update_irqs(s);
        break;
    case REG_JOB_IRQ_MASK:
        s->job_irq_mask = val;
        mali_update_irqs(s);
        break;
    case REG_MMU_IRQ_RAWSTAT:
        s->mmu_irq_raw |= val;
        mali_update_irqs(s);
        break;
    case REG_MMU_IRQ_CLEAR: {
        uint32_t n;

        s->mmu_irq_raw &= ~val;
        for (n = 0; n < NUM_AS; n++) {
            if (val & (1u << n)) {
                s->as[n].faultstatus = 0;
                s->as[n].faultaddress = 0;
                s->as[n].faultextra = 0;
            }
        }
        mali_update_irqs(s);
        break;
    }
    case REG_MMU_IRQ_MASK:
        s->mmu_irq_mask = val;
        mali_update_irqs(s);
        break;
    default:
        return false;
    }
    return true;
}

static uint64_t mali_mt6878_read(void *opaque, hwaddr addr, unsigned size)
{
    MaliMt6878State *s = opaque;
    uint64_t val = 0;
    uint32_t off = (uint32_t)addr;

    if (addr + size > s->reg_size) {
        mali_trace(s, "R", off, size, 0);
        return 0;
    }
    if (off >= MALI_C3_CTRL_OFF &&
        off + size <= MALI_C3_CTRL_OFF + MALI_C3_CTRL_SIZE && size == 4) {
        val = mali_c3_ctrl_read(s, off - MALI_C3_CTRL_OFF);
        mali_trace(s, "R", off, size, val);
        return val;
    }
    if (size == 4) {
        uint32_t v32 = 0;

        if (mali_dyn_read(s, off, &v32)) {
            mali_trace(s, "R", off, size, v32);
            return v32;
        }
        val = mali_reg32_get(s, off);
        mali_trace(s, "R", off, size, val);
        return val;
    }
    {
        unsigned i;

        for (i = 0; i < size && off + i < s->reg_size; i++) {
            val |= (uint64_t)s->regs[off + i] << (8 * i);
        }
    }
    mali_trace(s, "R", off, size, val);
    return val;
}

static void mali_mt6878_write(void *opaque, hwaddr addr, uint64_t val,
                              unsigned size)
{
    MaliMt6878State *s = opaque;
    uint32_t off = (uint32_t)addr;
    unsigned i;

    mali_trace(s, "W", off, size, val);
    if (addr + size > s->reg_size) {
        return;
    }
    if (off >= MALI_C3_CTRL_OFF &&
        off + size <= MALI_C3_CTRL_OFF + MALI_C3_CTRL_SIZE && size == 4) {
        mali_c3_ctrl_write(s, off - MALI_C3_CTRL_OFF, (uint32_t)val);
        s->last_write_off = off;
        s->last_write_val = (uint32_t)val;
        return;
    }
    if (size == 4) {
        if (mali_dyn_write(s, off, (uint32_t)val)) {
            s->last_write_off = off;
            s->last_write_val = (uint32_t)val;
            return;
        }
        /* Static oracle registers are RO; unmodeled writes are ignored. */
        s->last_write_off = off;
        s->last_write_val = (uint32_t)val;
        return;
    }
    /* Sub-word/wide writes to unmodeled space are ignored. */
    for (i = 0; i < size; i++) {
        (void)i;
    }
    s->last_write_off = off;
    s->last_write_val = (uint32_t)val;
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
    s->gpu_irq_raw = 0;
    s->gpu_irq_mask = 0;
    s->job_irq_raw = 0;
    s->job_irq_mask = 0;
    s->mmu_irq_raw = 0;
    s->mmu_irq_mask = 0;
    s->gpu_faultstatus = 0;
    s->gpu_faultaddress = 0;
    s->l2_config = 0;
    s->l2_mmu_config = 0;
    s->mcu_control = 0;
    s->csf_config = 0;
    s->gpu_cycle_active = 0;
    s->gpu_protected = 0;
    memset(s->as, 0, sizeof(s->as));
    memset(s->allow, 0, sizeof(s->allow));
    s->allow_count = 0;
    s->c3_status = C3_OK;
    s->c3_as_select = 0;
    s->c3_va = 0;
    s->c3_result_pa = 0;
    s->c3_dma_op = 0;
    s->c3_dma_len = 0;
    s->c3_target_pa_lo = 0;
    s->c3_target_pa_hi = 0;
    s->c3_allow_pa_lo = 0;
    s->c3_allow_pa_hi = 0;
    s->c3_allow_pages = 0;
    s->c3_allow_flags = 0;
    memset(s->c3_stage, 0, sizeof(s->c3_stage));
    s->fault_count = 0;
    s->dma_count = 0;
    s->dma_reject_count = 0;
    s->canary_check_count = 0;
    s->table_read_count = 0;
    s->last_fault_as = 0xFF;
    s->last_fault_code = 0;
    s->last_walk_level = 0;
    s->mcu_status = MCU_STATUS_DISABLED;
    s->mcu_booted = false;
    s->mcu_doorbell_disabled = false;
    s->c4_fault_mask = 0;
    s->c4_glb_version = C4_DEFAULT_GLB_VERSION;
    s->c4_group_num = C4_DEFAULT_GROUP_NUM;
    s->c4_input_va = C4_DEFAULT_INPUT_VA;
    s->c4_output_va = C4_DEFAULT_OUTPUT_VA;
    s->c4_boot_count = 0;
    s->c4_boot_event_count = 0;
    s->c4_doorbell_count = 0;
    s->c4_global_ack_count = 0;
    s->c4_power_on_count = 0;
    s->c4_power_off_count = 0;
    s->c4_power_bad_count = 0;
    s->c4_last_glb_version = 0;
    for (i = 0; i < MALI_MT6878_NUM_IRQS; i++) {
        s->irq_level[i] = 0;
    }
    mali_update_irqs(s);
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
    if (s->dmatracefile && *s->dmatracefile) {
        s->dma_fp = fopen(s->dmatracefile, "w");
        if (!s->dma_fp) {
            error_setg_errno(errp, errno, "cannot open dmatracefile %s",
                             s->dmatracefile);
            return;
        }
        setvbuf(s->dma_fp, NULL, _IONBF, 0);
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
    if (s->dma_fp) {
        fclose(s->dma_fp);
        s->dma_fp = NULL;
    }
    g_free(s->regs);
    s->regs = NULL;
}

static Property mali_mt6878_properties[] = {
    DEFINE_PROP_UINT32("base-addr", MaliMt6878State, base_addr, 0x13000000),
    DEFINE_PROP_UINT32("reg-size", MaliMt6878State, reg_size, MALI_MT6878_MAX_REGS),
    DEFINE_PROP_STRING("tracefile", MaliMt6878State, tracefile),
    DEFINE_PROP_STRING("dmatracefile", MaliMt6878State, dmatracefile),
    DEFINE_PROP_END_OF_LIST(),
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
