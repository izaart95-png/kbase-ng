// SPDX-License-Identifier: GPL-2.0
/*
 * c4_test.c - Option C C4 emulator-only guest test driver for the QEMU
 * mali-mt6878 firmware/MCU boot, GLB interface, doorbell and paired power
 * model (Kbase-NG Phase 3 M3.2).
 *
 * Emulator-only: NEVER load this module on the primary phone or any physical
 * device.  It runs inside the QEMU machvirt guest and exercises:
 *   - strict CSF firmware parser mirrored from framework/kbase_ng_sim/
 *     firmware.py, positive on artifacts/mali_csffw.bin + negative cases
 *   - golden header/entry/interface/config/trace/timeline/build-info/func/
 *     core-dump checks and FNV-1a-64 fingerprints
 *   - interface page tables + allow-list + 0xA5 canary guard pages, DMA load
 *     of all non-protected interface data in <=64-byte chunks
 *   - paired power-on, AS0 UPDATE, JOB IRQ mask, MCU_CONTROL=AUTO boot event,
 *     GLB shared-interface populate, capability validation, global request
 *     mask 0x40E + doorbell 0 ack/IRQ, idempotent doorbell, MCU disable
 *   - negative boot paths: AS0 inactive, no boot event, bad GLB versions,
 *     wrong shared mapping, stalled disable, doorbell no-ack, doorbell
 *     disable bit, group_num out of range, DMA containment
 *
 * Target: Linux 6.1.145-android14-11 aarch64 guest (QEMU 8.2.2 machvirt),
 * built with the pinned clang 17 recipe (KCFI/PAC/SSP, -ffixed-x18).
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/platform_device.h>
#include <linux/of.h>
#include <linux/io.h>
#include <linux/ioport.h>
#include <linux/mm.h>
#include <linux/gfp.h>
#include <linux/delay.h>
#include <linux/interrupt.h>
#include <linux/atomic.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/err.h>
#include <linux/errno.h>

/* Mali register map (r44p1) - offsets used by C4. */
#define REG_MCU_CONTROL            0x0700u
#define REG_MCU_STATUS             0x0704u
#define REG_JOB_IRQ_RAWSTAT        0x1000u
#define REG_JOB_IRQ_CLEAR          0x1004u
#define REG_JOB_IRQ_MASK           0x1008u
#define REG_JOB_IRQ_STATUS         0x100Cu
#define REG_MMU_IRQ_RAWSTAT        0x2000u
#define REG_MMU_IRQ_CLEAR          0x2004u
#define REG_MMU_IRQ_MASK           0x2008u
#define REG_MMU_IRQ_STATUS         0x200Cu
#define REG_MMU_AS_BASE(n)         (0x2400u + ((n) << 6))
#define DOORBELL_BASE              0x00080000u
#define DOORBELL_STRIDE            0x00010000u
#define DOORBELL_OFF(n)            (DOORBELL_BASE + ((n) * DOORBELL_STRIDE))

#define MCU_CNTRL_ENABLE           (1u << 0)
#define MCU_CNTRL_AUTO             (1u << 1)
#define MCU_CNTRL_DISABLE          0u
#define MCU_CNTRL_DOORBELL_DISABLE (1u << 31)
#define MCU_STATUS_DISABLED        0u
#define MCU_STATUS_RUNNING         1u
#define JOB_IRQ_GLOBAL_IF          (1u << 31)

#define AS_TRANSTAB_LO             0x00u
#define AS_MEMATTR_LO              0x08u
#define AS_LOCKADDR_LO             0x10u
#define AS_COMMAND                 0x18u
#define AS_FAULTSTATUS             0x1Cu
#define AS_FAULTADDRESS_LO         0x20u
#define AS_STATUS                  0x28u
#define AS_TRANSCFG_LO             0x30u
#define AS_FAULTEXTRA_LO           0x38u

#define AS_CMD_UPDATE              0x01u
#define AS_CMD_LOCK                0x02u
#define AS_CMD_UNLOCK              0x03u
#define AS_CMD_FLUSH_PT            0x04u
#define AS_CMD_FLUSH_MEM           0x05u

#define AS_TRANSTAB_BASE_MASK      ((1ULL << 40) - (1ULL << 4))
#define TRANSCFG_AARCH64_4K        0x62000006ULL
#define TRANSCFG_UNMAPPED          0x00000001ULL
#define MEMATTR_TEST_VAL           0x000000000000008DULL

/* AArch64 MMU encoding mirrors specs/phase3-mmu.md. */
#define PAGE_SIZE_4K               4096ULL
#define PAGE_OFFSET_MASK_4K        (PAGE_SIZE_4K - 1)
#define PAGE_MASK_4K               (~PAGE_OFFSET_MASK_4K)
#define PA_MASK48                  0x0000FFFFFFFFF000ULL
#define VA_LIMIT_48                (1ULL << 48)
#define HUGE_PAGE_SIZE_            0x200000ULL
#define HUGE_PAGE_MASK_            (~(HUGE_PAGE_SIZE_ - 1ULL))
#define MMU_ENTRIES_               512

#define ENTRY_TYPE_MASK_           3ULL
#define ENTRY_IS_ATE_L3            3ULL
#define ENTRY_IS_ATE_L02           1ULL
#define ENTRY_IS_INVAL             2ULL
#define ENTRY_IS_PTE               3ULL
#define ENTRY_ACCESS_BIT           (1ULL << 10)
#define SHARE_INNER_BITS           (3ULL << 8)

/* Emulator-only control window (offset 0x440000 in the 4.5MiB window). */
#define C3_CTRL_BASE               0x440000u
#define C3_MAGIC                   0x4333474Du
#define C3_VERSION                 0x00030001u

#define C3_CTRL_MAGIC              0x00u
#define C3_CTRL_VERSION            0x04u
#define C3_CTRL_CMD                0x08u
#define C3_CTRL_STATUS             0x0Cu
#define C3_CTRL_FAULT_COUNT        0x10u
#define C3_CTRL_DMA_COUNT          0x14u
#define C3_CTRL_DMA_REJECT_COUNT   0x18u
#define C3_CTRL_CANARY_CHECK_COUNT 0x1Cu
#define C3_CTRL_TABLE_READ_COUNT   0x20u
#define C3_CTRL_AS_SELECT          0x24u
#define C3_CTRL_VA_LO              0x28u
#define C3_CTRL_VA_HI              0x2Cu
#define C3_CTRL_RESULT_PA_LO       0x30u
#define C3_CTRL_RESULT_PA_HI       0x34u
#define C3_CTRL_DMA_OP             0x38u
#define C3_CTRL_DMA_LEN            0x3Cu
#define C3_CTRL_TARGET_PA_LO       0x40u
#define C3_CTRL_TARGET_PA_HI       0x44u
#define C3_CTRL_ALLOW_PA_LO        0x48u
#define C3_CTRL_ALLOW_PA_HI        0x4Cu
#define C3_CTRL_ALLOW_PAGES        0x50u
#define C3_CTRL_ALLOW_FLAGS        0x54u
#define C3_CTRL_ALLOW_COUNT        0x58u
#define C3_CTRL_LAST_FAULT_AS      0x5Cu
#define C3_CTRL_LAST_FAULT_CODE    0x60u
#define C3_CTRL_LAST_WALK_LEVEL    0x64u
/* C4 control offsets (append-only after C3 block). */
#define C4_CTRL_CAPS               0x68u
#define C4_CTRL_MCU_STATE          0x6Cu
#define C4_CTRL_FAULT_MASK         0x70u
#define C4_CTRL_GLB_VERSION        0x74u
#define C4_CTRL_GROUP_NUM          0x78u
#define C4_CTRL_GLB_INPUT_VA       0x7Cu
#define C4_CTRL_GLB_OUTPUT_VA      0x80u
#define C4_CTRL_BOOT_COUNT         0x84u
#define C4_CTRL_DOORBELL_COUNT     0x88u
#define C4_CTRL_GLOBAL_ACK_COUNT   0x8Cu
#define C4_CTRL_POWER_STATE        0x90u
#define C4_CTRL_POWER_ON_COUNT     0x94u
#define C4_CTRL_POWER_OFF_COUNT    0x98u
#define C4_CTRL_POWER_BAD_COUNT    0x9Cu
#define C4_CTRL_BOOT_EVENT_COUNT   0xA0u
#define C4_CTRL_LAST_GLB_VERSION   0xA4u
#define C4_CTRL_RESET_DEFAULTS     0xA8u
#define C4_CTRL_CAPS_VALUE         0x0000000Fu
#define C3_CTRL_STAGE(i)           (0x100u + ((i) << 2))

#define C3_CMD_CLEAR_STATS         (1u << 0)
#define C3_CMD_TRANSLATE           (1u << 1)
#define C3_CMD_DMA                 (1u << 2)
#define C3_CMD_CHECK_CANARIES      (1u << 3)
#define C3_CMD_ALLOW_ADD           (1u << 4)
#define C3_CMD_ALLOW_CLEAR         (1u << 5)
#define C3_CMD_STRAY_WRITE_ATTEMPT (1u << 6)
#define C3_CMD_CANARY_CORRUPT      (1u << 7)
#define C3_CMD_POWER_ON            (1u << 8)
#define C3_CMD_POWER_OFF           (1u << 9)

#define C4_FAULT_NO_BOOT_EVENT     (1u << 0)
#define C4_FAULT_STALL_DISABLE     (1u << 1)
#define C4_FAULT_DOORBELL_NO_ACK   (1u << 2)

#define C3_DMA_OP_READ             1u
#define C3_DMA_OP_WRITE            2u

#define ALLOW_F_DATA               0u
#define ALLOW_F_GUARD              1u
#define ALLOW_F_TABLE              2u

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

#define CANARY_BYTE                0xA5

/* C4 GLB shared interface contract (stored as constants). */
#define C4_GLB_SHARED_VA           0x04000000ULL
#define C4_GLB_VERSION_OFF         0x00u
#define C4_GLB_FEATURES_OFF        0x04u
#define C4_GLB_INPUT_VA_OFF        0x08u
#define C4_GLB_OUTPUT_VA_OFF       0x0Cu
#define C4_GLB_GROUP_NUM_OFF       0x10u
#define C4_GLB_GROUP_STRIDE_OFF    0x14u
#define C4_GLB_PRFCNT_SIZE_OFF     0x18u
#define C4_GLB_INSTR_FEATURES_OFF  0x1Cu
#define C4_GLB_REQ_OFF             0x00u
#define C4_GLB_ACK_OFF             0x00u
#define C4_GLB_DB_ACK_OFF          0x08u
#define C4_DEFAULT_GLB_VERSION     0x03020000u
#define C4_DEFAULT_GROUP_NUM       8u
#define C4_DEFAULT_GROUP_STRIDE    0xA0u
#define C4_DEFAULT_PRFCNT_SIZE     0u
#define C4_DEFAULT_INSTR_FEATURES  0x71u
#define C4_DEFAULT_INPUT_VA        0x04002000u
#define C4_DEFAULT_OUTPUT_VA       0x04006000u
#define C4_GLOBAL_IF_MASK          0x0000040Eu

/* Virtual address layout for the C4 mappings. */
#define VA_IFACE0                  0x00400000ULL
#define VA_IFACE1                  0x00401000ULL
#define VA_IFACE2                  0x00000000ULL
#define VA_IFACE3                  0x00800000ULL
#define VA_IFACE4                  0x02000000ULL
#define VA_IFACE5                  0x01000000ULL
#define VA_IFACE6                  0x03000000ULL
#define VA_SHARED                  C4_GLB_SHARED_VA
#define VA_GUARD_LEAF              0x00410000ULL
#define VA_UNMAPPED                0x00403000ULL

/* CSF firmware parser constants (r44p1, framework/kbase_ng_sim/firmware.py). */
#define FW_HDR_MAGIC               0xC3F13A6Eu
#define FW_HDR_LENGTH              0x14u
#define FW_SUPPORTED_FLAGS         0xC000003Fu
#define FW_TYPE_INTERFACE          0u
#define FW_TYPE_CONFIGURATION      1u
#define FW_TYPE_TRACE_BUFFER       3u
#define FW_TYPE_TIMELINE           4u
#define FW_TYPE_BUILD_INFO         6u
#define FW_TYPE_FUNC_CALL_LIST     7u
#define FW_TYPE_CORE_DUMP          9u
#define FW_CORE_DUMP_VERSION       1u
#define FW_BUILD_GIT_SHA_LEN       40u
#define FW_MAX_ENTRIES             64u
#define FW_MAX_IFACES              16u
#define FW_MAX_CONFIGS             16u
#define FW_MAX_TBS                 16u
#define FW_MAX_TIMELINES           8u
#define FW_MAX_FUNCS               8u
#define FW_MAX_CORE_DUMPS          8u
#define FW_MAX_UNKNOWN             8u

struct c4_mem {
    struct page *page;
    void *va;
    phys_addr_t pa;
    unsigned int order;
};

struct c4_fw_entry {
    u32 offset;
    u32 header;
    u32 type;
    u32 size;
    bool updatable;
    bool optional;
};

struct c4_fw_iface {
    u32 flags;
    u32 vstart;
    u32 vend;
    u32 dstart;
    u32 dend;
    u32 vexec;
    u32 npages;
    u32 cache_mode;
    bool prot;
    bool shared;
    u32 name_len;
    char name[64];
};

struct c4_fw_config {
    u32 address;
    u32 min_val;
    u32 max_val;
    bool updatable;
    u32 name_len;
    char name[64];
};

struct c4_fw_tb {
    u32 type;
    u32 size_addr;
    u32 insert_addr;
    u32 extract_addr;
    u32 data_addr;
    u32 trace_enable;
    u32 enable_count;
    bool updatable;
    u32 name_len;
    char name[64];
};

struct c4_fw_timeline {
    u32 data_start;
    u32 data_size;
    u32 name_len;
    char name[64];
};

struct c4_fw_build {
    bool present;
    u32 meta_start_addr;
    bool has_git;
    u32 git_sha_len;
    char git_sha[64];
};

struct c4_fw_func {
    u32 va_start;
    u32 va_end;
};

struct c4_fw_core {
    u32 version;
    u32 mcu_regs_addr;
};

struct c4_fw_parsed {
    u32 magic;
    u32 ver_major;
    u32 ver_minor;
    u32 ver_hash;
    u32 entry_end;
    u32 file_size;
    u32 entry_count;
    struct c4_fw_entry entries[FW_MAX_ENTRIES];
    u32 iface_count;
    struct c4_fw_iface ifaces[FW_MAX_IFACES];
    int shared_idx;
    u32 config_count;
    struct c4_fw_config configs[FW_MAX_CONFIGS];
    u32 tb_count;
    struct c4_fw_tb tbs[FW_MAX_TBS];
    u32 timeline_count;
    struct c4_fw_timeline timelines[FW_MAX_TIMELINES];
    struct c4_fw_build build;
    u32 func_count;
    struct c4_fw_func funcs[FW_MAX_FUNCS];
    u32 cd_count;
    struct c4_fw_core cds[FW_MAX_CORE_DUMPS];
    u32 unknown_count;
    u32 unknown_types[FW_MAX_UNKNOWN];
    int err;
    const char *errmsg;
};

struct c4_test {
    void __iomem *base;
    int irq_job;
    int irq_mmu;
    bool job_irq_req;
    bool mmu_irq_req;
    atomic_t job_irq_count;
    atomic_t mmu_irq_count;
    atomic_t all_irq_count;
    unsigned int passed;
    unsigned int failures;
    unsigned int alloc_fail;

    struct c4_mem tables;      /* order-4, 16 pages: p0..p8 used */
    struct c4_mem iface[8];
    bool iface_alloc[8];
    struct c4_mem guards[7];
    unsigned int guard_count;
    struct c4_mem fwcopy;      /* order-7, mutable copy for negative parse */
    const u8 *fw;
    u32 fw_len;

    struct c4_fw_parsed fw_parsed;
    struct c4_fw_parsed fw_neg;
};

static struct c4_test c4_dev;
static struct c4_test *c4_ctx;

static inline u32 c4_rd32(struct c4_test *t, u32 off)
{
    return readl(t->base + off);
}

static inline void c4_wr32(struct c4_test *t, u32 off, u32 val)
{
    writel(val, t->base + off);
}

static inline u32 c4_rd_ctrl(struct c4_test *t, u32 off)
{
    return c4_rd32(t, C3_CTRL_BASE + off);
}

static inline void c4_wr_ctrl(struct c4_test *t, u32 off, u32 val)
{
    c4_wr32(t, C3_CTRL_BASE + off, val);
}

static u64 c4_as_rd64(struct c4_test *t, u32 as, u32 reg)
{
    u64 lo = c4_rd32(t, REG_MMU_AS_BASE(as) + reg);
    u64 hi = c4_rd32(t, REG_MMU_AS_BASE(as) + reg + 4);

    return lo | (hi << 32);
}

static void c4_as_wr64(struct c4_test *t, u32 as, u32 reg, u64 val)
{
    c4_wr32(t, REG_MMU_AS_BASE(as) + reg, (u32)val);
    c4_wr32(t, REG_MMU_AS_BASE(as) + reg + 4, (u32)(val >> 32));
}

static inline u32 c4_glb_version_major(u32 v)
{
    return (v >> 24) & 0xFFu;
}

static inline u32 c4_glb_version_minor(u32 v)
{
    return (v >> 16) & 0xFFu;
}

static bool c4_glb_version_supported(u32 v)
{
    if (v == 0) {
        return false;
    }
    if (c4_glb_version_major(v) < 3) {
        return false;
    }
    if (c4_glb_version_major(v) == 3 && c4_glb_version_minor(v) < 2) {
        return false;
    }
    return true;
}

static inline u32 c4_get32(const u8 *p)
{
    u32 v;

    __builtin_memcpy(&v, p, 4);
    return v;
}

static inline void c4_put32(u8 *p, u32 v)
{
    __builtin_memcpy(p, &v, 4);
}

static void c4_pass(struct c4_test *t, const char *name)
{
    t->passed++;
    pr_info("C4-TEST: PASS %s\n", name);
}

static void c4_fail(struct c4_test *t, const char *name, u64 got, u64 expect)
{
    t->failures++;
    pr_info("C4-TEST: FAIL %s got=0x%llx expect=0x%llx\n", name,
            (unsigned long long)got, (unsigned long long)expect);
}

static void c4_check32(struct c4_test *t, const char *name, u32 got, u32 expect)
{
    if (got == expect) {
        c4_pass(t, name);
    } else {
        c4_fail(t, name, got, expect);
    }
}

static void c4_check64(struct c4_test *t, const char *name, u64 got, u64 expect)
{
    if (got == expect) {
        c4_pass(t, name);
    } else {
        c4_fail(t, name, got, expect);
    }
}

static void c4_check_true(struct c4_test *t, const char *name, bool cond)
{
    if (cond) {
        c4_pass(t, name);
    } else {
        c4_fail(t, name, 0, 1);
    }
}

static int c4_alloc(struct c4_test *t, struct c4_mem *m, unsigned int order)
{
    m->order = order;
    m->page = alloc_pages(GFP_KERNEL | __GFP_ZERO, order);
    if (!m->page) {
        t->alloc_fail++;
        pr_info("C4-TEST: FAIL alloc order=%u\n", order);
        return -ENOMEM;
    }
    m->va = page_address(m->page);
    m->pa = page_to_phys(m->page);
    if (!m->va) {
        t->alloc_fail++;
        return -ENOMEM;
    }
    return 0;
}

static void c4_free(struct c4_mem *m)
{
    if (m->page) {
        __free_pages(m->page, m->order);
        m->page = NULL;
        m->va = NULL;
    }
}

static void c4_tbl_inval(u64 *tbl)
{
    unsigned int i;

    for (i = 0; i < MMU_ENTRIES_; i++) {
        WRITE_ONCE(tbl[i], ENTRY_IS_INVAL);
    }
}

static u64 c4_make_pte(phys_addr_t pa)
{
    return ((u64)pa & PAGE_MASK_4K) | ENTRY_ACCESS_BIT | ENTRY_IS_PTE;
}

static u64 c4_make_ate(phys_addr_t pa, u32 level, u32 access, bool af)
{
    u64 entry = ((u64)pa & PA_MASK48);

    entry |= ((u64)(access & 3u) << 6);
    entry |= SHARE_INNER_BITS;
    if (af) {
        entry |= ENTRY_ACCESS_BIT;
    }
    entry |= (level == 3) ? ENTRY_IS_ATE_L3 : ENTRY_IS_ATE_L02;
    return entry;
}

static u32 c4_idx2(u64 va)
{
    return (u32)((va >> 21) & 0x1FF);
}

static u32 c4_idx3(u64 va)
{
    return (u32)((va >> 12) & 0x1FF);
}

static u32 c4_allow_add(struct c4_test *t, phys_addr_t pa, u32 pages,
                        u32 flags)
{
    c4_wr_ctrl(t, C3_CTRL_ALLOW_PA_LO, (u32)pa);
    c4_wr_ctrl(t, C3_CTRL_ALLOW_PA_HI, (u32)(pa >> 32));
    c4_wr_ctrl(t, C3_CTRL_ALLOW_PAGES, pages);
    c4_wr_ctrl(t, C3_CTRL_ALLOW_FLAGS, flags);
    c4_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_ALLOW_ADD);
    return c4_rd_ctrl(t, C3_CTRL_STATUS);
}

static void c4_program_as(struct c4_test *t, u32 as, phys_addr_t pgd,
                          u64 transcfg)
{
    c4_as_wr64(t, as, AS_TRANSCFG_LO, transcfg);
    c4_as_wr64(t, as, AS_TRANSTAB_LO,
               (u64)pgd & AS_TRANSTAB_BASE_MASK);
    c4_as_wr64(t, as, AS_MEMATTR_LO, MEMATTR_TEST_VAL);
    c4_wr32(t, REG_MMU_AS_BASE(as) + AS_COMMAND, AS_CMD_UPDATE);
}

static void c4_stage_set(struct c4_test *t, const u8 *data, u32 len)
{
    u32 words[16];
    u32 nwords, i;

    if (len > 64) {
        len = 64;
    }
    for (i = 0; i < 16; i++) {
        words[i] = 0;
    }
    for (i = 0; i < len; i++) {
        words[i / 4] |= ((u32)data[i]) << ((i % 4) * 8);
    }
    nwords = (len + 3) / 4;
    for (i = 0; i < nwords; i++) {
        c4_wr_ctrl(t, C3_CTRL_STAGE(i), words[i]);
    }
}

static void c4_stage_get(struct c4_test *t, u8 *data, u32 len)
{
    u32 words[16];
    u32 nwords, i;

    if (len > 64) {
        len = 64;
    }
    nwords = (len + 3) / 4;
    for (i = 0; i < nwords; i++) {
        words[i] = c4_rd_ctrl(t, C3_CTRL_STAGE(i));
    }
    for (i = 0; i < len; i++) {
        data[i] = (u8)((words[i / 4] >> ((i % 4) * 8)) & 0xFF);
    }
}

static u32 c4_dma(struct c4_test *t, u32 as, u64 va, u32 op,
                  const u8 *data, u8 *out, u32 len)
{
    u32 st;

    c4_wr_ctrl(t, C3_CTRL_AS_SELECT, as);
    c4_wr_ctrl(t, C3_CTRL_VA_LO, (u32)va);
    c4_wr_ctrl(t, C3_CTRL_VA_HI, (u32)(va >> 32));
    c4_wr_ctrl(t, C3_CTRL_DMA_OP, op);
    c4_wr_ctrl(t, C3_CTRL_DMA_LEN, len);
    if (op == C3_DMA_OP_WRITE) {
        c4_stage_set(t, data, len);
    }
    c4_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_DMA);
    st = c4_rd_ctrl(t, C3_CTRL_STATUS);
    if (st == C3_OK && op == C3_DMA_OP_READ && out) {
        c4_stage_get(t, out, len);
    }
    return st;
}

static bool c4_page_is(const void *va, u8 val, u32 len)
{
    const u8 *p = va;
    u32 i;

    for (i = 0; i < len; i++) {
        if (p[i] != val) {
            return false;
        }
    }
    return true;
}

static bool c4_buf_eq(const void *a, const void *b, u32 len)
{
    const u8 *pa = a;
    const u8 *pb = b;
    u32 i;

    for (i = 0; i < len; i++) {
        if (pa[i] != pb[i]) {
            return false;
        }
    }
    return true;
}

static bool c4_streq(const char *a, const char *b)
{
    u32 i = 0;

    while (a[i] != '\0' || b[i] != '\0') {
        if (a[i] != b[i]) {
            return false;
        }
        i++;
    }
    return true;
}

static u64 c4_fnv1a64(const u8 *data, u32 len)
{
    u64 h = 0xcbf29ce484222325ULL;
    u32 i;

    for (i = 0; i < len; i++) {
        h ^= data[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

static u32 c4_sh_rd32(struct c4_test *t, u64 va)
{
    u32 v;
    u64 off = va - VA_SHARED;

    if (!t->iface[7].va || off + 4 > 12ULL * PAGE_SIZE_4K) {
        return 0xDEADBEEFu;
    }
    mb();
    v = READ_ONCE(*(volatile u32 *)((u8 *)t->iface[7].va + off));
    return v;
}

static void c4_sh_wr32(struct c4_test *t, u64 va, u32 val)
{
    u64 off = va - VA_SHARED;

    if (!t->iface[7].va || off + 4 > 12ULL * PAGE_SIZE_4K) {
        return;
    }
    WRITE_ONCE(*(volatile u32 *)((u8 *)t->iface[7].va + off), val);
    mb();
}

static void c4_cstr_soft(const u8 *src, u32 avail, char *dst, u32 dstsz,
                         u32 *out_len)
{
    u32 i;
    u32 n;

    for (i = 0; i < avail; i++) {
        if (src[i] == 0) {
            break;
        }
    }
    if (out_len) {
        *out_len = i;
    }
    n = i;
    if (n >= dstsz) {
        n = dstsz - 1;
    }
    if (n) {
        memcpy(dst, src, n);
    }
    dst[n] = '\0';
}

static bool c4_is_hex(u8 c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

static int c4_fw_err(struct c4_fw_parsed *p, int code, const char *msg)
{
    p->err = code;
    p->errmsg = msg;
    return code;
}

static int c4_parse_fw(const u8 *data, u32 len, struct c4_fw_parsed *p)
{
    u32 magic, ver_hash, entry_end, offset;
    u8 ver_minor, ver_major;

    memset(p, 0, sizeof(*p));
    p->shared_idx = -1;
    p->file_size = len;
    p->errmsg = "";
    if (len < FW_HDR_LENGTH) {
        return c4_fw_err(p, -EINVAL, "Firmware too small");
    }
    magic = c4_get32(data + 0);
    p->magic = magic;
    if (magic != FW_HDR_MAGIC) {
        return c4_fw_err(p, -EINVAL, "Incorrect firmware magic");
    }
    ver_minor = data[4];
    ver_major = data[5];
    p->ver_major = ver_major;
    p->ver_minor = ver_minor;
    if (ver_major != 0 || ver_minor != 3) {
        return c4_fw_err(p, -EINVAL, "Firmware header version not understood");
    }
    ver_hash = c4_get32(data + 8);
    p->ver_hash = ver_hash;
    entry_end = c4_get32(data + 0x10);
    p->entry_end = entry_end;
    if (entry_end > len) {
        return c4_fw_err(p, -EINVAL, "Firmware image is truncated");
    }
    if (entry_end < FW_HDR_LENGTH) {
        return c4_fw_err(p, -EINVAL, "Entry table ends before header");
    }

    offset = FW_HDR_LENGTH;
    while (offset < entry_end) {
        u32 header_word, type, size;
        bool updatable, optional;
        const u8 *pl;
        u32 plen;
        struct c4_fw_entry *ent;

        if ((offset % 4) != 0) {
            return c4_fw_err(p, -EINVAL, "Entry not 32-bit aligned");
        }
        if (offset + 4 > entry_end) {
            return c4_fw_err(p, -EINVAL, "Entry header truncated");
        }
        header_word = c4_get32(data + offset);
        type = header_word & 0xFFu;
        size = (header_word >> 8) & 0xFFu;
        updatable = ((header_word >> 30) & 1u) != 0;
        optional = ((header_word >> 31) & 1u) != 0;
        if (size < 4) {
            return c4_fw_err(p, -EINVAL, "Size field too small");
        }
        if ((size % 4) != 0) {
            return c4_fw_err(p, -EINVAL, "Entry not 32-bit aligned");
        }
        if (offset + size > entry_end) {
            return c4_fw_err(p, -EINVAL, "Entry crosses entry table end");
        }
        if (offset + size > len) {
            return c4_fw_err(p, -EINVAL, "Entry crosses image end");
        }
        if (p->entry_count >= FW_MAX_ENTRIES) {
            return c4_fw_err(p, -EINVAL, "Too many entries");
        }
        ent = &p->entries[p->entry_count++];
        ent->offset = offset;
        ent->header = header_word;
        ent->type = type;
        ent->size = size;
        ent->updatable = updatable;
        ent->optional = optional;

        pl = data + offset + 4;
        plen = size - 4;

        if (type == FW_TYPE_INTERFACE) {
            u32 flags, vstart, vend, dstart, dend, vexec;
            struct c4_fw_iface *it;
            u32 nul, vex_off;

            if (plen < 0x14u + 4u) {
                return c4_fw_err(p, -EINVAL, "Interface entry too short");
            }
            flags = c4_get32(pl + 0);
            vstart = c4_get32(pl + 4);
            vend = c4_get32(pl + 8);
            dstart = c4_get32(pl + 12);
            dend = c4_get32(pl + 16);
            if (dend < dstart) {
                return c4_fw_err(p, -EINVAL, "data_end < data_start");
            }
            if (vend < vstart) {
                return c4_fw_err(p, -EINVAL, "virtual_end < virtual_start");
            }
            if (dend > len) {
                return c4_fw_err(p, -EINVAL, "data_end beyond image");
            }
            if ((vstart & 0xFFFu) || (vend & 0xFFFu)) {
                return c4_fw_err(p, -EINVAL,
                                 "virtual addresses not page aligned");
            }
            if ((flags & ~FW_SUPPORTED_FLAGS) != 0) {
                return c4_fw_err(p, -EINVAL, "unsupported interface flags");
            }
            for (nul = 0; nul < plen - 0x14u; nul++) {
                if (pl[0x14u + nul] == 0) {
                    break;
                }
            }
            if (nul == plen - 0x14u) {
                return c4_fw_err(p, -EINVAL, "name is not NUL-terminated");
            }
            vex_off = 0x14u + nul + 1u;
            if (plen < vex_off + 4u) {
                return c4_fw_err(p, -EINVAL,
                                 "entry too short for virtual_exe_start");
            }
            vexec = c4_get32(pl + vex_off);
            if (p->iface_count >= FW_MAX_IFACES) {
                return c4_fw_err(p, -EINVAL, "Too many interfaces");
            }
            it = &p->ifaces[p->iface_count];
            memset(it, 0, sizeof(*it));
            it->flags = flags;
            it->vstart = vstart;
            it->vend = vend;
            it->dstart = dstart;
            it->dend = dend;
            it->vexec = vexec;
            it->npages = (vend - vstart) >> 12;
            it->cache_mode = flags & (3u << 3);
            it->prot = (flags & (1u << 5)) != 0;
            it->shared = (vstart == (u32)C4_GLB_SHARED_VA);
            it->name_len = nul;
            {
                u32 nb = nul;

                if (nb > sizeof(it->name) - 1) {
                    nb = sizeof(it->name) - 1;
                }
                if (nb) {
                    memcpy(it->name, pl + 0x14u, nb);
                }
                it->name[nb] = '\0';
            }
            if (it->shared) {
                p->shared_idx = (int)p->iface_count;
            }
            p->iface_count++;
        } else if (type == FW_TYPE_CONFIGURATION) {
            struct c4_fw_config *cf;

            if (plen < 0xCu + 4u) {
                return c4_fw_err(p, -EINVAL,
                                 "Configuration option entry too short");
            }
            if (p->config_count >= FW_MAX_CONFIGS) {
                return c4_fw_err(p, -EINVAL, "Too many configurations");
            }
            cf = &p->configs[p->config_count++];
            memset(cf, 0, sizeof(*cf));
            cf->address = c4_get32(pl + 0);
            cf->min_val = c4_get32(pl + 4);
            cf->max_val = c4_get32(pl + 8);
            cf->updatable = updatable;
            c4_cstr_soft(pl + 0xCu, plen - 0xCu, cf->name,
                         sizeof(cf->name), &cf->name_len);
        } else if (type == FW_TYPE_TRACE_BUFFER) {
            struct c4_fw_tb *tb;

            if (plen < 0x1Cu + 4u) {
                return c4_fw_err(p, -EINVAL,
                                 "Trace Buffer entry too short");
            }
            if (p->tb_count >= FW_MAX_TBS) {
                return c4_fw_err(p, -EINVAL, "Too many trace buffers");
            }
            tb = &p->tbs[p->tb_count++];
            memset(tb, 0, sizeof(*tb));
            tb->type = c4_get32(pl + 0);
            tb->size_addr = c4_get32(pl + 4);
            tb->insert_addr = c4_get32(pl + 8);
            tb->extract_addr = c4_get32(pl + 12);
            tb->data_addr = c4_get32(pl + 16);
            tb->trace_enable = c4_get32(pl + 20);
            tb->enable_count = c4_get32(pl + 24);
            tb->updatable = updatable;
            c4_cstr_soft(pl + 0x1Cu, plen - 0x1Cu, tb->name,
                         sizeof(tb->name), &tb->name_len);
        } else if (type == FW_TYPE_TIMELINE) {
            u32 dstart, dsize;
            struct c4_fw_timeline *tl;

            if (plen < 0x8u + 4u) {
                return c4_fw_err(p, -EINVAL,
                                 "Timeline metadata entry too short");
            }
            dstart = c4_get32(pl + 0);
            dsize = c4_get32(pl + 4);
            if ((u64)dstart + (u64)dsize > (u64)len) {
                return c4_fw_err(p, -EINVAL,
                                 "timeline metadata data_end beyond image");
            }
            if (p->timeline_count >= FW_MAX_TIMELINES) {
                return c4_fw_err(p, -EINVAL, "Too many timelines");
            }
            tl = &p->timelines[p->timeline_count++];
            memset(tl, 0, sizeof(*tl));
            tl->data_start = dstart;
            tl->data_size = dsize;
            c4_cstr_soft(pl + 8, plen - 8, tl->name, sizeof(tl->name),
                         &tl->name_len);
        } else if (type == FW_TYPE_BUILD_INFO) {
            u32 meta, end, rlen, pos, i;
            bool found = false;
            static const u8 pat[9] = {
                'g', 'i', 't', '_', 's', 'h', 'a', ':', ' '
            };

            if (plen < 4u + 4u) {
                return c4_fw_err(p, -EINVAL,
                                 "Build info metadata entry too short");
            }
            meta = c4_get32(pl + 0);
            if (meta >= len) {
                return c4_fw_err(p, -EINVAL,
                                 "build-info meta_start_addr outside image");
            }
            p->build.present = true;
            p->build.meta_start_addr = meta;
            end = meta;
            while (end < len && data[end] != 0) {
                end++;
            }
            rlen = end - meta;
            for (pos = 0; pos + 9 <= rlen; pos++) {
                u32 j;

                for (j = 0; j < 9; j++) {
                    if (data[meta + pos + j] != pat[j]) {
                        break;
                    }
                }
                if (j == 9) {
                    found = true;
                    break;
                }
            }
            if (found) {
                const u8 *tail = data + meta + pos + 9;
                u32 tail_len = rlen - pos - 9;
                u32 outn = 0;

                if (tail_len >= FW_BUILD_GIT_SHA_LEN + 1) {
                    for (i = 0; i < FW_BUILD_GIT_SHA_LEN &&
                                i < tail_len; i++) {
                        if (!c4_is_hex(tail[i])) {
                            break;
                        }
                        if (outn < sizeof(p->build.git_sha) - 1) {
                            p->build.git_sha[outn++] = (char)tail[i];
                        }
                    }
                    if (i < tail_len &&
                        (tail[i] == ' ' || tail[i] == '+')) {
                        if (outn < sizeof(p->build.git_sha) - 1) {
                            p->build.git_sha[outn++] =
                                (char)tail[i];
                        }
                    }
                    p->build.has_git = true;
                    p->build.git_sha_len = outn;
                    p->build.git_sha[outn] = '\0';
                }
            }
        } else if (type == FW_TYPE_FUNC_CALL_LIST) {
            if (plen < 0x8u + 4u) {
                return c4_fw_err(p, -EINVAL,
                                 "Function call list entry too short");
            }
            if (p->func_count >= FW_MAX_FUNCS) {
                return c4_fw_err(p, -EINVAL, "Too many func call lists");
            }
            p->funcs[p->func_count].va_start = c4_get32(pl + 0);
            p->funcs[p->func_count].va_end = c4_get32(pl + 4);
            p->func_count++;
        } else if (type == FW_TYPE_CORE_DUMP) {
            u32 version_word, version;

            if (plen < 4u + 4u) {
                return c4_fw_err(p, -EINVAL, "Core dump entry too short");
            }
            version_word = c4_get32(pl + 0);
            version = version_word & 0xFFFFu;
            if (version != FW_CORE_DUMP_VERSION) {
                return c4_fw_err(p, -EPERM,
                                 "Unsupported core dump data version");
            }
            if (p->cd_count >= FW_MAX_CORE_DUMPS) {
                return c4_fw_err(p, -EINVAL, "Too many core dumps");
            }
            p->cds[p->cd_count].version = version;
            p->cds[p->cd_count].mcu_regs_addr = c4_get32(pl + 4);
            p->cd_count++;
        } else {
            if (!optional) {
                return c4_fw_err(p, -EINVAL,
                                 "Unsupported non-optional entry type");
            }
            if (p->unknown_count < FW_MAX_UNKNOWN) {
                p->unknown_types[p->unknown_count++] = type;
            }
        }
        offset += size;
    }
    if (offset != entry_end) {
        return c4_fw_err(p, -EINVAL,
                         "Entry table ended at unexpected offset");
    }
    if (p->shared_idx < 0) {
        return c4_fw_err(p, -EINVAL, "Shared interface region not found");
    }
    return 0;
}

struct c4_golden_entry {
    u32 off;
    u32 hdr;
    u32 type;
    u32 size;
    bool upd;
    bool opt;
};

static const struct c4_golden_entry c4_golden_entries[] = {
    { 20,  0x00002000u, 0, 32, false, false },
    { 52,  0x00002000u, 0, 32, false, false },
    { 84,  0x00002000u, 0, 32, false, false },
    { 116, 0x00002000u, 0, 32, false, false },
    { 148, 0x00002000u, 0, 32, false, false },
    { 180, 0x00002000u, 0, 32, false, false },
    { 212, 0x00002000u, 0, 32, false, false },
    { 244, 0x00002000u, 0, 32, false, false },
    { 276, 0x80003c01u, 1, 60, false, true },
    { 336, 0x80003c01u, 1, 60, false, true },
    { 396, 0x80003801u, 1, 56, false, true },
    { 452, 0xc0002001u, 1, 32, true,  true },
    { 484, 0x80001801u, 1, 24, false, true },
    { 508, 0x80002803u, 3, 40, false, true },
    { 548, 0x80003003u, 3, 48, false, true },
    { 596, 0xc0002803u, 3, 40, true,  true },
    { 636, 0x80002c03u, 3, 44, false, true },
    { 680, 0xc0002c03u, 3, 44, true,  true },
    { 724, 0xc0003403u, 3, 52, true,  true },
    { 776, 0xc0003403u, 3, 52, true,  true },
    { 828, 0xc0002c03u, 3, 44, true,  true },
    { 872, 0x80001007u, 7, 16, false, true },
    { 888, 0x80000c06u, 6, 12, false, true },
    { 900, 0x80001405u, 5, 20, false, true },
    { 920, 0x80000c09u, 9, 12, false, true },
    { 932, 0x80001c04u, 4, 28, false, true },
};

struct c4_golden_iface {
    u32 flags;
    u32 vstart;
    u32 vend;
    u32 dstart;
    u32 dend;
    u32 vexec;
    u32 npages;
    u32 cache;
    bool prot;
    bool shared;
};

static const struct c4_golden_iface c4_golden_ifaces[] = {
    { 0x9u, 0x00400000u, 0x00401000u, 4288, 4416, 0x00400000u, 1, 8, false, false },
    { 0x9u, 0x00401000u, 0x00403000u, 4416, 9716, 0x00401000u, 2, 8, false, false },
    { 0x9u, 0x00000000u, 0x00001000u, 4288, 4416, 0x00000000u, 1, 8, false, false },
    { 0xdu, 0x00800000u, 0x00820000u, 9716, 94760, 0x00800000u, 32, 8, false, false },
    { 0x8000000bu, 0x02000000u, 0x02040000u, 94760, 279904, 0x02000000u, 64, 8, false, false },
    { 0x80000009u, 0x01000000u, 0x01040000u, 94760, 279904, 0x01000000u, 64, 8, false, false },
    { 0x2bu, 0x03000000u, 0x03040000u, 0, 0, 0x03000000u, 64, 8, true, false },
    { 0xc000001bu, 0x04000000u, 0x0400c000u, 282624, 290816, 0x04000000u, 12, 24, false, true },
};

struct c4_golden_cfg {
    u32 addr;
    u32 minv;
    u32 maxv;
    bool upd;
    const char *name;
};

static const struct c4_golden_cfg c4_golden_configs[] = {
    { 4198400, 0, 7, false, "Compute iterator suspend stage skip mask" },
    { 4198404, 0, 7, false, "Fragment iterator suspend stage skip mask" },
    { 4198408, 0, 7, false, "Tiler iterator suspend stage skip mask" },
    { 4203612, 0, 3, true, "Log verbosity" },
    { 4198412, 0, 0xFFFFFFFFu, false, "WA_CFG0" },
};

struct c4_golden_tb {
    u32 type;
    u32 size_addr;
    u32 insert_addr;
    u32 extract_addr;
    u32 data_addr;
    u32 enable;
    u32 count;
    bool upd;
    const char *name;
};

static const struct c4_golden_tb c4_golden_tbs[] = {
    { 0, 4198416, 4198420, 4198424, 4198428, 4198432, 0, false, "fwutf" },
    { 1, 4198432, 4198436, 4198440, 4198444, 4198448, 4, false, "firmware trace" },
    { 1, 4198452, 4198456, 4198460, 4198464, 4203616, 16, true, "fwlog" },
    { 0, 4198468, 4198472, 4198476, 4198480, 4198484, 51, false, "benchmark" },
    { 0, 4198492, 4198496, 4198500, 4198504, 4203620, 1, true, "timeline" },
    { 1, 4198508, 4198512, 4198516, 4198520, 4203624, 2, true, "debug monitor in" },
    { 1, 4198524, 4198528, 4198532, 4198536, 4203628, 2, true, "debug monitor out" },
    { 0, 4198540, 4198544, 4198548, 4198552, 4203632, 1, true, "gpu_metrics" },
};

static void c4_check_parser_golden(struct c4_test *t)
{
    struct c4_fw_parsed *p = &t->fw_parsed;
    bool ok;
    u32 i;

    c4_check32(t, "fw_size", p->file_size, 290816);
    c4_check32(t, "fw_magic", p->magic, FW_HDR_MAGIC);
    c4_check32(t, "fw_ver_minor", p->ver_minor, 3);
    c4_check32(t, "fw_ver_major", p->ver_major, 0);
    c4_check32(t, "fw_ver_hash", p->ver_hash, 0x02050000u);
    c4_check32(t, "fw_entry_end", p->entry_end, 960);
    c4_check32(t, "fw_entry_count", p->entry_count, 26);
    c4_check32(t, "fw_iface_count", p->iface_count, 8);
    c4_check32(t, "fw_shared_idx", (u32)p->shared_idx, 7);
    c4_check32(t, "fw_config_count", p->config_count, 5);
    c4_check32(t, "fw_tb_count", p->tb_count, 8);
    c4_check32(t, "fw_timeline_count", p->timeline_count, 1);
    c4_check32(t, "fw_func_count", p->func_count, 1);
    c4_check32(t, "fw_core_dump_count", p->cd_count, 1);
    c4_check32(t, "fw_unknown_count", p->unknown_count, 1);
    c4_check32(t, "fw_unknown_type", p->unknown_count ?
               p->unknown_types[0] : 0xFFFFFFFFu, 5);

    ok = true;
    for (i = 0; i < 26 && i < p->entry_count; i++) {
        const struct c4_fw_entry *e = &p->entries[i];
        const struct c4_golden_entry *g = &c4_golden_entries[i];

        if (e->offset != g->off || e->header != g->hdr ||
            e->type != g->type || e->size != g->size ||
            e->updatable != g->upd || e->optional != g->opt) {
            ok = false;
            pr_info("C4-TEST: DETAIL entry %u off=%u hdr=0x%x mismatch\n",
                    i, e->offset, e->header);
        }
    }
    c4_check_true(t, "golden_entries_26", ok);

    ok = true;
    for (i = 0; i < 8 && i < p->iface_count; i++) {
        const struct c4_fw_iface *it = &p->ifaces[i];
        const struct c4_golden_iface *g = &c4_golden_ifaces[i];

        if (it->flags != g->flags || it->vstart != g->vstart ||
            it->vend != g->vend || it->dstart != g->dstart ||
            it->dend != g->dend || it->vexec != g->vexec ||
            it->npages != g->npages || it->cache_mode != g->cache ||
            it->prot != g->prot || it->shared != g->shared ||
            it->name_len != 0) {
            ok = false;
            pr_info("C4-TEST: DETAIL iface %u flags=0x%x va=0x%x..0x%x "
                    "data=%u..%u mismatch\n", i, it->flags, it->vstart,
                    it->vend, it->dstart, it->dend);
        }
    }
    c4_check_true(t, "golden_interfaces_8", ok);
    c4_check32(t, "golden_shared_iface_npages", p->shared_idx >= 0 ?
               p->ifaces[p->shared_idx].npages : 0, 12);
    c4_check32(t, "golden_shared_iface_vstart", p->shared_idx >= 0 ?
               p->ifaces[p->shared_idx].vstart : 0, 0x04000000u);

    ok = true;
    for (i = 0; i < 5 && i < p->config_count; i++) {
        const struct c4_fw_config *c = &p->configs[i];
        const struct c4_golden_cfg *g = &c4_golden_configs[i];

        if (c->address != g->addr || c->min_val != g->minv ||
            c->max_val != g->maxv || c->updatable != g->upd ||
            !c4_streq(c->name, g->name)) {
            ok = false;
            pr_info("C4-TEST: DETAIL config %u addr=%u name=%s mismatch\n",
                    i, c->address, c->name);
        }
    }
    c4_check_true(t, "golden_configs_5", ok);

    ok = true;
    for (i = 0; i < 8 && i < p->tb_count; i++) {
        const struct c4_fw_tb *b = &p->tbs[i];
        const struct c4_golden_tb *g = &c4_golden_tbs[i];

        if (b->type != g->type || b->size_addr != g->size_addr ||
            b->insert_addr != g->insert_addr ||
            b->extract_addr != g->extract_addr ||
            b->data_addr != g->data_addr || b->trace_enable != g->enable ||
            b->enable_count != g->count || b->updatable != g->upd ||
            !c4_streq(b->name, g->name)) {
            ok = false;
            pr_info("C4-TEST: DETAIL trace_buffer %u name=%s mismatch\n",
                    i, b->name);
        }
    }
    c4_check_true(t, "golden_trace_buffers_8", ok);

    ok = (p->timeline_count == 1) &&
         (p->timelines[0].data_start == 1052) &&
         (p->timelines[0].data_size == 3235) &&
         c4_streq(p->timelines[0].name, "timeline_header");
    c4_check_true(t, "golden_timeline", ok);

    ok = p->build.present && p->build.has_git &&
         p->build.meta_start_addr == 960 &&
         c4_streq(p->build.git_sha,
                  "82671e4adc0692a4700070ac9b4b8b0a6d637c52 ");
    c4_check_true(t, "golden_build_info", ok);

    ok = (p->func_count == 1) &&
         (p->funcs[0].va_start == 4202164) &&
         (p->funcs[0].va_end == 4203612);
    c4_check_true(t, "golden_func_call_list", ok);

    ok = (p->cd_count == 1) && (p->cds[0].version == 1) &&
         (p->cds[0].mcu_regs_addr == 33751072);
    c4_check_true(t, "golden_core_dump", ok);

    c4_check64(t, "golden_fnv64_whole",
               c4_fnv1a64(t->fw, t->fw_len), 0x712ae5fbc117a0aaULL);
    c4_check64(t, "golden_fnv64_shared",
               c4_fnv1a64(t->fw + 282624, 8192),
               0x26f826c6acfb9a74ULL);
    c4_check64(t, "golden_fnv64_timeline",
               c4_fnv1a64(t->fw + 1052, 3235),
               0x6e00ebf2c44f00a4ULL);
    c4_check64(t, "golden_fnv64_shared_p1",
               c4_fnv1a64(t->fw + 282624 + 4096, 1280),
               0xff7bf81a038f75cdULL);
}

static void c4_parse_expect(struct c4_test *t, const char *name, u32 len,
                            int expect)
{
    int rc = c4_parse_fw((const u8 *)t->fwcopy.va, len, &t->fw_neg);

    if ((expect == 0 && rc == 0) || (expect != 0 && rc == expect)) {
        c4_pass(t, name);
    } else {
        t->failures++;
        pr_info("C4-TEST: FAIL %s rc=%d expect=%d msg=%s\n", name, rc,
                expect, t->fw_neg.errmsg ? t->fw_neg.errmsg : "");
    }
}

static void c4_mut32_expect(struct c4_test *t, const char *name, u32 off,
                            u32 newv, int expect)
{
    u8 *base = t->fwcopy.va;
    u32 old = c4_get32(base + off);

    c4_put32(base + off, newv);
    mb();
    c4_parse_expect(t, name, t->fw_len, expect);
    c4_put32(base + off, old);
    mb();
}

static void c4_mut8_expect(struct c4_test *t, const char *name, u32 off,
                           u8 newv, int expect)
{
    u8 *base = t->fwcopy.va;
    u8 old = base[off];

    base[off] = newv;
    mb();
    c4_parse_expect(t, name, t->fw_len, expect);
    base[off] = old;
    mb();
}

static void c4_run_parser_tests(struct c4_test *t)
{
    int rc;

    rc = c4_parse_fw(t->fw, t->fw_len, &t->fw_parsed);
    c4_check32(t, "parser_positive_rc", (u32)rc, 0);
    if (rc != 0) {
        pr_info("C4-TEST: DETAIL parser positive failed: %s\n",
                t->fw_parsed.errmsg ? t->fw_parsed.errmsg : "");
        return;
    }
    c4_check_parser_golden(t);

    memcpy(t->fwcopy.va, t->fw, t->fw_len);
    mb();
    c4_parse_expect(t, "parser_short_header", 16, -EINVAL);
    c4_mut32_expect(t, "parser_bad_magic", 0, 0xDEADBEEFu, -EINVAL);
    c4_mut8_expect(t, "parser_bad_major", 5, 1, -EINVAL);
    c4_mut8_expect(t, "parser_bad_minor", 4, 2, -EINVAL);
    c4_mut32_expect(t, "parser_entry_end_gt_len", 0x10,
                    t->fw_len + 4, -EINVAL);
    c4_mut32_expect(t, "parser_entry_end_lt_hdr", 0x10, 0x10, -EINVAL);
    c4_mut32_expect(t, "parser_entry_size_small", 20,
                    0x00000000u, -EINVAL);
    c4_mut32_expect(t, "parser_entry_size_misaligned", 20,
                    0x00000600u, -EINVAL);
    c4_mut32_expect(t, "parser_entry_crosses_end", 932,
                    0x80002004u, -EINVAL);
    c4_mut32_expect(t, "parser_nonopt_unknown", 20,
                    0x00002002u, -EINVAL);
    c4_mut32_expect(t, "parser_iface_data_end_before_start", 40,
                    0u, -EINVAL);
    c4_mut32_expect(t, "parser_iface_data_end_beyond_image", 40,
                    0x7FFFFFF0u, -EINVAL);
    c4_mut32_expect(t, "parser_iface_vstart_unaligned", 28,
                    0x00400004u, -EINVAL);
    c4_mut32_expect(t, "parser_iface_bad_flags", 24,
                    0x00000089u, -EINVAL);
    c4_mut32_expect(t, "parser_iface_too_short", 20,
                    0x00001C00u, -EINVAL);
    c4_mut32_expect(t, "parser_shared_missing", 252,
                    0x03F00000u, -EINVAL);
    c4_mut32_expect(t, "parser_timeline_truncated", 940,
                    0x7FFFFFF0u, -EINVAL);
    c4_mut32_expect(t, "parser_build_meta_oob", 892,
                    0xFFFFFFFFu, -EINVAL);
    c4_mut32_expect(t, "parser_core_bad_version", 924, 2u, -EPERM);
    c4_mut32_expect(t, "parser_opt_unknown_ok", 932,
                    0x80001C05u, 0);
}

extern const u8 c4_fw_blob[];
extern const u8 c4_fw_blob_end[];

#define C4_EXPECT_LOAD_OPS         7330u
#define C4_EXPECT_LOAD_BYTES       469080u

static unsigned int c4_order_for_pages(u32 pages)
{
    unsigned int order = 0;
    u32 n = 1;

    while (n < pages) {
        n <<= 1;
        order++;
    }
    return order;
}

static int c4_alloc_ifaces(struct c4_test *t)
{
    struct c4_fw_parsed *p = &t->fw_parsed;
    u32 i;

    for (i = 0; i < p->iface_count && i < 8; i++) {
        unsigned int order;

        if (p->ifaces[i].prot) {
            continue;
        }
        order = c4_order_for_pages(p->ifaces[i].npages);
        if (c4_alloc(t, &t->iface[i], order) != 0) {
            return -ENOMEM;
        }
        t->iface_alloc[i] = true;
    }
    return 0;
}

static void c4_free_all(struct c4_test *t)
{
    u32 i;

    for (i = 0; i < 8; i++) {
        if (t->iface_alloc[i]) {
            c4_free(&t->iface[i]);
            t->iface_alloc[i] = false;
        }
    }
    for (i = 0; i < t->guard_count; i++) {
        c4_free(&t->guards[i]);
    }
    t->guard_count = 0;
    c4_free(&t->tables);
    c4_free(&t->fwcopy);
}

static u64 *c4_l3_for_l2(u8 *tbase, u32 l2_idx)
{
    switch (l2_idx) {
    case 0:  return (u64 *)(tbase + 3 * PAGE_SIZE_4K);
    case 2:  return (u64 *)(tbase + 4 * PAGE_SIZE_4K);
    case 4:  return (u64 *)(tbase + 5 * PAGE_SIZE_4K);
    case 8:  return (u64 *)(tbase + 6 * PAGE_SIZE_4K);
    case 16: return (u64 *)(tbase + 7 * PAGE_SIZE_4K);
    case 32: return (u64 *)(tbase + 8 * PAGE_SIZE_4K);
    default: return NULL;
    }
}

static void c4_build_tables(struct c4_test *t)
{
    u8 *tbase = t->tables.va;
    phys_addr_t tpa = t->tables.pa;
    u64 *l0 = (u64 *)(tbase + 0 * PAGE_SIZE_4K);
    u64 *l1 = (u64 *)(tbase + 1 * PAGE_SIZE_4K);
    u64 *l2 = (u64 *)(tbase + 2 * PAGE_SIZE_4K);
    struct c4_fw_parsed *p = &t->fw_parsed;
    u32 i, j;

    for (i = 0; i < 9; i++) {
        c4_tbl_inval((u64 *)(tbase + i * PAGE_SIZE_4K));
    }
    WRITE_ONCE(l0[0], c4_make_pte(tpa + 1 * PAGE_SIZE_4K));
    WRITE_ONCE(l1[0], c4_make_pte(tpa + 2 * PAGE_SIZE_4K));
    WRITE_ONCE(l2[0], c4_make_pte(tpa + 3 * PAGE_SIZE_4K));
    WRITE_ONCE(l2[2], c4_make_pte(tpa + 4 * PAGE_SIZE_4K));
    WRITE_ONCE(l2[4], c4_make_pte(tpa + 5 * PAGE_SIZE_4K));
    WRITE_ONCE(l2[8], c4_make_pte(tpa + 6 * PAGE_SIZE_4K));
    WRITE_ONCE(l2[16], c4_make_pte(tpa + 7 * PAGE_SIZE_4K));
    WRITE_ONCE(l2[32], c4_make_pte(tpa + 8 * PAGE_SIZE_4K));

    for (i = 0; i < 8 && i < p->iface_count; i++) {
        u64 l3p;
        u64 *l3;
        u64 vstart = p->ifaces[i].vstart;
        u64 pa = t->iface[i].pa;

        if (!t->iface_alloc[i]) {
            continue;
        }
        l3 = c4_l3_for_l2(tbase, c4_idx2(vstart));
        if (!l3) {
            t->failures++;
            pr_info("C4-TEST: FAIL table_l3_missing iface=%u va=0x%llx\n",
                    i, (unsigned long long)vstart);
            continue;
        }
        for (j = 0; j < p->ifaces[i].npages; j++) {
            u32 idx = c4_idx3(vstart + (u64)j * PAGE_SIZE_4K);

            WRITE_ONCE(l3[idx],
                       c4_make_ate(pa + (u64)j * PAGE_SIZE_4K,
                                   3, 1, true));
        }
        l3p = 0;
        (void)l3p;
    }
    /* Map guard[0] as a data-leaf ATE at VA_GUARD_LEAF for guard faults. */
    {
        u64 *l3_2 = (u64 *)(tbase + 4 * PAGE_SIZE_4K);

        WRITE_ONCE(l3_2[c4_idx3(VA_GUARD_LEAF)],
                   c4_make_ate(t->guards[0].pa, 3, 1, true));
    }
    mb();
}

static int c4_register_allow(struct c4_test *t)
{
    struct c4_fw_parsed *p = &t->fw_parsed;
    int rc = 0;
    u32 i, r;

    r = c4_allow_add(t, t->tables.pa, 16, ALLOW_F_TABLE);
    if (r != C3_OK) {
        pr_info("C4-TEST: FAIL allow_table rc=0x%x\n", r);
        t->failures++;
        rc = -EINVAL;
    }
    for (i = 0; i < 8 && i < p->iface_count; i++) {
        if (!t->iface_alloc[i]) {
            continue;
        }
        r = c4_allow_add(t, t->iface[i].pa, p->ifaces[i].npages,
                         ALLOW_F_DATA);
        if (r != C3_OK) {
            pr_info("C4-TEST: FAIL allow_iface%u rc=0x%x\n", i, r);
            t->failures++;
            rc = -EINVAL;
        }
    }
    for (i = 0; i < t->guard_count; i++) {
        r = c4_allow_add(t, t->guards[i].pa, 1, ALLOW_F_GUARD);
        if (r != C3_OK) {
            pr_info("C4-TEST: FAIL allow_guard%u rc=0x%x\n", i, r);
            t->failures++;
            rc = -EINVAL;
        }
    }
    return rc;
}

static int c4_load_all_fw(struct c4_test *t, u32 *ops_out, u32 *bytes_out)
{
    struct c4_fw_parsed *p = &t->fw_parsed;
    u32 ops = 0, bytes = 0;
    u32 i;

    for (i = 0; i < 8 && i < p->iface_count; i++) {
        u32 dstart, dend, len, off;
        u64 dest;
        const u8 *src;

        if (!t->iface_alloc[i]) {
            continue;
        }
        dstart = p->ifaces[i].dstart;
        dend = p->ifaces[i].dend;
        len = dend - dstart;
        dest = p->ifaces[i].vstart;
        src = t->fw + dstart;
        off = 0;
        while (off < len) {
            u64 cur = dest + off;
            u32 remain = len - off;
            u32 page_rem = (u32)(PAGE_SIZE_4K -
                                 (cur & (PAGE_SIZE_4K - 1)));
            u32 chunk = 64;
            u32 st;

            if (chunk > remain) {
                chunk = remain;
            }
            if (chunk > page_rem) {
                chunk = page_rem;
            }
            st = c4_dma(t, 0, cur, C3_DMA_OP_WRITE, src + off,
                        NULL, chunk);
            if (st != C3_OK) {
                pr_info("C4-TEST: FAIL fw_load iface=%u off=%u "
                        "chunk=%u status=0x%x\n", i, off, chunk, st);
                t->failures++;
                if (ops_out) {
                    *ops_out = ops;
                }
                if (bytes_out) {
                    *bytes_out = bytes;
                }
                return -EIO;
            }
            off += chunk;
            ops++;
            bytes += chunk;
        }
    }
    mb();
    if (ops_out) {
        *ops_out = ops;
    }
    if (bytes_out) {
        *bytes_out = bytes;
    }
    return 0;
}

static bool c4_verify_loaded_ifaces(struct c4_test *t)
{
    struct c4_fw_parsed *p = &t->fw_parsed;
    bool ok = true;
    u32 i;

    mb();
    for (i = 0; i < 8 && i < p->iface_count; i++) {
        const struct c4_fw_iface *it = &p->ifaces[i];
        u32 len = it->dend - it->dstart;

        if (!t->iface_alloc[i]) {
            continue;
        }
        if (!c4_buf_eq(t->iface[i].va, t->fw + it->dstart, len)) {
            ok = false;
            pr_info("C4-TEST: DETAIL iface %u data mismatch len=%u\n",
                    i, len);
        }
    }
    return ok;
}

static bool c4_capability_validate(u32 version, u32 features, u32 input_va,
                                   u32 output_va, u32 group_num,
                                   u32 group_stride, u32 prfcnt_size,
                                   u32 instr_features)
{
    u64 end_of_groups;
    u32 instr_eff;

    (void)features;
    (void)prfcnt_size;
    if (version == 0 || !c4_glb_version_supported(version)) {
        return false;
    }
    if (input_va < 0x04000000u || input_va >= 0x0400C000u) {
        return false;
    }
    if (output_va < 0x04000000u || output_va >= 0x0400C000u) {
        return false;
    }
    if (group_num < 3u || group_num > 31u) {
        return false;
    }
    end_of_groups = 0x1000ULL + (u64)group_num * (u64)group_stride;
    if (end_of_groups > 0xC000ULL) {
        return false;
    }
    if (version >= 0x01010000u) {
        instr_eff = instr_features;
    } else {
        instr_eff = 0;
    }
    (void)instr_eff;
    return true;
}

static bool c4_version_gate_selftest(void)
{
    if (c4_glb_version_supported(0x00000000u)) {
        return false;
    }
    if (c4_glb_version_supported(0x02050000u)) {
        return false;
    }
    if (c4_glb_version_supported(0x02000000u)) {
        return false;
    }
    if (c4_glb_version_supported(0x03010000u)) {
        return false;
    }
    if (!c4_glb_version_supported(0x03020000u)) {
        return false;
    }
    if (!c4_glb_version_supported(0x03020001u)) {
        return false;
    }
    if (!c4_glb_version_supported(0x04000000u)) {
        return false;
    }
    return true;
}

static bool c4_poll_set(struct c4_test *t, u32 off, u32 bit, u32 max_reads,
                        u32 *last)
{
    u32 i, v = 0;

    for (i = 0; i < max_reads; i++) {
        v = c4_rd32(t, off);
        if (v & bit) {
            break;
        }
        mb();
    }
    if (last) {
        *last = v;
    }
    return i < max_reads;
}

static bool c4_poll_mcu_status(struct c4_test *t, u32 want, u32 max_reads,
                               u32 *reads_done)
{
    u32 i, v = 0xFFFFFFFFu;

    for (i = 0; i < max_reads; i++) {
        v = c4_rd32(t, REG_MCU_STATUS);
        if (v == want) {
            break;
        }
        mb();
    }
    if (reads_done) {
        *reads_done = i + 1;
    }
    return i < max_reads;
}

static void c4_run_positive_flow(struct c4_test *t)
{
    struct c4_fw_parsed *p = &t->fw_parsed;
    u32 load_ops = 0, load_bytes = 0;
    u32 st, v, i, tmp;
    u32 base_job_irq;
    u8 sbuf[32], obuf[16];
    bool ok;

    c4_check32(t, "ctrl_magic", c4_rd_ctrl(t, C3_CTRL_MAGIC), C3_MAGIC);
    c4_check32(t, "ctrl_version", c4_rd_ctrl(t, C3_CTRL_VERSION),
               C3_VERSION);
    c4_check32(t, "c4_caps", c4_rd_ctrl(t, C4_CTRL_CAPS),
               C4_CTRL_CAPS_VALUE);
    c4_check32(t, "init_power_state", c4_rd_ctrl(t, C4_CTRL_POWER_STATE),
               0);
    c4_check32(t, "init_mcu_state", c4_rd_ctrl(t, C4_CTRL_MCU_STATE), 0);
    c4_check32(t, "init_fault_mask", c4_rd_ctrl(t, C4_CTRL_FAULT_MASK),
               0);
    c4_check32(t, "init_glb_version",
               c4_rd_ctrl(t, C4_CTRL_GLB_VERSION),
               C4_DEFAULT_GLB_VERSION);
    c4_check32(t, "init_group_num", c4_rd_ctrl(t, C4_CTRL_GROUP_NUM),
               C4_DEFAULT_GROUP_NUM);
    c4_check32(t, "init_glb_input_va",
               c4_rd_ctrl(t, C4_CTRL_GLB_INPUT_VA),
               C4_DEFAULT_INPUT_VA);
    c4_check32(t, "init_glb_output_va",
               c4_rd_ctrl(t, C4_CTRL_GLB_OUTPUT_VA),
               C4_DEFAULT_OUTPUT_VA);
    c4_check32(t, "init_boot_count", c4_rd_ctrl(t, C4_CTRL_BOOT_COUNT),
               0);
    c4_check32(t, "init_doorbell_count",
               c4_rd_ctrl(t, C4_CTRL_DOORBELL_COUNT), 0);
    c4_check32(t, "init_global_ack_count",
               c4_rd_ctrl(t, C4_CTRL_GLOBAL_ACK_COUNT), 0);
    c4_check32(t, "init_power_on_count",
               c4_rd_ctrl(t, C4_CTRL_POWER_ON_COUNT), 0);
    c4_check32(t, "init_power_off_count",
               c4_rd_ctrl(t, C4_CTRL_POWER_OFF_COUNT), 0);
    c4_check32(t, "init_power_bad_count",
               c4_rd_ctrl(t, C4_CTRL_POWER_BAD_COUNT), 0);
    c4_check32(t, "init_boot_event_count",
               c4_rd_ctrl(t, C4_CTRL_BOOT_EVENT_COUNT), 0);
    c4_check32(t, "init_last_glb_version",
               c4_rd_ctrl(t, C4_CTRL_LAST_GLB_VERSION), 0);

    /* Guard pages are 0xA5 canaries from allocation. */
    ok = true;
    for (i = 0; i < t->guard_count; i++) {
        if (!c4_page_is(t->guards[i].va, CANARY_BYTE, PAGE_SIZE_4K)) {
            ok = false;
        }
    }
    c4_check_true(t, "guards_initial_canary", ok && t->guard_count == 7);

    c4_check32(t, "allow_register_rc",
               c4_register_allow(t) == 0 ? C3_OK : 0xDEADu, C3_OK);
    c4_check32(t, "allow_count", c4_rd_ctrl(t, C3_CTRL_ALLOW_COUNT), 15);

    /* Program AS0 before firmware DMA load (power remains off). */
    c4_program_as(t, 0, t->tables.pa, TRANSCFG_AARCH64_4K);
    c4_check32(t, "as0_active_preload",
               c4_rd32(t, REG_MMU_AS_BASE(0) + AS_STATUS), 1);
    c4_check64(t, "as0_transcfg_preload",
               c4_as_rd64(t, 0, AS_TRANSCFG_LO), TRANSCFG_AARCH64_4K);
    c4_check64(t, "as0_transtab_preload",
               c4_as_rd64(t, 0, AS_TRANSTAB_LO),
               (u64)t->tables.pa & AS_TRANSTAB_BASE_MASK);

    c4_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_CLEAR_STATS);
    c4_check32(t, "stats_clear", c4_rd_ctrl(t, C3_CTRL_STATUS), C3_OK);

    st = (u32)c4_load_all_fw(t, &load_ops, &load_bytes);
    c4_check32(t, "fw_dma_load_rc", st, C3_OK);
    c4_check32(t, "fw_dma_load_ops", load_ops, C4_EXPECT_LOAD_OPS);
    c4_check32(t, "fw_dma_load_bytes", load_bytes, C4_EXPECT_LOAD_BYTES);
    c4_check32(t, "fw_dma_count", c4_rd_ctrl(t, C3_CTRL_DMA_COUNT),
               C4_EXPECT_LOAD_OPS);
    c4_check32(t, "fw_dma_reject_count_zero",
               c4_rd_ctrl(t, C3_CTRL_DMA_REJECT_COUNT), 0);
    c4_check_true(t, "fw_dma_canary_checks",
                  c4_rd_ctrl(t, C3_CTRL_CANARY_CHECK_COUNT) >=
                  2u * C4_EXPECT_LOAD_OPS);
    c4_check_true(t, "fw_loaded_ifaces_match_blob",
                  c4_verify_loaded_ifaces(t));
    c4_check64(t, "fw_loaded_shared_p1_fnv",
               c4_fnv1a64((const u8 *)t->iface[7].va + 4096, 1280),
               0xff7bf81a038f75cdULL);

    /* Pre-boot shared GLB state via AS0 DMA read. */
    st = c4_dma(t, 0, VA_SHARED, C3_DMA_OP_READ, NULL, sbuf, 32);
    c4_check32(t, "preboot_shared_read_status", st, C3_OK);
    c4_check32(t, "preboot_glb_version", c4_get32(sbuf + 0x00), 0);
    c4_check32(t, "preboot_glb_features", c4_get32(sbuf + 0x04), 0);
    c4_check32(t, "preboot_glb_input_va", c4_get32(sbuf + 0x08),
               C4_DEFAULT_INPUT_VA);
    c4_check32(t, "preboot_glb_output_va", c4_get32(sbuf + 0x0C),
               C4_DEFAULT_OUTPUT_VA);
    c4_check32(t, "preboot_glb_group_num", c4_get32(sbuf + 0x10),
               C4_DEFAULT_GROUP_NUM);
    c4_check32(t, "preboot_glb_group_stride", c4_get32(sbuf + 0x14),
               C4_DEFAULT_GROUP_STRIDE);
    c4_check32(t, "preboot_glb_prfcnt_size", c4_get32(sbuf + 0x18),
               C4_DEFAULT_PRFCNT_SIZE);
    c4_check32(t, "preboot_glb_instr_features", c4_get32(sbuf + 0x1C),
               C4_DEFAULT_INSTR_FEATURES);

    /* Power on, reprogram AS0 (paired rail cycle). */
    c4_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_POWER_ON);
    c4_check32(t, "power_on_status", c4_rd_ctrl(t, C3_CTRL_STATUS),
               C3_OK);
    c4_check32(t, "power_on_state", c4_rd_ctrl(t, C4_CTRL_POWER_STATE),
               1);
    c4_check32(t, "power_on_count", c4_rd_ctrl(t, C4_CTRL_POWER_ON_COUNT),
               1);
    c4_program_as(t, 0, t->tables.pa, TRANSCFG_AARCH64_4K);
    c4_check32(t, "as0_active_after_power_on",
               c4_rd32(t, REG_MMU_AS_BASE(0) + AS_STATUS), 1);

    /* Keep JOB masked during boot so the raw status can be observed without
     * the IRQ handler acknowledging it. */
    c4_wr32(t, REG_JOB_IRQ_MASK, 0);
    c4_check32(t, "job_irq_mask_masked_initially",
               c4_rd32(t, REG_JOB_IRQ_MASK), 0);
    c4_wr32(t, REG_JOB_IRQ_CLEAR, 0xFFFFFFFFu);
    c4_check32(t, "job_irq_raw_cleared",
               c4_rd32(t, REG_JOB_IRQ_RAWSTAT), 0);
    c4_check32(t, "job_irq_status_cleared",
               c4_rd32(t, REG_JOB_IRQ_STATUS), 0);

    base_job_irq = (u32)atomic_read(&t->job_irq_count);
    c4_wr32(t, REG_MCU_CONTROL, MCU_CNTRL_AUTO);
    ok = c4_poll_set(t, REG_JOB_IRQ_RAWSTAT, JOB_IRQ_GLOBAL_IF, 1024,
                     &v);
    c4_check_true(t, "boot_job_global_if_set", ok);
    c4_check32(t, "boot_job_rawstat", v & JOB_IRQ_GLOBAL_IF,
               JOB_IRQ_GLOBAL_IF);
    c4_check32(t, "boot_job_irq_status_masked",
               c4_rd32(t, REG_JOB_IRQ_STATUS), 0);
    c4_check32(t, "boot_mcu_status", c4_rd32(t, REG_MCU_STATUS),
               MCU_STATUS_RUNNING);
    c4_check32(t, "boot_mcu_state_ctrl",
               c4_rd_ctrl(t, C4_CTRL_MCU_STATE), 1);
    c4_check32(t, "boot_mcu_control_readback",
               c4_rd32(t, REG_MCU_CONTROL), MCU_CNTRL_AUTO);
    c4_check32(t, "boot_count", c4_rd_ctrl(t, C4_CTRL_BOOT_COUNT), 1);
    c4_check32(t, "boot_event_count",
               c4_rd_ctrl(t, C4_CTRL_BOOT_EVENT_COUNT), 1);
    c4_check32(t, "boot_last_glb_version",
               c4_rd_ctrl(t, C4_CTRL_LAST_GLB_VERSION),
               C4_DEFAULT_GLB_VERSION);

    /* Unmask JOB: handler reads STATUS and writes CLEAR, dropping the line. */
    c4_wr32(t, REG_JOB_IRQ_MASK, JOB_IRQ_GLOBAL_IF);
    c4_check32(t, "job_irq_mask", c4_rd32(t, REG_JOB_IRQ_MASK),
               JOB_IRQ_GLOBAL_IF);
    msleep(20);
    c4_check_true(t, "boot_job_irq_handler_fired",
                  (u32)atomic_read(&t->job_irq_count) > base_job_irq);
    c4_check_true(t, "boot_all_irq_handler_fired",
                  atomic_read(&t->all_irq_count) >
                  (int)base_job_irq);

    c4_check32(t, "boot_job_raw_cleared_after",
               c4_rd32(t, REG_JOB_IRQ_RAWSTAT) & JOB_IRQ_GLOBAL_IF, 0);
    c4_check32(t, "boot_job_status_cleared_after",
               c4_rd32(t, REG_JOB_IRQ_STATUS), 0);
    c4_wr32(t, REG_JOB_IRQ_MASK, 0);
    c4_wr32(t, REG_JOB_IRQ_CLEAR, 0xFFFFFFFFu);

    /* Post-boot GLB shared fields via AS0 DMA read. */
    st = c4_dma(t, 0, VA_SHARED, C3_DMA_OP_READ, NULL, sbuf, 32);
    c4_check32(t, "postboot_shared_read_status", st, C3_OK);
    c4_check32(t, "postboot_glb_version", c4_get32(sbuf + 0x00),
               C4_DEFAULT_GLB_VERSION);
    c4_check32(t, "postboot_glb_features", c4_get32(sbuf + 0x04), 0);
    c4_check32(t, "postboot_glb_input_va", c4_get32(sbuf + 0x08),
               C4_DEFAULT_INPUT_VA);
    c4_check32(t, "postboot_glb_output_va", c4_get32(sbuf + 0x0C),
               C4_DEFAULT_OUTPUT_VA);
    c4_check32(t, "postboot_glb_group_num", c4_get32(sbuf + 0x10),
               C4_DEFAULT_GROUP_NUM);
    c4_check32(t, "postboot_glb_group_stride", c4_get32(sbuf + 0x14),
               C4_DEFAULT_GROUP_STRIDE);
    c4_check32(t, "postboot_glb_prfcnt_size", c4_get32(sbuf + 0x18),
               C4_DEFAULT_PRFCNT_SIZE);
    c4_check32(t, "postboot_glb_instr_features", c4_get32(sbuf + 0x1C),
               C4_DEFAULT_INSTR_FEATURES);
    c4_check_true(t, "postboot_shared_p1_intact",
                  c4_buf_eq((const u8 *)t->iface[7].va + 4096,
                            t->fw + 282624 + 4096, 1280));
    c4_check64(t, "postboot_shared_p1_fnv",
               c4_fnv1a64((const u8 *)t->iface[7].va + 4096, 1280),
               0xff7bf81a038f75cdULL);
    c4_check_true(t, "capability_validation",
                  c4_capability_validate(c4_get32(sbuf + 0x00),
                                         c4_get32(sbuf + 0x04),
                                         c4_get32(sbuf + 0x08),
                                         c4_get32(sbuf + 0x0C),
                                         c4_get32(sbuf + 0x10),
                                         c4_get32(sbuf + 0x14),
                                         c4_get32(sbuf + 0x18),
                                         c4_get32(sbuf + 0x1C)));
    c4_check_true(t, "version_gate_selftest",
                  c4_version_gate_selftest());
    c4_check_true(t, "group_range_bounds_selftest",
                  !c4_capability_validate(C4_DEFAULT_GLB_VERSION, 0,
                                          C4_DEFAULT_INPUT_VA,
                                          C4_DEFAULT_OUTPUT_VA, 2,
                                          0xA0, 0, 0x71) &&
                  c4_capability_validate(C4_DEFAULT_GLB_VERSION, 0,
                                         C4_DEFAULT_INPUT_VA,
                                         C4_DEFAULT_OUTPUT_VA, 3,
                                         0xA0, 0, 0x71) &&
                  c4_capability_validate(C4_DEFAULT_GLB_VERSION, 0,
                                         C4_DEFAULT_INPUT_VA,
                                         C4_DEFAULT_OUTPUT_VA, 31,
                                         0xA0, 0, 0x71) &&
                  !c4_capability_validate(C4_DEFAULT_GLB_VERSION, 0,
                                          C4_DEFAULT_INPUT_VA,
                                          C4_DEFAULT_OUTPUT_VA, 32,
                                          0xA0, 0, 0x71));

    /* Global request mask 0x40E + doorbell 0. */
    c4_sh_wr32(t, C4_DEFAULT_INPUT_VA + C4_GLB_REQ_OFF, 0);
    c4_sh_wr32(t, C4_DEFAULT_OUTPUT_VA + C4_GLB_ACK_OFF, 0);
    c4_sh_wr32(t, C4_DEFAULT_OUTPUT_VA + C4_GLB_DB_ACK_OFF, 0);
    c4_sh_wr32(t, C4_DEFAULT_INPUT_VA + C4_GLB_REQ_OFF,
               C4_GLOBAL_IF_MASK);
    c4_check32(t, "global_req_written",
               c4_sh_rd32(t, C4_DEFAULT_INPUT_VA + C4_GLB_REQ_OFF),
               C4_GLOBAL_IF_MASK);
    c4_wr32(t, REG_JOB_IRQ_MASK, 0);
    c4_wr32(t, REG_JOB_IRQ_CLEAR, 0xFFFFFFFFu);
    base_job_irq = (u32)atomic_read(&t->job_irq_count);
    c4_wr32(t, DOORBELL_OFF(0), 1);
    ok = c4_poll_set(t, REG_JOB_IRQ_RAWSTAT, JOB_IRQ_GLOBAL_IF, 1024,
                     &v);
    c4_check_true(t, "doorbell_job_global_if_set", ok);
    c4_check32(t, "doorbell_job_rawstat", v & JOB_IRQ_GLOBAL_IF,
               JOB_IRQ_GLOBAL_IF);
    c4_check32(t, "doorbell_job_irq_status_masked",
               c4_rd32(t, REG_JOB_IRQ_STATUS), 0);
    c4_check32(t, "doorbell_count", c4_rd_ctrl(t, C4_CTRL_DOORBELL_COUNT),
               1);
    c4_check32(t, "global_ack_count",
               c4_rd_ctrl(t, C4_CTRL_GLOBAL_ACK_COUNT), 1);
    c4_check32(t, "doorbell_ack_value",
               c4_sh_rd32(t, C4_DEFAULT_OUTPUT_VA + C4_GLB_ACK_OFF),
               C4_GLOBAL_IF_MASK);
    c4_check32(t, "doorbell_db_ack_value",
               c4_sh_rd32(t, C4_DEFAULT_OUTPUT_VA + C4_GLB_DB_ACK_OFF),
               1);
    c4_check32(t, "doorbell_req_unchanged",
               c4_sh_rd32(t, C4_DEFAULT_INPUT_VA + C4_GLB_REQ_OFF),
               C4_GLOBAL_IF_MASK);
    c4_wr32(t, REG_JOB_IRQ_MASK, JOB_IRQ_GLOBAL_IF);
    msleep(20);
    c4_check_true(t, "doorbell_job_irq_handler_fired",
                  (u32)atomic_read(&t->job_irq_count) > base_job_irq);
    c4_check32(t, "doorbell_job_raw_cleared",
               c4_rd32(t, REG_JOB_IRQ_RAWSTAT) & JOB_IRQ_GLOBAL_IF, 0);
    c4_check32(t, "doorbell_job_status_cleared",
               c4_rd32(t, REG_JOB_IRQ_STATUS), 0);
    st = c4_dma(t, 0, C4_DEFAULT_OUTPUT_VA, C3_DMA_OP_READ, NULL, obuf, 16);
    c4_check32(t, "doorbell_out_read_status", st, C3_OK);
    c4_check32(t, "doorbell_out_ack_dma", c4_get32(obuf + 0), 0x40E);
    c4_check32(t, "doorbell_out_db_ack_dma", c4_get32(obuf + 8), 1);
    c4_wr32(t, REG_JOB_IRQ_MASK, 0);
    c4_wr32(t, REG_JOB_IRQ_CLEAR, 0xFFFFFFFFu);

    /* Idempotent doorbell: req == ack, no new ack/IRQ. */
    base_job_irq = (u32)atomic_read(&t->job_irq_count);
    c4_wr32(t, DOORBELL_OFF(0), 1);
    c4_check32(t, "doorbell_idempotent_count",
               c4_rd_ctrl(t, C4_CTRL_DOORBELL_COUNT), 2);
    c4_check32(t, "doorbell_idempotent_ack_count",
               c4_rd_ctrl(t, C4_CTRL_GLOBAL_ACK_COUNT), 1);
    c4_check32(t, "doorbell_idempotent_no_job_raw",
               c4_rd32(t, REG_JOB_IRQ_RAWSTAT) & JOB_IRQ_GLOBAL_IF, 0);
    c4_check32(t, "doorbell_idempotent_no_job_status",
               c4_rd32(t, REG_JOB_IRQ_STATUS), 0);
    msleep(20);
    c4_check32(t, "doorbell_idempotent_no_irq",
               (u32)atomic_read(&t->job_irq_count), base_job_irq);
    c4_check32(t, "doorbell_idempotent_ack_value",
               c4_sh_rd32(t, C4_DEFAULT_OUTPUT_VA + C4_GLB_ACK_OFF),
               0x40E);

    /* Disable MCU and verify paired power-off. */
    c4_wr32(t, REG_MCU_CONTROL, MCU_CNTRL_DISABLE);
    c4_check32(t, "disable_mcu_control_readback",
               c4_rd32(t, REG_MCU_CONTROL), 0);
    ok = c4_poll_mcu_status(t, MCU_STATUS_DISABLED, 1024, &tmp);
    c4_check_true(t, "disable_mcu_status_zero", ok);
    c4_check32(t, "disable_mcu_state_ctrl",
               c4_rd_ctrl(t, C4_CTRL_MCU_STATE), 0);
    c4_check32(t, "disable_mcu_status_read",
               c4_rd32(t, REG_MCU_STATUS), 0);
    c4_check32(t, "disable_job_global_cleared",
               c4_rd32(t, REG_JOB_IRQ_RAWSTAT) & JOB_IRQ_GLOBAL_IF, 0);
    c4_check32(t, "disable_boot_event_count_kept",
               c4_rd_ctrl(t, C4_CTRL_BOOT_EVENT_COUNT), 1);

    c4_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_POWER_OFF);
    c4_check32(t, "power_off_status", c4_rd_ctrl(t, C3_CTRL_STATUS),
               C3_OK);
    c4_check32(t, "power_off_state", c4_rd_ctrl(t, C4_CTRL_POWER_STATE),
               0);
    c4_check32(t, "power_off_count",
               c4_rd_ctrl(t, C4_CTRL_POWER_OFF_COUNT), 1);
    c4_check32(t, "power_bad_count_zero",
               c4_rd_ctrl(t, C4_CTRL_POWER_BAD_COUNT), 0);
    c4_check32(t, "power_off_mcu_state",
               c4_rd_ctrl(t, C4_CTRL_MCU_STATE), 0);
    c4_check32(t, "power_off_as0_status",
               c4_rd32(t, REG_MMU_AS_BASE(0) + AS_STATUS), 0);
    c4_check32(t, "power_off_as0_transtab_lo",
               c4_rd32(t, REG_MMU_AS_BASE(0) + AS_TRANSTAB_LO), 0);

    (void)p;
}

static void c4_run_negative_tests(struct c4_test *t)
{
    u32 on_before, off_before, boot_before, event_before, fault_before;
    u32 base_irq, st, v, i;
    bool ok;
    u8 sbuf[32];

    /* (1) Enable before AS0 is active. */
    on_before = c4_rd_ctrl(t, C4_CTRL_POWER_ON_COUNT);
    off_before = c4_rd_ctrl(t, C4_CTRL_POWER_OFF_COUNT);
    boot_before = c4_rd_ctrl(t, C4_CTRL_BOOT_COUNT);
    event_before = c4_rd_ctrl(t, C4_CTRL_BOOT_EVENT_COUNT);
    c4_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_POWER_ON);
    c4_check32(t, "neg1_power_on_status", c4_rd_ctrl(t, C3_CTRL_STATUS),
               C3_OK);
    c4_check32(t, "neg1_power_state", c4_rd_ctrl(t, C4_CTRL_POWER_STATE),
               1);
    c4_check32(t, "neg1_power_on_count",
               c4_rd_ctrl(t, C4_CTRL_POWER_ON_COUNT), on_before + 1);
    c4_check32(t, "neg1_as0_inactive",
               c4_rd32(t, REG_MMU_AS_BASE(0) + AS_STATUS), 0);
    c4_wr32(t, REG_JOB_IRQ_CLEAR, 0xFFFFFFFFu);
    c4_wr32(t, REG_MCU_CONTROL, MCU_CNTRL_AUTO);
    c4_check32(t, "neg1_mcu_status_disabled",
               c4_rd32(t, REG_MCU_STATUS), 0);
    c4_check32(t, "neg1_mcu_state_disabled",
               c4_rd_ctrl(t, C4_CTRL_MCU_STATE), 0);
    c4_check32(t, "neg1_boot_count_unchanged",
               c4_rd_ctrl(t, C4_CTRL_BOOT_COUNT), boot_before);
    c4_check32(t, "neg1_boot_event_unchanged",
               c4_rd_ctrl(t, C4_CTRL_BOOT_EVENT_COUNT), event_before);
    c4_check32(t, "neg1_no_job_global",
               c4_rd32(t, REG_JOB_IRQ_RAWSTAT) & JOB_IRQ_GLOBAL_IF, 0);
    c4_wr32(t, REG_MCU_CONTROL, MCU_CNTRL_DISABLE);
    c4_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_POWER_OFF);
    c4_check32(t, "neg1_power_off_state",
               c4_rd_ctrl(t, C4_CTRL_POWER_STATE), 0);
    c4_check32(t, "neg1_power_off_count",
               c4_rd_ctrl(t, C4_CTRL_POWER_OFF_COUNT), off_before + 1);
    c4_check32(t, "neg1_paired",
               c4_rd_ctrl(t, C4_CTRL_POWER_ON_COUNT),
               c4_rd_ctrl(t, C4_CTRL_POWER_OFF_COUNT));
    c4_check32(t, "neg1_power_bad_zero",
               c4_rd_ctrl(t, C4_CTRL_POWER_BAD_COUNT), 0);

    /* (2) NO_BOOT_EVENT fault bit 0. */
    boot_before = c4_rd_ctrl(t, C4_CTRL_BOOT_COUNT);
    event_before = c4_rd_ctrl(t, C4_CTRL_BOOT_EVENT_COUNT);
    c4_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_POWER_ON);
    c4_check32(t, "neg2_power_on_status", c4_rd_ctrl(t, C3_CTRL_STATUS),
               C3_OK);
    c4_program_as(t, 0, t->tables.pa, TRANSCFG_AARCH64_4K);
    c4_check32(t, "neg2_as0_active",
               c4_rd32(t, REG_MMU_AS_BASE(0) + AS_STATUS), 1);
    c4_wr32(t, REG_JOB_IRQ_MASK, JOB_IRQ_GLOBAL_IF);
    c4_wr32(t, REG_JOB_IRQ_CLEAR, 0xFFFFFFFFu);
    c4_wr_ctrl(t, C4_CTRL_FAULT_MASK, C4_FAULT_NO_BOOT_EVENT);
    c4_check32(t, "neg2_fault_mask_readback",
               c4_rd_ctrl(t, C4_CTRL_FAULT_MASK),
               C4_FAULT_NO_BOOT_EVENT);
    c4_wr32(t, REG_MCU_CONTROL, MCU_CNTRL_AUTO);
    c4_check32(t, "neg2_mcu_status_running",
               c4_rd32(t, REG_MCU_STATUS), MCU_STATUS_RUNNING);
    c4_check32(t, "neg2_mcu_state_running",
               c4_rd_ctrl(t, C4_CTRL_MCU_STATE), 1);
    c4_check32(t, "neg2_boot_count_inc",
               c4_rd_ctrl(t, C4_CTRL_BOOT_COUNT), boot_before + 1);
    c4_check32(t, "neg2_boot_event_unchanged",
               c4_rd_ctrl(t, C4_CTRL_BOOT_EVENT_COUNT), event_before);
    c4_check32(t, "neg2_no_job_global",
               c4_rd32(t, REG_JOB_IRQ_RAWSTAT) & JOB_IRQ_GLOBAL_IF, 0);
    c4_check32(t, "neg2_job_status_zero",
               c4_rd32(t, REG_JOB_IRQ_STATUS), 0);
    c4_wr_ctrl(t, C4_CTRL_FAULT_MASK, 0);
    c4_check32(t, "neg2_fault_mask_cleared",
               c4_rd_ctrl(t, C4_CTRL_FAULT_MASK), 0);
    c4_wr32(t, REG_MCU_CONTROL, MCU_CNTRL_DISABLE);
    ok = c4_poll_mcu_status(t, MCU_STATUS_DISABLED, 1024, &v);
    c4_check_true(t, "neg2_disable_status_stops", ok);
    c4_check32(t, "neg2_disable_mcu_state",
               c4_rd_ctrl(t, C4_CTRL_MCU_STATE), 0);
    c4_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_POWER_OFF);
    c4_check32(t, "neg2_power_off_state",
               c4_rd_ctrl(t, C4_CTRL_POWER_STATE), 0);
    c4_check32(t, "neg2_paired",
               c4_rd_ctrl(t, C4_CTRL_POWER_ON_COUNT),
               c4_rd_ctrl(t, C4_CTRL_POWER_OFF_COUNT));
    c4_check32(t, "neg2_power_bad_zero",
               c4_rd_ctrl(t, C4_CTRL_POWER_BAD_COUNT), 0);

    /* (3) Bad GLB versions injected before boot: 0, 2.0.0, 3.1.0. */
    {
        static const u32 badvers[3] = {
            0x00000000u, 0x02000000u, 0x03010000u
        };
        static const char *const badnames[3] = {
            "neg3_bad_version_0", "neg3_bad_version_2_0",
            "neg3_bad_version_3_1"
        };
        static const char *const clean_names[3] = {
            "neg3_cleanup_0", "neg3_cleanup_2_0", "neg3_cleanup_3_1"
        };
        u32 idx;

        for (idx = 0; idx < 3; idx++) {
            u32 bad = badvers[idx];

            boot_before = c4_rd_ctrl(t, C4_CTRL_BOOT_COUNT);
            event_before = c4_rd_ctrl(t, C4_CTRL_BOOT_EVENT_COUNT);
            c4_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_POWER_ON);
            c4_program_as(t, 0, t->tables.pa, TRANSCFG_AARCH64_4K);
            c4_wr32(t, REG_JOB_IRQ_MASK, 0);
            c4_wr32(t, REG_JOB_IRQ_CLEAR, 0xFFFFFFFFu);
            c4_wr_ctrl(t, C4_CTRL_GLB_VERSION, bad);
            c4_check32(t, idx == 0 ? "neg3_version_readback_0" :
                       (idx == 1 ? "neg3_version_readback_2_0" :
                                   "neg3_version_readback_3_1"),
                       c4_rd_ctrl(t, C4_CTRL_GLB_VERSION), bad);
            c4_wr32(t, REG_MCU_CONTROL, MCU_CNTRL_AUTO);
            ok = c4_poll_set(t, REG_JOB_IRQ_RAWSTAT, JOB_IRQ_GLOBAL_IF,
                             1024, &v);
            st = c4_dma(t, 0, VA_SHARED, C3_DMA_OP_READ, NULL, sbuf, 32);
            ok = ok && (st == C3_OK);
            ok = ok && ((c4_rd32(t, REG_JOB_IRQ_RAWSTAT) &
                         JOB_IRQ_GLOBAL_IF) != 0);
            ok = ok && (c4_rd32(t, REG_MCU_STATUS) == MCU_STATUS_RUNNING);
            ok = ok && (c4_rd_ctrl(t, C4_CTRL_MCU_STATE) == 1);
            ok = ok && (c4_rd_ctrl(t, C4_CTRL_LAST_GLB_VERSION) == bad);
            ok = ok && (c4_rd_ctrl(t, C4_CTRL_BOOT_COUNT) ==
                        boot_before + 1);
            ok = ok && (c4_rd_ctrl(t, C4_CTRL_BOOT_EVENT_COUNT) ==
                        event_before + 1);
            ok = ok && (st == C3_OK) &&
                 (c4_get32(sbuf + 0x00) == bad) &&
                 (c4_get32(sbuf + 0x04) == 0) &&
                 (c4_get32(sbuf + 0x08) == C4_DEFAULT_INPUT_VA) &&
                 (c4_get32(sbuf + 0x0C) == C4_DEFAULT_OUTPUT_VA) &&
                 (c4_get32(sbuf + 0x10) == C4_DEFAULT_GROUP_NUM) &&
                 (c4_get32(sbuf + 0x14) == C4_DEFAULT_GROUP_STRIDE) &&
                 (c4_get32(sbuf + 0x18) == C4_DEFAULT_PRFCNT_SIZE) &&
                 (c4_get32(sbuf + 0x1C) == C4_DEFAULT_INSTR_FEATURES);
            ok = ok && !c4_glb_version_supported(bad);
            c4_check_true(t, badnames[idx], ok);
            if (!ok) {
                pr_info("C4-TEST: DETAIL neg3 idx=%u bad=0x%x st=0x%x "
                        "v=0x%x shared_v=0x%x last=0x%x\n",
                        idx, bad, st, v, c4_get32(sbuf + 0),
                        c4_rd_ctrl(t, C4_CTRL_LAST_GLB_VERSION));
            }
            c4_wr32(t, REG_MCU_CONTROL, MCU_CNTRL_DISABLE);
            ok = c4_poll_mcu_status(t, MCU_STATUS_DISABLED, 1024, &v);
            c4_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_POWER_OFF);
            ok = ok && (c4_rd_ctrl(t, C3_CTRL_STATUS) == C3_OK);
            ok = ok && (c4_rd_ctrl(t, C4_CTRL_POWER_STATE) == 0);
            ok = ok && (c4_rd_ctrl(t, C4_CTRL_POWER_ON_COUNT) ==
                        c4_rd_ctrl(t, C4_CTRL_POWER_OFF_COUNT));
            ok = ok && (c4_rd_ctrl(t, C4_CTRL_POWER_BAD_COUNT) == 0);
            c4_check_true(t, clean_names[idx], ok);
        }
    }
    c4_wr_ctrl(t, C4_CTRL_RESET_DEFAULTS, 1);
    c4_check32(t, "reset_defaults_status", c4_rd_ctrl(t, C3_CTRL_STATUS),
               C3_OK);
    c4_check32(t, "reset_defaults_fault_mask",
               c4_rd_ctrl(t, C4_CTRL_FAULT_MASK), 0);
    c4_check32(t, "reset_defaults_glb_version",
               c4_rd_ctrl(t, C4_CTRL_GLB_VERSION),
               C4_DEFAULT_GLB_VERSION);
    c4_check32(t, "reset_defaults_group_num",
               c4_rd_ctrl(t, C4_CTRL_GROUP_NUM),
               C4_DEFAULT_GROUP_NUM);
    c4_check32(t, "reset_defaults_input_va",
               c4_rd_ctrl(t, C4_CTRL_GLB_INPUT_VA),
               C4_DEFAULT_INPUT_VA);
    c4_check32(t, "reset_defaults_output_va",
               c4_rd_ctrl(t, C4_CTRL_GLB_OUTPUT_VA),
               C4_DEFAULT_OUTPUT_VA);
    c4_check32(t, "reset_defaults_last_glb_version",
               c4_rd_ctrl(t, C4_CTRL_LAST_GLB_VERSION), 0);

    /* (4) Wrong shared mapping: L3_32[0] invalidated -> populate fault. */
    {
        u8 *tbase = t->tables.va;
        u64 *l3_32 = (u64 *)(tbase + 8 * PAGE_SIZE_4K);
        u64 old_ate = READ_ONCE(l3_32[0]);
        u64 l3pa = (u64)(t->tables.pa + 8 * PAGE_SIZE_4K);
        u32 fs;
        u64 fa, fe;

        WRITE_ONCE(l3_32[0], ENTRY_IS_INVAL);
        mb();
        boot_before = c4_rd_ctrl(t, C4_CTRL_BOOT_COUNT);
        event_before = c4_rd_ctrl(t, C4_CTRL_BOOT_EVENT_COUNT);
        fault_before = c4_rd_ctrl(t, C3_CTRL_FAULT_COUNT);
        c4_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_POWER_ON);
        c4_program_as(t, 0, t->tables.pa, TRANSCFG_AARCH64_4K);
        c4_check32(t, "neg4_as0_active",
                   c4_rd32(t, REG_MMU_AS_BASE(0) + AS_STATUS), 1);
        c4_wr32(t, REG_MMU_IRQ_MASK, 0);
        c4_wr32(t, REG_MMU_IRQ_CLEAR, 0xFFFFFFFFu);
        c4_wr32(t, REG_JOB_IRQ_MASK, 0);
        c4_wr32(t, REG_JOB_IRQ_CLEAR, 0xFFFFFFFFu);
        base_irq = (u32)atomic_read(&t->mmu_irq_count);
        c4_wr32(t, REG_MCU_CONTROL, MCU_CNTRL_AUTO);
        fs = c4_rd32(t, REG_MMU_AS_BASE(0) + AS_FAULTSTATUS);
        fa = c4_as_rd64(t, 0, AS_FAULTADDRESS_LO);
        fe = c4_as_rd64(t, 0, AS_FAULTEXTRA_LO);
        c4_check32(t, "neg4_mcu_status_disabled",
                   c4_rd32(t, REG_MCU_STATUS), 0);
        c4_check32(t, "neg4_mcu_state_disabled",
                   c4_rd_ctrl(t, C4_CTRL_MCU_STATE), 0);
        c4_check32(t, "neg4_boot_count_inc",
                   c4_rd_ctrl(t, C4_CTRL_BOOT_COUNT), boot_before + 1);
        c4_check32(t, "neg4_boot_event_unchanged",
                   c4_rd_ctrl(t, C4_CTRL_BOOT_EVENT_COUNT), event_before);
        c4_check32(t, "neg4_job_global_not_set",
                   c4_rd32(t, REG_JOB_IRQ_RAWSTAT) & JOB_IRQ_GLOBAL_IF, 0);
        c4_check32(t, "neg4_fault_count_inc",
                   c4_rd_ctrl(t, C3_CTRL_FAULT_COUNT), fault_before + 1);
        c4_check32(t, "neg4_last_fault_as",
                   c4_rd_ctrl(t, C3_CTRL_LAST_FAULT_AS), 0);
        c4_check32(t, "neg4_last_fault_code",
                   c4_rd_ctrl(t, C3_CTRL_LAST_FAULT_CODE),
                   C3_FAULT_TRANSLATION);
        c4_check32(t, "neg4_faultstatus", fs, 0x000103C0u);
        c4_check64(t, "neg4_faultaddress", fa, VA_SHARED);
        c4_check64(t, "neg4_faultextra", fe, l3pa);
        c4_check32(t, "neg4_mmu_raw_set",
                   c4_rd32(t, REG_MMU_IRQ_RAWSTAT) & 1u, 1);
        c4_check32(t, "neg4_mmu_status_masked",
                   c4_rd32(t, REG_MMU_IRQ_STATUS), 0);
        c4_check32(t, "neg4_mmu_faultstatus_held",
                   c4_rd32(t, REG_MMU_AS_BASE(0) + AS_FAULTSTATUS),
                   0x000103C0u);
        c4_wr32(t, REG_MMU_IRQ_MASK, 1u << 0);
        msleep(20);
        c4_check_true(t, "neg4_mmu_irq_handler_fired",
                      atomic_read(&t->mmu_irq_count) > (int)base_irq);
        c4_check32(t, "neg4_mmu_raw_cleared",
                   c4_rd32(t, REG_MMU_IRQ_RAWSTAT) & 1u, 0);
        c4_check32(t, "neg4_mmu_status_cleared",
                   c4_rd32(t, REG_MMU_IRQ_STATUS), 0);
        c4_check32(t, "neg4_as0_faultstatus_cleared",
                   c4_rd32(t, REG_MMU_AS_BASE(0) + AS_FAULTSTATUS), 0);
        c4_check32(t, "neg4_as0_faultaddress_cleared",
                   c4_rd32(t, REG_MMU_AS_BASE(0) + AS_FAULTADDRESS_LO), 0);
        WRITE_ONCE(l3_32[0], old_ate);
        mb();
        c4_wr32(t, REG_MMU_IRQ_MASK, 0);
        c4_wr32(t, REG_JOB_IRQ_MASK, 0);
        c4_wr32(t, REG_JOB_IRQ_CLEAR, 0xFFFFFFFFu);
        c4_wr32(t, REG_MCU_CONTROL, MCU_CNTRL_DISABLE);
        c4_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_POWER_OFF);
        c4_check32(t, "neg4_power_off_status",
                   c4_rd_ctrl(t, C3_CTRL_STATUS), C3_OK);
        c4_check32(t, "neg4_power_off_state",
                   c4_rd_ctrl(t, C4_CTRL_POWER_STATE), 0);
        c4_check32(t, "neg4_paired",
                   c4_rd_ctrl(t, C4_CTRL_POWER_ON_COUNT),
                   c4_rd_ctrl(t, C4_CTRL_POWER_OFF_COUNT));
        c4_check32(t, "neg4_power_bad_zero",
                   c4_rd_ctrl(t, C4_CTRL_POWER_BAD_COUNT), 0);
    }

    /* (5) STALL_DISABLE fault bit 1: disable never completes. */
    boot_before = c4_rd_ctrl(t, C4_CTRL_BOOT_COUNT);
    event_before = c4_rd_ctrl(t, C4_CTRL_BOOT_EVENT_COUNT);
    c4_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_POWER_ON);
    c4_check32(t, "neg5_power_on_status", c4_rd_ctrl(t, C3_CTRL_STATUS),
               C3_OK);
    c4_program_as(t, 0, t->tables.pa, TRANSCFG_AARCH64_4K);
    c4_wr32(t, REG_JOB_IRQ_MASK, 0);
    c4_wr32(t, REG_JOB_IRQ_CLEAR, 0xFFFFFFFFu);
    c4_wr_ctrl(t, C4_CTRL_FAULT_MASK, C4_FAULT_STALL_DISABLE);
    c4_check32(t, "neg5_fault_mask_readback",
               c4_rd_ctrl(t, C4_CTRL_FAULT_MASK),
               C4_FAULT_STALL_DISABLE);
    c4_wr32(t, REG_MCU_CONTROL, MCU_CNTRL_AUTO);
    c4_check32(t, "neg5_mcu_status_running", c4_rd32(t, REG_MCU_STATUS),
               MCU_STATUS_RUNNING);
    c4_check32(t, "neg5_mcu_state_running",
               c4_rd_ctrl(t, C4_CTRL_MCU_STATE), 1);
    c4_check32(t, "neg5_boot_count_inc",
               c4_rd_ctrl(t, C4_CTRL_BOOT_COUNT), boot_before + 1);
    c4_check32(t, "neg5_boot_event_inc",
               c4_rd_ctrl(t, C4_CTRL_BOOT_EVENT_COUNT), event_before + 1);
    c4_check32(t, "neg5_boot_job_global",
               c4_rd32(t, REG_JOB_IRQ_RAWSTAT) & JOB_IRQ_GLOBAL_IF,
               JOB_IRQ_GLOBAL_IF);
    c4_wr32(t, REG_JOB_IRQ_CLEAR, 0xFFFFFFFFu);

    c4_wr32(t, REG_MCU_CONTROL, MCU_CNTRL_DISABLE);
    c4_check32(t, "neg5_control_readback_zero",
               c4_rd32(t, REG_MCU_CONTROL), 0);
    ok = true;
    for (i = 0; i < 1024; i++) {
        if (c4_rd32(t, REG_MCU_STATUS) != MCU_STATUS_RUNNING) {
            ok = false;
            break;
        }
    }
    c4_check_true(t, "neg5_status_stays_running_1024", ok);
    c4_check32(t, "neg5_mcu_status_final", c4_rd32(t, REG_MCU_STATUS),
               MCU_STATUS_RUNNING);
    c4_check32(t, "neg5_mcu_state_still_running",
               c4_rd_ctrl(t, C4_CTRL_MCU_STATE), 1);
    c4_check32(t, "neg5_boot_event_unchanged",
               c4_rd_ctrl(t, C4_CTRL_BOOT_EVENT_COUNT), event_before + 1);
    c4_check32(t, "neg5_no_boot_job_global",
               c4_rd32(t, REG_JOB_IRQ_RAWSTAT) & JOB_IRQ_GLOBAL_IF, 0);

    c4_wr_ctrl(t, C4_CTRL_RESET_DEFAULTS, 1);
    c4_check32(t, "neg5_reset_defaults_status",
               c4_rd_ctrl(t, C3_CTRL_STATUS), C3_OK);
    c4_check32(t, "neg5_reset_defaults_fault_mask",
               c4_rd_ctrl(t, C4_CTRL_FAULT_MASK), 0);
    c4_wr32(t, REG_MCU_CONTROL, MCU_CNTRL_DISABLE);
    ok = c4_poll_mcu_status(t, MCU_STATUS_DISABLED, 1024, &v);
    c4_check_true(t, "neg5_disable_after_reset_ok", ok);
    c4_check32(t, "neg5_disable_mcu_state_zero",
               c4_rd_ctrl(t, C4_CTRL_MCU_STATE), 0);
    c4_check32(t, "neg5_disable_job_global_cleared",
               c4_rd32(t, REG_JOB_IRQ_RAWSTAT) & JOB_IRQ_GLOBAL_IF, 0);
    c4_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_POWER_OFF);
    c4_check32(t, "neg5_power_off_status", c4_rd_ctrl(t, C3_CTRL_STATUS),
               C3_OK);
    c4_check32(t, "neg5_power_off_state",
               c4_rd_ctrl(t, C4_CTRL_POWER_STATE), 0);
    c4_check32(t, "neg5_paired",
               c4_rd_ctrl(t, C4_CTRL_POWER_ON_COUNT),
               c4_rd_ctrl(t, C4_CTRL_POWER_OFF_COUNT));
    c4_check32(t, "neg5_power_bad_zero",
               c4_rd_ctrl(t, C4_CTRL_POWER_BAD_COUNT), 0);

    /* (6) DOORBELL_NO_ACK fault bit 2: no ack write and no IRQ. */
    c4_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_POWER_ON);
    c4_check32(t, "neg6_power_on_status", c4_rd_ctrl(t, C3_CTRL_STATUS),
               C3_OK);
    c4_program_as(t, 0, t->tables.pa, TRANSCFG_AARCH64_4K);
    c4_wr32(t, REG_JOB_IRQ_MASK, 0);
    c4_wr32(t, REG_JOB_IRQ_CLEAR, 0xFFFFFFFFu);
    c4_wr_ctrl(t, C4_CTRL_FAULT_MASK, C4_FAULT_DOORBELL_NO_ACK);
    c4_wr32(t, REG_MCU_CONTROL, MCU_CNTRL_AUTO);
    c4_check32(t, "neg6_mcu_status_running", c4_rd32(t, REG_MCU_STATUS),
               MCU_STATUS_RUNNING);
    c4_wr32(t, REG_JOB_IRQ_CLEAR, 0xFFFFFFFFu);
    c4_wr32(t, REG_JOB_IRQ_MASK, JOB_IRQ_GLOBAL_IF);
    c4_sh_wr32(t, C4_DEFAULT_INPUT_VA + C4_GLB_REQ_OFF, C4_GLOBAL_IF_MASK);
    c4_sh_wr32(t, C4_DEFAULT_OUTPUT_VA + C4_GLB_ACK_OFF, 0);
    c4_sh_wr32(t, C4_DEFAULT_OUTPUT_VA + C4_GLB_DB_ACK_OFF, 0);
    on_before = c4_rd_ctrl(t, C4_CTRL_GLOBAL_ACK_COUNT);
    off_before = c4_rd_ctrl(t, C4_CTRL_DOORBELL_COUNT);
    boot_before = (u32)atomic_read(&t->job_irq_count);
    c4_wr32(t, DOORBELL_OFF(0), 1);
    c4_check32(t, "neg6_doorbell_count_inc",
               c4_rd_ctrl(t, C4_CTRL_DOORBELL_COUNT), off_before + 1);
    c4_check32(t, "neg6_global_ack_unchanged",
               c4_rd_ctrl(t, C4_CTRL_GLOBAL_ACK_COUNT), on_before);
    c4_check32(t, "neg6_db_ack_not_written",
               c4_sh_rd32(t, C4_DEFAULT_OUTPUT_VA + C4_GLB_DB_ACK_OFF), 0);
    c4_check32(t, "neg6_ack_not_written",
               c4_sh_rd32(t, C4_DEFAULT_OUTPUT_VA + C4_GLB_ACK_OFF), 0);
    c4_check32(t, "neg6_no_job_raw",
               c4_rd32(t, REG_JOB_IRQ_RAWSTAT) & JOB_IRQ_GLOBAL_IF, 0);
    c4_check32(t, "neg6_no_job_status", c4_rd32(t, REG_JOB_IRQ_STATUS), 0);
    c4_check32(t, "neg6_mcu_state_running",
               c4_rd_ctrl(t, C4_CTRL_MCU_STATE), 1);
    msleep(20);
    c4_check32(t, "neg6_no_irq", (u32)atomic_read(&t->job_irq_count),
               boot_before);
    c4_wr32(t, REG_JOB_IRQ_MASK, 0);
    c4_wr_ctrl(t, C4_CTRL_FAULT_MASK, 0);
    c4_check32(t, "neg6_fault_mask_cleared",
               c4_rd_ctrl(t, C4_CTRL_FAULT_MASK), 0);
    c4_wr32(t, REG_MCU_CONTROL, MCU_CNTRL_DISABLE);
    ok = c4_poll_mcu_status(t, MCU_STATUS_DISABLED, 1024, &v);
    c4_check_true(t, "neg6_disable_status_zero", ok);
    c4_check32(t, "neg6_disable_mcu_state_zero",
               c4_rd_ctrl(t, C4_CTRL_MCU_STATE), 0);
    c4_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_POWER_OFF);
    c4_check32(t, "neg6_power_off_status", c4_rd_ctrl(t, C3_CTRL_STATUS),
               C3_OK);
    c4_check32(t, "neg6_power_off_state",
               c4_rd_ctrl(t, C4_CTRL_POWER_STATE), 0);
    c4_check32(t, "neg6_paired",
               c4_rd_ctrl(t, C4_CTRL_POWER_ON_COUNT),
               c4_rd_ctrl(t, C4_CTRL_POWER_OFF_COUNT));
    c4_check32(t, "neg6_power_bad_zero",
               c4_rd_ctrl(t, C4_CTRL_POWER_BAD_COUNT), 0);

    /* (7) Doorbell-disable control bit 31: boot works, ring is ignored,
     *     booted stays 1, clearing bit 31 restores ack without reboot. */
    boot_before = c4_rd_ctrl(t, C4_CTRL_BOOT_COUNT);
    event_before = c4_rd_ctrl(t, C4_CTRL_BOOT_EVENT_COUNT);
    c4_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_POWER_ON);
    c4_check32(t, "neg7_power_on_status", c4_rd_ctrl(t, C3_CTRL_STATUS),
               C3_OK);
    c4_program_as(t, 0, t->tables.pa, TRANSCFG_AARCH64_4K);
    c4_wr32(t, REG_JOB_IRQ_MASK, 0);
    c4_wr32(t, REG_JOB_IRQ_CLEAR, 0xFFFFFFFFu);
    c4_wr32(t, REG_MCU_CONTROL,
            MCU_CNTRL_AUTO | MCU_CNTRL_DOORBELL_DISABLE);
    c4_check32(t, "neg7_control_readback",
               c4_rd32(t, REG_MCU_CONTROL),
               MCU_CNTRL_AUTO | MCU_CNTRL_DOORBELL_DISABLE);
    c4_check32(t, "neg7_mcu_status_running", c4_rd32(t, REG_MCU_STATUS),
               MCU_STATUS_RUNNING);
    c4_check32(t, "neg7_mcu_state_running",
               c4_rd_ctrl(t, C4_CTRL_MCU_STATE), 1);
    c4_check32(t, "neg7_boot_count_inc",
               c4_rd_ctrl(t, C4_CTRL_BOOT_COUNT), boot_before + 1);
    c4_check32(t, "neg7_boot_event_inc",
               c4_rd_ctrl(t, C4_CTRL_BOOT_EVENT_COUNT), event_before + 1);
    c4_wr32(t, REG_JOB_IRQ_CLEAR, 0xFFFFFFFFu);

    c4_sh_wr32(t, C4_DEFAULT_INPUT_VA + C4_GLB_REQ_OFF, C4_GLOBAL_IF_MASK);
    c4_sh_wr32(t, C4_DEFAULT_OUTPUT_VA + C4_GLB_ACK_OFF, 0);
    c4_sh_wr32(t, C4_DEFAULT_OUTPUT_VA + C4_GLB_DB_ACK_OFF, 0);
    on_before = c4_rd_ctrl(t, C4_CTRL_GLOBAL_ACK_COUNT);
    off_before = c4_rd_ctrl(t, C4_CTRL_DOORBELL_COUNT);
    base_irq = (u32)atomic_read(&t->job_irq_count);
    c4_wr32(t, DOORBELL_OFF(0), 1);
    c4_check32(t, "neg7_disabled_doorbell_count",
               c4_rd_ctrl(t, C4_CTRL_DOORBELL_COUNT), off_before + 1);
    c4_check32(t, "neg7_disabled_ack_count_unchanged",
               c4_rd_ctrl(t, C4_CTRL_GLOBAL_ACK_COUNT), on_before);
    c4_check32(t, "neg7_disabled_no_db_ack",
               c4_sh_rd32(t, C4_DEFAULT_OUTPUT_VA + C4_GLB_DB_ACK_OFF), 0);
    c4_check32(t, "neg7_disabled_no_ack",
               c4_sh_rd32(t, C4_DEFAULT_OUTPUT_VA + C4_GLB_ACK_OFF), 0);
    c4_check32(t, "neg7_disabled_no_job_raw",
               c4_rd32(t, REG_JOB_IRQ_RAWSTAT) & JOB_IRQ_GLOBAL_IF, 0);
    c4_check32(t, "neg7_disabled_mcu_status_running",
               c4_rd32(t, REG_MCU_STATUS), MCU_STATUS_RUNNING);
    c4_check32(t, "neg7_disabled_mcu_state_running",
               c4_rd_ctrl(t, C4_CTRL_MCU_STATE), 1);
    msleep(20);
    c4_check32(t, "neg7_disabled_no_irq",
               (u32)atomic_read(&t->job_irq_count), base_irq);

    /* Clear bit 31: doorbells enabled again without a reboot. */
    c4_wr32(t, REG_MCU_CONTROL, MCU_CNTRL_AUTO);
    c4_check32(t, "neg7_control_readback_reenabled",
               c4_rd32(t, REG_MCU_CONTROL), MCU_CNTRL_AUTO);
    c4_check32(t, "neg7_reenable_status_running",
               c4_rd32(t, REG_MCU_STATUS), MCU_STATUS_RUNNING);
    c4_check32(t, "neg7_reenable_no_reboot",
               c4_rd_ctrl(t, C4_CTRL_BOOT_COUNT), boot_before + 1);
    base_irq = (u32)atomic_read(&t->job_irq_count);
    c4_wr32(t, DOORBELL_OFF(0), 1);
    c4_check32(t, "neg7_reenabled_ack",
               c4_sh_rd32(t, C4_DEFAULT_OUTPUT_VA + C4_GLB_ACK_OFF),
               C4_GLOBAL_IF_MASK);
    c4_check32(t, "neg7_reenabled_db_ack",
               c4_sh_rd32(t, C4_DEFAULT_OUTPUT_VA + C4_GLB_DB_ACK_OFF), 1);
    c4_check32(t, "neg7_reenabled_ack_count",
               c4_rd_ctrl(t, C4_CTRL_GLOBAL_ACK_COUNT), on_before + 1);
    c4_check32(t, "neg7_reenabled_job_raw",
               c4_rd32(t, REG_JOB_IRQ_RAWSTAT) & JOB_IRQ_GLOBAL_IF,
               JOB_IRQ_GLOBAL_IF);
    c4_check32(t, "neg7_reenabled_job_status_masked",
               c4_rd32(t, REG_JOB_IRQ_STATUS), 0);
    c4_wr32(t, REG_JOB_IRQ_MASK, JOB_IRQ_GLOBAL_IF);
    msleep(20);
    c4_check_true(t, "neg7_reenabled_irq_fired",
                  (u32)atomic_read(&t->job_irq_count) > base_irq);
    c4_check32(t, "neg7_reenabled_job_raw_cleared",
               c4_rd32(t, REG_JOB_IRQ_RAWSTAT) & JOB_IRQ_GLOBAL_IF, 0);
    c4_check32(t, "neg7_reenabled_job_status_cleared",
               c4_rd32(t, REG_JOB_IRQ_STATUS), 0);
    c4_wr32(t, REG_JOB_IRQ_MASK, 0);
    c4_wr32(t, REG_JOB_IRQ_CLEAR, 0xFFFFFFFFu);
    c4_wr32(t, REG_MCU_CONTROL, MCU_CNTRL_DISABLE);
    ok = c4_poll_mcu_status(t, MCU_STATUS_DISABLED, 1024, &v);
    c4_check_true(t, "neg7_disable_status_zero", ok);
    c4_check32(t, "neg7_disable_mcu_state_zero",
               c4_rd_ctrl(t, C4_CTRL_MCU_STATE), 0);
    c4_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_POWER_OFF);
    c4_check32(t, "neg7_power_off_status", c4_rd_ctrl(t, C3_CTRL_STATUS),
               C3_OK);
    c4_check32(t, "neg7_power_off_state",
               c4_rd_ctrl(t, C4_CTRL_POWER_STATE), 0);
    c4_check32(t, "neg7_paired",
               c4_rd_ctrl(t, C4_CTRL_POWER_ON_COUNT),
               c4_rd_ctrl(t, C4_CTRL_POWER_OFF_COUNT));
    c4_check32(t, "neg7_power_bad_zero",
               c4_rd_ctrl(t, C4_CTRL_POWER_BAD_COUNT), 0);

    /* (8) group_num out of range (2 and 32): the injected GLB interface is
     *     populated and boot-signalled, then capability validation rejects. */
    {
        static const u32 bad_groups[2] = { 2u, 32u };
        u32 idx;

        for (idx = 0; idx < 2; idx++) {
            u32 gn = bad_groups[idx];
            const char *nm_boot = idx == 0 ? "neg8_group2_boot_rejected" :
                                              "neg8_group32_boot_rejected";
            const char *nm_clean = idx == 0 ? "neg8_group2_cleanup" :
                                               "neg8_group32_cleanup";

            boot_before = c4_rd_ctrl(t, C4_CTRL_BOOT_COUNT);
            event_before = c4_rd_ctrl(t, C4_CTRL_BOOT_EVENT_COUNT);
            c4_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_POWER_ON);
            ok = (c4_rd_ctrl(t, C3_CTRL_STATUS) == C3_OK);
            ok = ok && (c4_rd_ctrl(t, C4_CTRL_POWER_STATE) == 1);
            c4_program_as(t, 0, t->tables.pa, TRANSCFG_AARCH64_4K);
            ok = ok && (c4_rd32(t, REG_MMU_AS_BASE(0) + AS_STATUS) == 1);
            c4_wr32(t, REG_JOB_IRQ_MASK, 0);
            c4_wr32(t, REG_JOB_IRQ_CLEAR, 0xFFFFFFFFu);
            c4_wr_ctrl(t, C4_CTRL_GROUP_NUM, gn);
            ok = ok && (c4_rd_ctrl(t, C4_CTRL_GROUP_NUM) == gn);
            c4_wr32(t, REG_MCU_CONTROL, MCU_CNTRL_AUTO);
            ok = ok && c4_poll_set(t, REG_JOB_IRQ_RAWSTAT,
                                   JOB_IRQ_GLOBAL_IF, 1024, &v);
            ok = ok && (c4_rd_ctrl(t, C4_CTRL_BOOT_COUNT) ==
                        boot_before + 1);
            ok = ok && (c4_rd_ctrl(t, C4_CTRL_BOOT_EVENT_COUNT) ==
                        event_before + 1);
            ok = ok && (c4_rd32(t, REG_MCU_STATUS) == MCU_STATUS_RUNNING);
            ok = ok && (c4_rd_ctrl(t, C4_CTRL_MCU_STATE) == 1);
            st = c4_dma(t, 0, VA_SHARED, C3_DMA_OP_READ, NULL, sbuf, 32);
            ok = ok && (st == C3_OK);
            ok = ok && (c4_get32(sbuf + 0x00) == C4_DEFAULT_GLB_VERSION);
            ok = ok && (c4_get32(sbuf + 0x04) == 0);
            ok = ok && (c4_get32(sbuf + 0x08) == C4_DEFAULT_INPUT_VA);
            ok = ok && (c4_get32(sbuf + 0x0C) == C4_DEFAULT_OUTPUT_VA);
            ok = ok && (c4_get32(sbuf + 0x10) == gn);
            ok = ok && (c4_get32(sbuf + 0x14) == C4_DEFAULT_GROUP_STRIDE);
            ok = ok && (c4_get32(sbuf + 0x18) == C4_DEFAULT_PRFCNT_SIZE);
            ok = ok && (c4_get32(sbuf + 0x1C) == C4_DEFAULT_INSTR_FEATURES);
            ok = ok && !c4_capability_validate(c4_get32(sbuf + 0x00),
                                               c4_get32(sbuf + 0x04),
                                               c4_get32(sbuf + 0x08),
                                               c4_get32(sbuf + 0x0C),
                                               c4_get32(sbuf + 0x10),
                                               c4_get32(sbuf + 0x14),
                                               c4_get32(sbuf + 0x18),
                                               c4_get32(sbuf + 0x1C));
            c4_check_true(t, nm_boot, ok);
            if (!ok) {
                pr_info("C4-TEST: DETAIL neg8 gn=%u st=0x%x shared_gn=%u "
                        "boot=%u event=%u\n", gn, st, c4_get32(sbuf + 0x10),
                        c4_rd_ctrl(t, C4_CTRL_BOOT_COUNT),
                        c4_rd_ctrl(t, C4_CTRL_BOOT_EVENT_COUNT));
            }
            c4_wr32(t, REG_JOB_IRQ_CLEAR, 0xFFFFFFFFu);
            c4_wr32(t, REG_MCU_CONTROL, MCU_CNTRL_DISABLE);
            ok = c4_poll_mcu_status(t, MCU_STATUS_DISABLED, 1024, &v);
            ok = ok && (c4_rd_ctrl(t, C4_CTRL_MCU_STATE) == 0);
            c4_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_POWER_OFF);
            ok = ok && (c4_rd_ctrl(t, C3_CTRL_STATUS) == C3_OK);
            ok = ok && (c4_rd_ctrl(t, C4_CTRL_POWER_STATE) == 0);
            ok = ok && (c4_rd_ctrl(t, C4_CTRL_POWER_ON_COUNT) ==
                        c4_rd_ctrl(t, C4_CTRL_POWER_OFF_COUNT));
            ok = ok && (c4_rd_ctrl(t, C4_CTRL_POWER_BAD_COUNT) == 0);
            c4_check_true(t, nm_clean, ok);
        }
    }
    c4_wr_ctrl(t, C4_CTRL_RESET_DEFAULTS, 1);
    c4_check32(t, "neg8_reset_group_num", c4_rd_ctrl(t, C4_CTRL_GROUP_NUM),
               C4_DEFAULT_GROUP_NUM);
    c4_check32(t, "neg8_reset_status", c4_rd_ctrl(t, C3_CTRL_STATUS),
               C3_OK);

    /* (9) DMA containment: unmapped VA fault and guard-leaf write fault;
     *     no guard byte changes, canary check stays green. */
    {
        u8 wbuf[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
        u64 l3_2_pa = (u64)t->tables.pa + 4u * PAGE_SIZE_4K;
        u64 guard0_pa = (u64)t->guards[0].pa;
        u32 fs, dma_before;
        u64 fa, fe;

        dma_before = c4_rd_ctrl(t, C3_CTRL_DMA_COUNT);
        fault_before = c4_rd_ctrl(t, C3_CTRL_FAULT_COUNT);
        c4_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_POWER_ON);
        c4_check32(t, "neg9_power_on_status", c4_rd_ctrl(t, C3_CTRL_STATUS),
                   C3_OK);
        c4_program_as(t, 0, t->tables.pa, TRANSCFG_AARCH64_4K);
        c4_check32(t, "neg9_as0_active",
                   c4_rd32(t, REG_MMU_AS_BASE(0) + AS_STATUS), 1);
        c4_wr32(t, REG_MMU_IRQ_MASK, 0);
        c4_wr32(t, REG_MMU_IRQ_CLEAR, 0xFFFFFFFFu);

        st = c4_dma(t, 0, VA_UNMAPPED, C3_DMA_OP_READ, NULL, sbuf, 4);
        c4_check32(t, "neg9_unmapped_read_status", st,
                   C3_FAULT_TRANSLATION);
        c4_check32(t, "neg9_unmapped_fault_count",
                   c4_rd_ctrl(t, C3_CTRL_FAULT_COUNT), fault_before + 1);
        c4_check32(t, "neg9_unmapped_last_as",
                   c4_rd_ctrl(t, C3_CTRL_LAST_FAULT_AS), 0);
        c4_check32(t, "neg9_unmapped_last_code",
                   c4_rd_ctrl(t, C3_CTRL_LAST_FAULT_CODE),
                   C3_FAULT_TRANSLATION);
        c4_check32(t, "neg9_unmapped_walk_level",
                   c4_rd_ctrl(t, C3_CTRL_LAST_WALK_LEVEL), 3);
        fs = c4_rd32(t, REG_MMU_AS_BASE(0) + AS_FAULTSTATUS);
        fa = c4_as_rd64(t, 0, AS_FAULTADDRESS_LO);
        fe = c4_as_rd64(t, 0, AS_FAULTEXTRA_LO);
        c4_check32(t, "neg9_unmapped_faultstatus", fs, 0x000102C0u);
        c4_check64(t, "neg9_unmapped_faultaddress", fa, VA_UNMAPPED);
        c4_check64(t, "neg9_unmapped_faultextra", fe, l3_2_pa);
        c4_check32(t, "neg9_unmapped_mmu_raw",
                   c4_rd32(t, REG_MMU_IRQ_RAWSTAT) & 1u, 1);
        c4_check32(t, "neg9_unmapped_mmu_status_masked",
                   c4_rd32(t, REG_MMU_IRQ_STATUS), 0);
        c4_wr32(t, REG_MMU_IRQ_CLEAR, 1u << 0);
        c4_check32(t, "neg9_unmapped_mmu_raw_cleared",
                   c4_rd32(t, REG_MMU_IRQ_RAWSTAT) & 1u, 0);
        c4_check32(t, "neg9_unmapped_faultstatus_cleared",
                   c4_rd32(t, REG_MMU_AS_BASE(0) + AS_FAULTSTATUS), 0);

        st = c4_dma(t, 0, VA_GUARD_LEAF, C3_DMA_OP_WRITE, wbuf, NULL, 4);
        c4_check32(t, "neg9_guard_write_status", st, C3_FAULT_GUARD);
        c4_check32(t, "neg9_guard_write_fault_count",
                   c4_rd_ctrl(t, C3_CTRL_FAULT_COUNT), fault_before + 2);
        c4_check32(t, "neg9_guard_write_last_code",
                   c4_rd_ctrl(t, C3_CTRL_LAST_FAULT_CODE), C3_FAULT_GUARD);
        c4_check32(t, "neg9_guard_write_last_as",
                   c4_rd_ctrl(t, C3_CTRL_LAST_FAULT_AS), 0);
        fs = c4_rd32(t, REG_MMU_AS_BASE(0) + AS_FAULTSTATUS);
        fa = c4_as_rd64(t, 0, AS_FAULTADDRESS_LO);
        fe = c4_as_rd64(t, 0, AS_FAULTEXTRA_LO);
        c4_check32(t, "neg9_guard_write_faultstatus", fs, 0x000103C0u);
        c4_check64(t, "neg9_guard_write_faultaddress", fa, VA_GUARD_LEAF);
        c4_check64(t, "neg9_guard_write_faultextra", fe, guard0_pa);
        c4_wr32(t, REG_MMU_IRQ_CLEAR, 1u << 0);

        c4_check32(t, "neg9_no_dma_completed",
                   c4_rd_ctrl(t, C3_CTRL_DMA_COUNT), dma_before);
        ok = true;
        {
            u32 gi;

            for (gi = 0; gi < t->guard_count; gi++) {
                if (!c4_page_is(t->guards[gi].va, CANARY_BYTE,
                                PAGE_SIZE_4K)) {
                    ok = false;
                    pr_info("C4-TEST: DETAIL guard %u changed\n", gi);
                }
            }
        }
        c4_check_true(t, "neg9_all_guards_intact",
                      ok && t->guard_count == 7);
        c4_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_CHECK_CANARIES);
        c4_check32(t, "neg9_canary_check_status",
                   c4_rd_ctrl(t, C3_CTRL_STATUS), C3_OK);

        c4_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_POWER_OFF);
        c4_check32(t, "neg9_power_off_status", c4_rd_ctrl(t, C3_CTRL_STATUS),
                   C3_OK);
        c4_check32(t, "neg9_power_off_state",
                   c4_rd_ctrl(t, C4_CTRL_POWER_STATE), 0);
        c4_check32(t, "neg9_paired",
                   c4_rd_ctrl(t, C4_CTRL_POWER_ON_COUNT),
                   c4_rd_ctrl(t, C4_CTRL_POWER_OFF_COUNT));
        c4_check32(t, "neg9_power_bad_zero",
                   c4_rd_ctrl(t, C4_CTRL_POWER_BAD_COUNT), 0);
    }

    /* Final invariants. */
    c4_check32(t, "final_power_on_eq_off",
               c4_rd_ctrl(t, C4_CTRL_POWER_ON_COUNT),
               c4_rd_ctrl(t, C4_CTRL_POWER_OFF_COUNT));
    c4_check32(t, "final_power_on_count",
               c4_rd_ctrl(t, C4_CTRL_POWER_ON_COUNT), 13);
    c4_check32(t, "final_power_off_count",
               c4_rd_ctrl(t, C4_CTRL_POWER_OFF_COUNT), 13);
    c4_check32(t, "final_power_bad_zero",
               c4_rd_ctrl(t, C4_CTRL_POWER_BAD_COUNT), 0);
    c4_check32(t, "final_power_state_off",
               c4_rd_ctrl(t, C4_CTRL_POWER_STATE), 0);
    c4_check32(t, "final_mcu_state_off",
               c4_rd_ctrl(t, C4_CTRL_MCU_STATE), 0);
    c4_check32(t, "final_boot_count",
               c4_rd_ctrl(t, C4_CTRL_BOOT_COUNT), 11);
    c4_check32(t, "final_boot_event_count",
               c4_rd_ctrl(t, C4_CTRL_BOOT_EVENT_COUNT), 9);
    c4_check32(t, "final_doorbell_count",
               c4_rd_ctrl(t, C4_CTRL_DOORBELL_COUNT), 5);
    c4_check32(t, "final_global_ack_count",
               c4_rd_ctrl(t, C4_CTRL_GLOBAL_ACK_COUNT), 2);
    c4_check32(t, "final_fault_count",
               c4_rd_ctrl(t, C3_CTRL_FAULT_COUNT), 3);
    c4_check32(t, "final_dma_reject_count",
               c4_rd_ctrl(t, C3_CTRL_DMA_REJECT_COUNT), 0);
    c4_check32(t, "final_allow_count",
               c4_rd_ctrl(t, C3_CTRL_ALLOW_COUNT), 15);
    c4_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_CHECK_CANARIES);
    c4_check32(t, "final_canary_status", c4_rd_ctrl(t, C3_CTRL_STATUS),
               C3_OK);
    ok = true;
    for (i = 0; i < t->guard_count; i++) {
        if (!c4_page_is(t->guards[i].va, CANARY_BYTE, PAGE_SIZE_4K)) {
            ok = false;
        }
    }
    c4_check_true(t, "final_guards_intact", ok && t->guard_count == 7);
    c4_check64(t, "final_shared_p1_fnv",
               c4_fnv1a64((const u8 *)t->iface[7].va + 4096, 1280),
               0xff7bf81a038f75cdULL);
}

static irqreturn_t c4_job_irq_handler(int irq, void *data)
{
    struct c4_test *t = data;
    u32 status;

    (void)irq;
    /* Level IRQ: read the masked status and clear exactly those bits so the
     * model drops the line instead of re-presenting it forever. */
    status = c4_rd32(t, REG_JOB_IRQ_STATUS);
    if (status)
        c4_wr32(t, REG_JOB_IRQ_CLEAR, status);
    atomic_inc(&t->job_irq_count);
    atomic_inc(&t->all_irq_count);
    return IRQ_HANDLED;
}

static irqreturn_t c4_mmu_irq_handler(int irq, void *data)
{
    struct c4_test *t = data;
    u32 status;

    (void)irq;
    status = c4_rd32(t, REG_MMU_IRQ_STATUS);
    if (status)
        c4_wr32(t, REG_MMU_IRQ_CLEAR, status);
    atomic_inc(&t->mmu_irq_count);
    atomic_inc(&t->all_irq_count);
    return IRQ_HANDLED;
}

static int c4_probe(struct platform_device *pdev)
{
    struct c4_test *t;
    struct resource *res;
    u32 i;
    int ret;

    t = &c4_dev;
    memset(t, 0, sizeof(*t));
    c4_ctx = t;
    atomic_set(&t->job_irq_count, 0);
    atomic_set(&t->mmu_irq_count, 0);
    atomic_set(&t->all_irq_count, 0);

    res = platform_get_resource(pdev, IORESOURCE_MEM, 0);
    if (!res) {
        pr_info("C4-TEST: FAIL no_mem_resource\n");
        pr_info("C4-TEST: RESULT FAIL tests=%u failures=%u alloc_fail=%u\n",
                t->passed, t->failures, t->alloc_fail);
        return 0;
    }
    t->base = ioremap(res->start, resource_size(res));
    if (!t->base) {
        pr_info("C4-TEST: FAIL ioremap\n");
        pr_info("C4-TEST: RESULT FAIL tests=%u failures=%u alloc_fail=%u\n",
                t->passed, t->failures, t->alloc_fail);
        return 0;
    }
    pr_info("C4-TEST: BEGIN base=0x%llx size=0x%llx\n",
            (unsigned long long)res->start,
            (unsigned long long)resource_size(res));

    t->fw = c4_fw_blob;
    t->fw_len = (u32)(c4_fw_blob_end - c4_fw_blob);
    if (t->fw_len != 290816u) {
        pr_info("C4-TEST: FAIL blob_len=%u expect=290816\n", t->fw_len);
        t->failures++;
    }

    t->irq_job = platform_get_irq_byname(pdev, "JOB");
    if (t->irq_job >= 0) {
        ret = request_threaded_irq(t->irq_job, c4_job_irq_handler, NULL, 0,
                                   "c4-job", t);
        if (ret == 0) {
            t->job_irq_req = true;
        } else {
            pr_info("C4-TEST: FAIL request_job_irq ret=%d\n", ret);
            t->failures++;
        }
    } else {
        pr_info("C4-TEST: FAIL get_job_irq ret=%d\n", t->irq_job);
        t->failures++;
    }
    t->irq_mmu = platform_get_irq_byname(pdev, "MMU");
    if (t->irq_mmu >= 0) {
        ret = request_threaded_irq(t->irq_mmu, c4_mmu_irq_handler, NULL, 0,
                                   "c4-mmu", t);
        if (ret == 0) {
            t->mmu_irq_req = true;
        } else {
            pr_info("C4-TEST: FAIL request_mmu_irq ret=%d\n", ret);
            t->failures++;
        }
    } else {
        pr_info("C4-TEST: FAIL get_mmu_irq ret=%d\n", t->irq_mmu);
        t->failures++;
    }
    pr_info("C4-TEST: IRQ JOB virq=%d requested=%d MMU virq=%d requested=%d\n",
            t->irq_job, t->job_irq_req ? 1 : 0, t->irq_mmu,
            t->mmu_irq_req ? 1 : 0);

    if (c4_alloc(t, &t->fwcopy, 7) != 0) {
        goto alloc_failed;
    }
    memcpy(t->fwcopy.va, t->fw, t->fw_len);
    mb();
    pr_info("C4-TEST: ALLOC fwcopy pa=0x%llx len=%u\n",
            (unsigned long long)t->fwcopy.pa, t->fw_len);

    c4_run_parser_tests(t);

    if (c4_alloc(t, &t->tables, 4) != 0) {
        goto alloc_failed;
    }
    for (i = 0; i < 7; i++) {
        if (c4_alloc(t, &t->guards[i], 0) != 0) {
            goto alloc_failed;
        }
        t->guard_count++;
        memset(t->guards[i].va, CANARY_BYTE, PAGE_SIZE_4K);
    }
    mb();

    if (c4_alloc_ifaces(t) != 0) {
        goto alloc_failed;
    }
    c4_build_tables(t);
    pr_info("C4-TEST: ALLOC tables=0x%llx iface0=0x%llx iface1=0x%llx "
            "iface3=0x%llx iface4=0x%llx iface5=0x%llx shared=0x%llx "
            "guards=%u\n",
            (unsigned long long)t->tables.pa,
            (unsigned long long)t->iface[0].pa,
            (unsigned long long)t->iface[1].pa,
            (unsigned long long)t->iface[3].pa,
            (unsigned long long)t->iface[4].pa,
            (unsigned long long)t->iface[5].pa,
            (unsigned long long)t->iface[7].pa, t->guard_count);

    c4_run_positive_flow(t);
    c4_run_negative_tests(t);

    if (t->failures == 0) {
        pr_info("C4-TEST: RESULT PASS tests=%u failures=0\n", t->passed);
    } else {
        pr_info("C4-TEST: RESULT FAIL tests=%u failures=%u alloc_fail=%u\n",
                t->passed, t->failures, t->alloc_fail);
    }
    return 0;

alloc_failed:
    pr_info("C4-TEST: RESULT FAIL tests=%u failures=%u alloc_fail=%u\n",
            t->passed, t->failures, t->alloc_fail);
    return 0;
}

static int c4_remove(struct platform_device *pdev)
{
    struct c4_test *t = c4_ctx;

    (void)pdev;
    if (!t) {
        return 0;
    }
    if (t->job_irq_req) {
        free_irq(t->irq_job, t);
        t->job_irq_req = false;
    }
    if (t->mmu_irq_req) {
        free_irq(t->irq_mmu, t);
        t->mmu_irq_req = false;
    }
    c4_free_all(t);
    if (t->base) {
        iounmap(t->base);
        t->base = NULL;
    }
    pr_info("C4-TEST: REMOVE done\n");
    c4_ctx = NULL;
    return 0;
}

static const struct of_device_id c4_of_match[] = {
    { .compatible = "mediatek,mali" },
    { }
};
MODULE_DEVICE_TABLE(of, c4_of_match);

static struct platform_driver c4_driver = {
    .probe = c4_probe,
    .remove = c4_remove,
    .driver = {
        .name = "c4-mali-test",
        .of_match_table = of_match_ptr(c4_of_match),
    },
};

static int __init c4_init(void)
{
    pr_info("C4-TEST: module init\n");
    return platform_driver_register(&c4_driver);
}

static void __exit c4_exit(void)
{
    platform_driver_unregister(&c4_driver);
    pr_info("C4-TEST: module exit\n");
}

module_init(c4_init);
module_exit(c4_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Kbase-NG Option C C4 emulator-only firmware/MCU boot test");
MODULE_AUTHOR("Kbase-NG");
