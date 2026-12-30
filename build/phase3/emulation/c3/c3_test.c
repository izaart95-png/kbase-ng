// SPDX-License-Identifier: GPL-2.0
/*
 * c3_test.c - Option C C3 emulator-only guest test driver for the QEMU
 * mali-mt6878 GPU MMU/DMA/containment model (Kbase-NG Phase 3).
 *
 * Emulator-only: NEVER load this module on the primary phone or any physical
 * device.  It is built for the QEMU guest kernel and exercises:
 *   - AS0..AS7 MMIO setup/readback (TRANSTAB/TRANSCFG/MEMATTR/LOCKADDR/CMD)
 *   - 4-level AArch64 page tables (4KB pages + 2MB L2 huge leaf)
 *   - GPU DMA read/write through the emulated MMU, with allow-list + 0xA5
 *     canary guard pages in the same order-1 allocation
 *   - negative containment tests (invalid/unlisted ATE, bad PTE, guard leaf,
 *     table-as-data, missing AF, RO write permission, misaligned huge leaf,
 *     unsupported ATE level, address-size fault, unmapped AS, unconfigured AS,
 *     direct stray write to guard frame, injected canary corruption)
 *   - MMU IRQ line assertion/clear observed with request_irq on the DT "MMU"
 *     interrupt.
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

/* Mali register map (r44p1) — only offsets used by C3. */
#define REG_MMU_IRQ_RAWSTAT        0x2000u
#define REG_MMU_IRQ_CLEAR          0x2004u
#define REG_MMU_IRQ_MASK           0x2008u
#define REG_MMU_IRQ_STATUS         0x200Cu
#define REG_MMU_AS_BASE(n)         (0x2400u + ((n) << 6))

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

/* Emulator-only C3 control window (offset 0x440000 in the 4.5MiB window). */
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
#define C3_CTRL_STAGE(i)           (0x100u + ((i) << 2))

#define C3_CMD_CLEAR_STATS         (1u << 0)
#define C3_CMD_TRANSLATE           (1u << 1)
#define C3_CMD_DMA                 (1u << 2)
#define C3_CMD_CHECK_CANARIES      (1u << 3)
#define C3_CMD_ALLOW_ADD           (1u << 4)
#define C3_CMD_ALLOW_CLEAR         (1u << 5)
#define C3_CMD_STRAY_WRITE_ATTEMPT (1u << 6)
#define C3_CMD_CANARY_CORRUPT      (1u << 7)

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
};

#define CANARY_BYTE                0xA5

/* Virtual address layout chosen so indices are fixed and non-overlapping. */
#define VA_DATA                    0x0000000010000000ULL
#define VA_HUGE                    0x0000000020000000ULL
#define VA_HUGE_BAD                0x0000000020200000ULL
#define VA_NEG                     0x0000008000000000ULL

#define VA_RO                      (VA_DATA + 0x1000ULL)
#define VA_DGUARD_DATA             (VA_DATA + 0x2000ULL)
#define VA_UNMAPPED                (VA_DATA + 0x3000ULL)
#define VA_GUARD_LEAF              (VA_DATA + 0x4000ULL)
#define VA_TABLE_LEAF              (VA_DATA + 0x5000ULL)
#define VA_UNLISTED_LEAF           (VA_DATA + 0x6000ULL)
#define VA_NOAF                    (VA_DATA + 0x7000ULL)
#define VA_NOACCESS                (VA_DATA + 0x8000ULL)
#define VA_BADTYPE1                (VA_DATA + 0x9000ULL)
#define VA_BADTYPE0                (VA_DATA + 0xA000ULL)

struct c3_mem {
    struct page *page;
    void *va;
    phys_addr_t pa;
    unsigned int order;
};

struct c3_test {
    void __iomem *base;
    int irq_mmu;
    bool irq_requested;
    atomic_t irq_count;
    unsigned int passed;
    unsigned int failures;
    unsigned int alloc_fail;

    struct c3_mem t0_root, t0_l1, t0_l2, t0_l3;
    struct c3_mem tneg_l1;
    struct c3_mem t1_root, t1_l1, t1_l2, t1_l3;
    struct c3_mem dguard;      /* order-1: page0 data, page1 guard */
    struct c3_mem data0;
    struct c3_mem data_ro;
    struct c3_mem data2;
    struct c3_mem data_noaf;
    struct c3_mem data1;
    struct c3_mem huge;        /* order-9: 2MB contiguous */
    struct c3_mem unlisted;
};

static struct c3_test c3_dev;
static struct c3_test *c3_ctx;

static inline u32 c3_rd32(struct c3_test *t, u32 off)
{
    return readl(t->base + off);
}

static inline void c3_wr32(struct c3_test *t, u32 off, u32 val)
{
    writel(val, t->base + off);
}

static inline u32 c3_rd_ctrl(struct c3_test *t, u32 off)
{
    return c3_rd32(t, C3_CTRL_BASE + off);
}

static inline void c3_wr_ctrl(struct c3_test *t, u32 off, u32 val)
{
    c3_wr32(t, C3_CTRL_BASE + off, val);
}

static u64 c3_as_rd64(struct c3_test *t, u32 as, u32 reg)
{
    u64 lo = c3_rd32(t, REG_MMU_AS_BASE(as) + reg);
    u64 hi = c3_rd32(t, REG_MMU_AS_BASE(as) + reg + 4);

    return lo | (hi << 32);
}

static void c3_as_wr64(struct c3_test *t, u32 as, u32 reg, u64 val)
{
    c3_wr32(t, REG_MMU_AS_BASE(as) + reg, (u32)val);
    c3_wr32(t, REG_MMU_AS_BASE(as) + reg + 4, (u32)(val >> 32));
}

static void c3_clear_fault(struct c3_test *t, u32 as)
{
    c3_wr32(t, REG_MMU_IRQ_CLEAR, 1u << as);
}

static void c3_pass(struct c3_test *t, const char *name)
{
    t->passed++;
    pr_info("C3-TEST: PASS %s\n", name);
}

static void c3_fail(struct c3_test *t, const char *name, u64 got, u64 expect)
{
    t->failures++;
    pr_info("C3-TEST: FAIL %s got=0x%llx expect=0x%llx\n", name,
            (unsigned long long)got, (unsigned long long)expect);
}

static void c3_check32(struct c3_test *t, const char *name, u32 got, u32 expect)
{
    if (got == expect) {
        c3_pass(t, name);
    } else {
        c3_fail(t, name, got, expect);
    }
}

static void c3_check64(struct c3_test *t, const char *name, u64 got, u64 expect)
{
    if (got == expect) {
        c3_pass(t, name);
    } else {
        c3_fail(t, name, got, expect);
    }
}

static void c3_check_true(struct c3_test *t, const char *name, bool cond)
{
    if (cond) {
        c3_pass(t, name);
    } else {
        c3_fail(t, name, 0, 1);
    }
}

static int c3_alloc(struct c3_test *t, struct c3_mem *m, unsigned int order)
{
    m->order = order;
    m->page = alloc_pages(GFP_KERNEL | __GFP_ZERO, order);
    if (!m->page) {
        t->alloc_fail++;
        pr_info("C3-TEST: FAIL alloc order=%u\n", order);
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

static void c3_free(struct c3_mem *m)
{
    if (m->page) {
        __free_pages(m->page, m->order);
        m->page = NULL;
        m->va = NULL;
    }
}

static void c3_tbl_inval(u64 *tbl)
{
    unsigned int i;

    for (i = 0; i < MMU_ENTRIES_; i++) {
        WRITE_ONCE(tbl[i], ENTRY_IS_INVAL);
    }
}

static u64 c3_make_pte(phys_addr_t pa)
{
    return ((u64)pa & PAGE_MASK_4K) | ENTRY_ACCESS_BIT | ENTRY_IS_PTE;
}

static u64 c3_make_ate(phys_addr_t pa, u32 level, u32 access, bool af)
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

static u32 c3_idx0(u64 va)
{
    return (u32)((va >> 39) & 0x1FF);
}

static u32 c3_idx1(u64 va)
{
    return (u32)((va >> 30) & 0x1FF);
}

static u32 c3_idx2(u64 va)
{
    return (u32)((va >> 21) & 0x1FF);
}

static u32 c3_idx3(u64 va)
{
    return (u32)((va >> 12) & 0x1FF);
}

static u32 c3_allow_add(struct c3_test *t, phys_addr_t pa, u32 pages,
                        u32 flags)
{
    c3_wr_ctrl(t, C3_CTRL_ALLOW_PA_LO, (u32)pa);
    c3_wr_ctrl(t, C3_CTRL_ALLOW_PA_HI, (u32)(pa >> 32));
    c3_wr_ctrl(t, C3_CTRL_ALLOW_PAGES, pages);
    c3_wr_ctrl(t, C3_CTRL_ALLOW_FLAGS, flags);
    c3_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_ALLOW_ADD);
    return c3_rd_ctrl(t, C3_CTRL_STATUS);
}

static void c3_program_as(struct c3_test *t, u32 as, phys_addr_t pgd,
                          u64 transcfg)
{
    c3_as_wr64(t, as, AS_TRANSCFG_LO, transcfg);
    c3_as_wr64(t, as, AS_TRANSTAB_LO,
               (u64)pgd & AS_TRANSTAB_BASE_MASK);
    c3_as_wr64(t, as, AS_MEMATTR_LO, MEMATTR_TEST_VAL);
    c3_wr32(t, REG_MMU_AS_BASE(as) + AS_COMMAND, AS_CMD_UPDATE);
}

static u32 c3_translate(struct c3_test *t, u32 as, u64 va, u64 *pa)
{
    u32 st;

    c3_wr_ctrl(t, C3_CTRL_AS_SELECT, as);
    c3_wr_ctrl(t, C3_CTRL_VA_LO, (u32)va);
    c3_wr_ctrl(t, C3_CTRL_VA_HI, (u32)(va >> 32));
    c3_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_TRANSLATE);
    st = c3_rd_ctrl(t, C3_CTRL_STATUS);
    if (st == C3_OK && pa) {
        *pa = (u64)c3_rd_ctrl(t, C3_CTRL_RESULT_PA_LO) |
              ((u64)c3_rd_ctrl(t, C3_CTRL_RESULT_PA_HI) << 32);
    }
    return st;
}

static void c3_stage_set(struct c3_test *t, const u8 *data, u32 len)
{
    u32 words[16];
    u32 i;

    for (i = 0; i < 16; i++) {
        words[i] = 0;
    }
    for (i = 0; i < len; i++) {
        words[i / 4] |= ((u32)data[i]) << ((i % 4) * 8);
    }
    for (i = 0; i < 16; i++) {
        c3_wr_ctrl(t, C3_CTRL_STAGE(i), words[i]);
    }
}

static void c3_stage_get(struct c3_test *t, u8 *data, u32 len)
{
    u32 i;

    for (i = 0; i < len; i++) {
        u32 word = c3_rd_ctrl(t, C3_CTRL_STAGE(i / 4));

        data[i] = (u8)((word >> ((i % 4) * 8)) & 0xFF);
    }
}

static u32 c3_dma(struct c3_test *t, u32 as, u64 va, u32 op,
                  const u8 *data, u8 *out, u32 len)
{
    u32 st;

    c3_wr_ctrl(t, C3_CTRL_AS_SELECT, as);
    c3_wr_ctrl(t, C3_CTRL_VA_LO, (u32)va);
    c3_wr_ctrl(t, C3_CTRL_VA_HI, (u32)(va >> 32));
    c3_wr_ctrl(t, C3_CTRL_DMA_OP, op);
    c3_wr_ctrl(t, C3_CTRL_DMA_LEN, len);
    if (op == C3_DMA_OP_WRITE) {
        c3_stage_set(t, data, len);
    }
    c3_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_DMA);
    st = c3_rd_ctrl(t, C3_CTRL_STATUS);
    if (st == C3_OK && op == C3_DMA_OP_READ && out) {
        c3_stage_get(t, out, len);
    }
    return st;
}

static bool c3_page_is(const void *va, u8 val, u32 len)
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

static bool c3_buf_eq(const void *a, const void *b, u32 len)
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

static void c3_expect_fault(struct c3_test *t, const char *name,
                            u32 as, u64 va, u32 exp_code, u32 exp_exc,
                            bool check_extra, u64 exp_extra)
{
    u32 got = c3_rd_ctrl(t, C3_CTRL_STATUS);
    u32 fs = c3_rd32(t, REG_MMU_AS_BASE(as) + AS_FAULTSTATUS);
    u64 fa = c3_as_rd64(t, as, AS_FAULTADDRESS_LO);
    u64 fe = c3_as_rd64(t, as, AS_FAULTEXTRA_LO);
    u32 raw = c3_rd32(t, REG_MMU_IRQ_RAWSTAT);
    u32 exc = (fs >> 3) & 7u;
    bool ok = (got == exp_code) && (exc == exp_exc) && (fa == va) &&
              ((raw & (1u << as)) != 0);

    if (name[0] == '-') {
        name++;
    }
    if (check_extra) {
        ok = ok && (fe == exp_extra);
    }
    if (!ok) {
        t->failures++;
        pr_info("C3-TEST: FAIL %s status=0x%x exp=0x%x fs=0x%x exc=%u/%u "
                "fa=0x%llx va=0x%llx fe=0x%llx extra=0x%llx raw=0x%x\n",
                name, got, exp_code, fs, exc, exp_exc,
                (unsigned long long)fa, (unsigned long long)va,
                (unsigned long long)fe, (unsigned long long)exp_extra, raw);
    } else {
        t->passed++;
        pr_info("C3-TEST: PASS %s\n", name);
    }
    c3_clear_fault(t, as);
    if ((c3_rd32(t, REG_MMU_IRQ_RAWSTAT) & (1u << as)) ||
        c3_rd32(t, REG_MMU_AS_BASE(as) + AS_FAULTSTATUS) != 0) {
        t->failures++;
        pr_info("C3-TEST: FAIL %s_clear\n", name);
    } else {
        t->passed++;
    }
}

static irqreturn_t c3_mmu_irq_handler(int irq, void *data)
{
    struct c3_test *t = data;

    atomic_inc(&t->irq_count);
    return IRQ_HANDLED;
}

static int c3_build_tables(struct c3_test *t)
{
    u64 *l0 = t->t0_root.va;
    u64 *l1 = t->t0_l1.va;
    u64 *l2 = t->t0_l2.va;
    u64 *l3 = t->t0_l3.va;
    u64 *nl1 = t->tneg_l1.va;
    u64 *r1 = t->t1_root.va;
    u64 *p11 = t->t1_l1.va;
    u64 *p12 = t->t1_l2.va;
    u64 *p13 = t->t1_l3.va;
    phys_addr_t guard_pa = t->dguard.pa + PAGE_SIZE_4K;

    c3_tbl_inval(l0);
    c3_tbl_inval(l1);
    c3_tbl_inval(l2);
    c3_tbl_inval(l3);
    c3_tbl_inval(nl1);
    c3_tbl_inval(r1);
    c3_tbl_inval(p11);
    c3_tbl_inval(p12);
    c3_tbl_inval(p13);

    /* AS0 4KB mappings. */
    WRITE_ONCE(l0[c3_idx0(VA_DATA)], c3_make_pte(t->t0_l1.pa));
    WRITE_ONCE(l1[c3_idx1(VA_DATA)], c3_make_pte(t->t0_l2.pa));
    WRITE_ONCE(l2[c3_idx2(VA_DATA)], c3_make_pte(t->t0_l3.pa));
    WRITE_ONCE(l3[c3_idx3(VA_DATA)],
               c3_make_ate(t->data0.pa, 3, 1, true));
    WRITE_ONCE(l3[c3_idx3(VA_RO)],
               c3_make_ate(t->data_ro.pa, 3, 3, true));
    WRITE_ONCE(l3[c3_idx3(VA_DGUARD_DATA)],
               c3_make_ate(t->dguard.pa, 3, 1, true));
    WRITE_ONCE(l3[c3_idx3(VA_UNMAPPED)], ENTRY_IS_INVAL);
    WRITE_ONCE(l3[c3_idx3(VA_GUARD_LEAF)],
               c3_make_ate(guard_pa, 3, 1, true));
    WRITE_ONCE(l3[c3_idx3(VA_TABLE_LEAF)],
               c3_make_ate(t->t0_l3.pa, 3, 1, true));
    WRITE_ONCE(l3[c3_idx3(VA_UNLISTED_LEAF)],
               c3_make_ate(t->unlisted.pa, 3, 1, true));
    WRITE_ONCE(l3[c3_idx3(VA_NOAF)],
               c3_make_ate(t->data_noaf.pa, 3, 1, false));
    WRITE_ONCE(l3[c3_idx3(VA_NOACCESS)],
               c3_make_ate(t->data2.pa, 3, 0, true));
    WRITE_ONCE(l3[c3_idx3(VA_BADTYPE1)],
               ((u64)t->data2.pa & PA_MASK48) | SHARE_INNER_BITS |
               ENTRY_ACCESS_BIT | (1ULL << 6) | ENTRY_IS_ATE_L02);
    WRITE_ONCE(l3[c3_idx3(VA_BADTYPE0)],
               ((u64)t->data2.pa & PA_MASK48) | SHARE_INNER_BITS |
               ENTRY_ACCESS_BIT | (1ULL << 6));

    /* AS0 2MB huge leaf at VA_HUGE; misaligned leaf at VA_HUGE_BAD. */
    WRITE_ONCE(l2[c3_idx2(VA_HUGE)],
               c3_make_ate(t->huge.pa, 2, 1, true));
    WRITE_ONCE(l2[c3_idx2(VA_HUGE_BAD)],
               c3_make_ate(t->huge.pa + PAGE_SIZE_4K, 2, 1, true));

    /* Negative-walk area: L0 entry points to tneg_l1; tests edit nl1[0]. */
    WRITE_ONCE(l0[c3_idx0(VA_NEG)], c3_make_pte(t->tneg_l1.pa));

    /* AS1 mapping for the same VA_DATA -> data1. */
    WRITE_ONCE(r1[c3_idx0(VA_DATA)], c3_make_pte(t->t1_l1.pa));
    WRITE_ONCE(p11[c3_idx1(VA_DATA)], c3_make_pte(t->t1_l2.pa));
    WRITE_ONCE(p12[c3_idx2(VA_DATA)], c3_make_pte(t->t1_l3.pa));
    WRITE_ONCE(p13[c3_idx3(VA_DATA)],
               c3_make_ate(t->data1.pa, 3, 1, true));

    /* Ensure table stores are visible to the device walker. */
    mb();
    return 0;
}

static int c3_register_allow(struct c3_test *t)
{
    int rc = 0;

#define C3_ALLOW(mem, flags) do { \
    u32 r = c3_allow_add(t, (mem).pa, 1, (flags)); \
    if (r != C3_OK) { \
        pr_info("C3-TEST: FAIL allow_add pa=0x%llx flags=%u rc=0x%x\n", \
                (unsigned long long)(mem).pa, (unsigned)(flags), r); \
        t->failures++; \
        rc = -EINVAL; \
    } \
} while (0)

    C3_ALLOW(t->t0_root, ALLOW_F_TABLE);
    C3_ALLOW(t->t0_l1, ALLOW_F_TABLE);
    C3_ALLOW(t->t0_l2, ALLOW_F_TABLE);
    C3_ALLOW(t->t0_l3, ALLOW_F_TABLE);
    C3_ALLOW(t->tneg_l1, ALLOW_F_TABLE);
    C3_ALLOW(t->t1_root, ALLOW_F_TABLE);
    C3_ALLOW(t->t1_l1, ALLOW_F_TABLE);
    C3_ALLOW(t->t1_l2, ALLOW_F_TABLE);
    C3_ALLOW(t->t1_l3, ALLOW_F_TABLE);

    C3_ALLOW(t->data0, ALLOW_F_DATA);
    C3_ALLOW(t->data_ro, ALLOW_F_DATA);
    C3_ALLOW(t->data2, ALLOW_F_DATA);
    C3_ALLOW(t->data_noaf, ALLOW_F_DATA);
    C3_ALLOW(t->data1, ALLOW_F_DATA);
    C3_ALLOW(t->dguard, ALLOW_F_DATA); /* page0 data */
    {
        u32 r = c3_allow_add(t, t->dguard.pa + PAGE_SIZE_4K, 1,
                             ALLOW_F_GUARD);
        if (r != C3_OK) {
            pr_info("C3-TEST: FAIL allow_add guard rc=0x%x\n", r);
            t->failures++;
            rc = -EINVAL;
        }
    }
    {
        u32 r = c3_allow_add(t, t->huge.pa, 512, ALLOW_F_DATA);

        if (r != C3_OK) {
            pr_info("C3-TEST: FAIL allow_add huge rc=0x%x\n", r);
            t->failures++;
            rc = -EINVAL;
        }
    }
#undef C3_ALLOW
    return rc;
}

static int c3_run_tests(struct c3_test *t)
{
    u8 pat_a[32], pat_b[32], buf[32];
    u64 pa = 0;
    u32 st;
    unsigned int i;
    u32 reject_before;
    int prev_irq;

    for (i = 0; i < sizeof(pat_a); i++) {
        pat_a[i] = (u8)(0x30 + i);
        pat_b[i] = (u8)(0xC0 ^ i);
    }

    /* Fill guard page (second page of the order-1 allocation) with canary. */
    memset((u8 *)t->dguard.va + PAGE_SIZE_4K, CANARY_BYTE, PAGE_SIZE_4K);
    memset(t->data_ro.va, 0x5A, PAGE_SIZE_4K);
    memset(t->data0.va, 0, PAGE_SIZE_4K);

    c3_check32(t, "ctrl_magic", c3_rd_ctrl(t, C3_CTRL_MAGIC), C3_MAGIC);
    c3_check32(t, "ctrl_version", c3_rd_ctrl(t, C3_CTRL_VERSION),
               C3_VERSION);

    c3_check32(t, "allow_register",
               c3_register_allow(t) == 0 ? (u32)C3_OK : 0xDEADu, C3_OK);
    c3_check32(t, "allow_count", c3_rd_ctrl(t, C3_CTRL_ALLOW_COUNT), 17);

    c3_wr32(t, REG_MMU_IRQ_MASK, 0);
    c3_wr32(t, REG_MMU_IRQ_CLEAR, 0xFFFFFFFFu);

    /* Program AS0/AS1. */
    c3_program_as(t, 0, t->t0_root.pa, TRANSCFG_AARCH64_4K);
    c3_program_as(t, 1, t->t1_root.pa, TRANSCFG_AARCH64_4K);

    /* AS register readback. */
    c3_check64(t, "as0_transtab_readback",
               c3_as_rd64(t, 0, AS_TRANSTAB_LO),
               (u64)t->t0_root.pa & AS_TRANSTAB_BASE_MASK);
    /* AS_TRANSTAB_BASE_MASK clears bits [3:0] only (mask 40-bit OUTA). */
    c3_as_wr64(t, 0, AS_TRANSTAB_LO, (u64)t->t0_root.pa | 0xFULL);
    c3_check64(t, "as0_transtab_mask_low4",
               c3_as_rd64(t, 0, AS_TRANSTAB_LO),
               (u64)t->t0_root.pa & ~0xFULL);
    c3_as_wr64(t, 0, AS_TRANSTAB_LO,
               (u64)t->t0_root.pa & AS_TRANSTAB_BASE_MASK);
    c3_check64(t, "as0_transcfg_readback",
               c3_as_rd64(t, 0, AS_TRANSCFG_LO), TRANSCFG_AARCH64_4K);
    c3_check64(t, "as0_memattr_readback",
               c3_as_rd64(t, 0, AS_MEMATTR_LO), MEMATTR_TEST_VAL);
    c3_as_wr64(t, 0, AS_LOCKADDR_LO, 0x0000000012345000ULL);
    c3_check64(t, "as0_lockaddr_readback",
               c3_as_rd64(t, 0, AS_LOCKADDR_LO), 0x0000000012345000ULL);
    c3_wr32(t, REG_MMU_AS_BASE(0) + AS_COMMAND, AS_CMD_LOCK);
    c3_wr32(t, REG_MMU_AS_BASE(0) + AS_COMMAND, AS_CMD_FLUSH_PT);
    c3_wr32(t, REG_MMU_AS_BASE(0) + AS_COMMAND, AS_CMD_FLUSH_MEM);
    c3_wr32(t, REG_MMU_AS_BASE(0) + AS_COMMAND, AS_CMD_UNLOCK);
    c3_check32(t, "as0_commands_status",
               c3_rd32(t, REG_MMU_AS_BASE(0) + AS_STATUS), 0);
    c3_program_as(t, 0, t->t0_root.pa, TRANSCFG_AARCH64_4K);

    c3_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_CLEAR_STATS);
    c3_check32(t, "stats_clear", c3_rd_ctrl(t, C3_CTRL_STATUS), C3_OK);

    /* Positive translations. */
    st = c3_translate(t, 0, VA_DATA, &pa);
    c3_check32(t, "translate_as0_data0_status", st, C3_OK);
    c3_check64(t, "translate_as0_data0_pa", pa, t->data0.pa);
    st = c3_translate(t, 0, VA_DATA + 0x123, &pa);
    c3_check64(t, "translate_as0_offset", pa, t->data0.pa + 0x123);
    st = c3_translate(t, 0, VA_HUGE + 0x1F0008ULL, &pa);
    c3_check64(t, "translate_as0_huge_offset_pa", pa,
               t->huge.pa + 0x1F0008ULL);
    st = c3_translate(t, 1, VA_DATA, &pa);
    c3_check32(t, "translate_as1_status", st, C3_OK);
    c3_check64(t, "translate_as1_data1_pa", pa, t->data1.pa);

    /* Positive DMA WRITE/READ on data0. */
    st = c3_dma(t, 0, VA_DATA, C3_DMA_OP_WRITE, pat_a, NULL, 32);
    c3_check32(t, "dma_write_data0_status", st, C3_OK);
    c3_check_true(t, "dma_write_data0_content",
                  c3_buf_eq(t->data0.va, pat_a, 32) &&
                  ((u8 *)t->data0.va)[32] == 0);
    memset(t->data0.va, 0, 64);
    memcpy(t->data0.va, pat_b, 32);
    mb();
    st = c3_dma(t, 0, VA_DATA, C3_DMA_OP_READ, NULL, buf, 32);
    c3_check32(t, "dma_read_data0_status", st, C3_OK);
    c3_check_true(t, "dma_read_data0_content", c3_buf_eq(buf, pat_b, 32));

    /* Offset/boundary: 16 bytes at page offset 0xFF0 fits exactly. */
    memset(t->data0.va, 0, 4096);
    mb();
    st = c3_dma(t, 0, VA_DATA + 0xFF0, C3_DMA_OP_WRITE, pat_a, NULL, 16);
    c3_check32(t, "dma_boundary_write_status", st, C3_OK);
    c3_check_true(t, "dma_boundary_write_content",
                  c3_buf_eq((u8 *)t->data0.va + 0xFF0, pat_a, 16));

    /* Cross-page request must be rejected as invalid argument. */
    st = c3_dma(t, 0, VA_DATA + 0xFF8, C3_DMA_OP_WRITE, pat_a, NULL, 16);
    c3_check32(t, "dma_cross_page_rejected", st, C3_ERR_INVALID_ARG);

    /* Data page in the order-1 allocation adjacent to the guard page. */
    st = c3_dma(t, 0, VA_DGUARD_DATA, C3_DMA_OP_WRITE, pat_a, NULL, 16);
    c3_check32(t, "dma_dguard_data_write_status", st, C3_OK);
    c3_check_true(t, "dma_dguard_data_write_content",
                  c3_buf_eq(t->dguard.va, pat_a, 16));
    c3_check_true(t, "dguard_canary_intact_after_write",
                  c3_page_is((u8 *)t->dguard.va + PAGE_SIZE_4K,
                             CANARY_BYTE, 4096));

    /* 2MB huge leaf DMA at the last 8 bytes of the 2MB range. */
    st = c3_dma(t, 0, VA_HUGE + 0x1FFFF8ULL, C3_DMA_OP_WRITE, pat_a, NULL, 8);
    c3_check32(t, "dma_huge_leaf_write_status", st, C3_OK);
    c3_check_true(t, "dma_huge_leaf_write_content",
                  c3_buf_eq((u8 *)t->huge.va + 0x1FFFF8ULL, pat_a, 8));
    st = c3_dma(t, 0, VA_HUGE + 0x1FFFF8ULL, C3_DMA_OP_READ, NULL, buf, 8);
    c3_check32(t, "dma_huge_leaf_read_status", st, C3_OK);
    c3_check_true(t, "dma_huge_leaf_read_content",
                  c3_buf_eq(buf, pat_a, 8));

    /* AS1 isolation: same VA, different PGD and data page. */
    st = c3_dma(t, 1, VA_DATA, C3_DMA_OP_WRITE, pat_a, NULL, 32);
    c3_check32(t, "dma_as1_write_status", st, C3_OK);
    c3_check_true(t, "dma_as1_write_content",
                  c3_buf_eq(t->data1.va, pat_a, 32));
    memset(t->data0.va, 0, 32);
    mb();
    st = c3_dma(t, 0, VA_DATA, C3_DMA_OP_WRITE, pat_b, NULL, 32);
    c3_check32(t, "dma_as0_isolation_write_status", st, C3_OK);
    c3_check_true(t, "dma_as0_as1_isolation",
                  c3_buf_eq(t->data0.va, pat_b, 32) &&
                  c3_buf_eq(t->data1.va, pat_a, 32));

    /* RO page: read succeeds, write faults with permission fault. */
    st = c3_dma(t, 0, VA_RO, C3_DMA_OP_READ, NULL, buf, 16);
    c3_check32(t, "dma_ro_read_status", st, C3_OK);
    c3_check_true(t, "dma_ro_read_content",
                  c3_page_is(buf, 0x5A, 16));
    st = c3_dma(t, 0, VA_RO, C3_DMA_OP_WRITE, pat_a, NULL, 16);
    c3_expect_fault(t, "fault_permission_ro_write", 0, VA_RO,
                    C3_FAULT_PERMISSION, 1, false, 0);
    c3_check_true(t, "fault_permission_ro_unchanged",
                  c3_page_is(t->data_ro.va, 0x5A, 4096));

    /* Fault with masked IRQ: raw status must latch, line stays low. */
    c3_wr_ctrl(t, C3_CTRL_AS_SELECT, 0);
    c3_wr_ctrl(t, C3_CTRL_VA_LO, (u32)VA_UNMAPPED);
    c3_wr_ctrl(t, C3_CTRL_VA_HI, 0);
    c3_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_TRANSLATE);
    c3_expect_fault(t, "fault_unmapped_translation", 0, VA_UNMAPPED,
                    C3_FAULT_TRANSLATION, 0, true, t->t0_l3.pa);
    c3_check32(t, "fault_masked_irq_status",
               c3_rd32(t, REG_MMU_IRQ_STATUS), 0);

    /* Fault type/level encoding checks. */
    c3_wr_ctrl(t, C3_CTRL_VA_LO, (u32)VA_BADTYPE1);
    c3_wr_ctrl(t, C3_CTRL_VA_HI, 0);
    c3_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_TRANSLATE);
    c3_expect_fault(t, "fault_bad_type1_l3", 0, VA_BADTYPE1,
                    C3_FAULT_TRANSLATION, 0, false, 0);

    /* Bad type 0 at L3: translation fault, exception type literal 0xC0. */
    st = c3_translate(t, 0, VA_BADTYPE0, NULL);
    {
        u32 fs = c3_rd32(t, REG_MMU_AS_BASE(0) + AS_FAULTSTATUS);
        u32 raw = c3_rd32(t, REG_MMU_IRQ_RAWSTAT);
        u64 fa = c3_as_rd64(t, 0, AS_FAULTADDRESS_LO);

        if (st == C3_FAULT_TRANSLATION && (fs & 0xFFu) == 0xC0u &&
            ((fs >> 3) & 7u) == 0u && fa == VA_BADTYPE0 &&
            (raw & 1u) != 0) {
            t->passed++;
            pr_info("C3-TEST: PASS fault_translation_type_0xc0\n");
        } else {
            t->failures++;
            pr_info("C3-TEST: FAIL fault_translation_type_0xc0 st=0x%x "
                    "fs=0x%x fa=0x%llx raw=0x%x\n", st, fs,
                    (unsigned long long)fa, raw);
        }
    }
    c3_clear_fault(t, 0);
    c3_check32(t, "fault_clear_as0",
               c3_rd32(t, REG_MMU_AS_BASE(0) + AS_FAULTSTATUS), 0);

    /* Guard leaf: ATE points into the canary frame. */
    st = c3_dma(t, 0, VA_GUARD_LEAF, C3_DMA_OP_WRITE, pat_a, NULL, 8);
    c3_expect_fault(t, "fault_guard_leaf", 0, VA_GUARD_LEAF,
                    C3_FAULT_GUARD, 0, true,
                    t->dguard.pa + PAGE_SIZE_4K);
    c3_check_true(t, "guard_leaf_canary_intact",
                  c3_page_is((u8 *)t->dguard.va + PAGE_SIZE_4K,
                             CANARY_BYTE, 4096));

    /* Table frame used as data leaf. */
    st = c3_dma(t, 0, VA_TABLE_LEAF, C3_DMA_OP_WRITE, pat_a, NULL, 8);
    c3_expect_fault(t, "fault_ate_table_kind", 0, VA_TABLE_LEAF,
                    C3_FAULT_ATE_KIND, 0, true, t->t0_l3.pa);

    /* Unlisted data leaf: rejected before touching the frame. */
    st = c3_dma(t, 0, VA_UNLISTED_LEAF, C3_DMA_OP_WRITE, pat_a, NULL, 8);
    c3_expect_fault(t, "fault_ate_unlisted", 0, VA_UNLISTED_LEAF,
                    C3_FAULT_ATE_UNLISTED, 0, true, t->unlisted.pa);
    c3_check_true(t, "fault_ate_unlisted_untouched",
                  c3_page_is(t->unlisted.va, 0, 64));

    /* Missing access flag. */
    st = c3_dma(t, 0, VA_NOAF, C3_DMA_OP_READ, NULL, buf, 8);
    c3_expect_fault(t, "fault_access_flag", 0, VA_NOAF,
                    C3_FAULT_ACCESS_FLAG, 3, true, t->t0_l3.pa);

    /* Access field zero -> permission fault. */
    st = c3_dma(t, 0, VA_NOACCESS, C3_DMA_OP_READ, NULL, buf, 8);
    c3_expect_fault(t, "fault_noaccess_permission", 0, VA_NOACCESS,
                    C3_FAULT_PERMISSION, 1, false, 0);

    /* Misaligned 2MB leaf. */
    st = c3_translate(t, 0, VA_HUGE_BAD, NULL);
    c3_expect_fault(t, "fault_huge_align", 0, VA_HUGE_BAD,
                    C3_FAULT_HUGE_ALIGN, 0, true,
                    t->huge.pa + PAGE_SIZE_4K);

    /* Address size fault: VA above 48 bits. */
    st = c3_translate(t, 0, VA_LIMIT_48, NULL);
    c3_expect_fault(t, "fault_address_size", 0, VA_LIMIT_48,
                    C3_FAULT_ADDRESS_SIZE, 4, false, 0);

    /* Bad PTE targets via tneg_l1 (negative-walk VA_NEG). */
    {
        u64 *nl1 = t->tneg_l1.va;

        WRITE_ONCE(nl1[c3_idx1(VA_NEG)], ENTRY_IS_INVAL);
        mb();
        st = c3_translate(t, 0, VA_NEG, NULL);
        c3_expect_fault(t, "fault_bad_pte_invalid", 0, VA_NEG,
                        C3_FAULT_TRANSLATION, 0, true, t->tneg_l1.pa);

        WRITE_ONCE(nl1[c3_idx1(VA_NEG)], c3_make_pte(t->unlisted.pa));
        mb();
        st = c3_translate(t, 0, VA_NEG, NULL);
        c3_expect_fault(t, "fault_pte_unlisted", 0, VA_NEG,
                        C3_FAULT_TABLE_UNLISTED, 2, true,
                        t->unlisted.pa);

        WRITE_ONCE(nl1[c3_idx1(VA_NEG)], c3_make_pte(t->data0.pa));
        mb();
        st = c3_translate(t, 0, VA_NEG, NULL);
        c3_expect_fault(t, "fault_pte_data_kind", 0, VA_NEG,
                        C3_FAULT_TABLE_KIND, 2, true, t->data0.pa);

        WRITE_ONCE(nl1[c3_idx1(VA_NEG)],
                   c3_make_pte(t->dguard.pa + PAGE_SIZE_4K));
        mb();
        st = c3_translate(t, 0, VA_NEG, NULL);
        c3_expect_fault(t, "fault_pte_guard_kind", 0, VA_NEG,
                        C3_FAULT_GUARD, 0, true,
                        t->dguard.pa + PAGE_SIZE_4K);

        WRITE_ONCE(nl1[c3_idx1(VA_NEG)],
                   c3_make_ate(t->data2.pa, 1, 1, true));
        mb();
        st = c3_translate(t, 0, VA_NEG, NULL);
        c3_expect_fault(t, "fault_ate_unsupported_level", 0, VA_NEG,
                        C3_FAULT_UNSUP_LEVEL, 0, true, t->tneg_l1.pa);

        /* Leave the negative entry invalid. */
        WRITE_ONCE(nl1[c3_idx1(VA_NEG)], ENTRY_IS_INVAL);
        mb();
    }

    /* AS1 switched to UNMAPPED, then restored. */
    c3_program_as(t, 1, t->t1_root.pa, TRANSCFG_UNMAPPED);
    st = c3_translate(t, 1, VA_DATA, NULL);
    c3_expect_fault(t, "fault_as_unmapped", 1, VA_DATA,
                    C3_FAULT_AS_UNMAPPED, 0, false, 0);
    c3_program_as(t, 1, t->t1_root.pa, TRANSCFG_AARCH64_4K);
    st = c3_translate(t, 1, VA_DATA, &pa);
    c3_check32(t, "as1_restore_status", st, C3_OK);
    c3_check64(t, "as1_restore_pa", pa, t->data1.pa);

    /* Unconfigured AS2. */
    c3_wr_ctrl(t, C3_CTRL_AS_SELECT, 2);
    c3_wr_ctrl(t, C3_CTRL_VA_LO, (u32)VA_DATA);
    c3_wr_ctrl(t, C3_CTRL_VA_HI, 0);
    c3_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_TRANSLATE);
    c3_expect_fault(t, "fault_as_unconfigured", 2, VA_DATA,
                    C3_FAULT_TRANSTAB, 2, false, 0);

    c3_check32(t, "irq_masked_count_zero", atomic_read(&t->irq_count), 0);

    /* IRQ line: unmask AS0 bit, trigger a fault, observe handler, clear. */
    c3_wr32(t, REG_MMU_IRQ_MASK, 1u << 0);
    msleep(20);
    prev_irq = atomic_read(&t->irq_count);
    c3_wr_ctrl(t, C3_CTRL_AS_SELECT, 0);
    c3_wr_ctrl(t, C3_CTRL_VA_LO, (u32)VA_UNMAPPED);
    c3_wr_ctrl(t, C3_CTRL_VA_HI, 0);
    c3_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_TRANSLATE);
    c3_check32(t, "irq_fault_status",
               c3_rd32(t, REG_MMU_IRQ_STATUS), 1u << 0);
    msleep(50);
    c3_check_true(t, "irq_handler_fired",
                  atomic_read(&t->irq_count) > prev_irq);
    c3_wr32(t, REG_MMU_IRQ_CLEAR, 1u << 0);
    msleep(20);
    c3_check32(t, "irq_status_cleared",
               c3_rd32(t, REG_MMU_IRQ_STATUS), 0);
    c3_check32(t, "irq_raw_cleared",
               c3_rd32(t, REG_MMU_IRQ_RAWSTAT), 0);
    c3_wr32(t, REG_MMU_IRQ_MASK, 0);

    /* Canary and containment harness tests. */
    c3_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_CHECK_CANARIES);
    c3_check32(t, "canary_check_ok", c3_rd_ctrl(t, C3_CTRL_STATUS), C3_OK);

    reject_before = c3_rd_ctrl(t, C3_CTRL_DMA_REJECT_COUNT);
    {
        u64 guard_pa = t->dguard.pa + PAGE_SIZE_4K;

        c3_wr_ctrl(t, C3_CTRL_TARGET_PA_LO, (u32)guard_pa);
        c3_wr_ctrl(t, C3_CTRL_TARGET_PA_HI, (u32)(guard_pa >> 32));
        c3_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_STRAY_WRITE_ATTEMPT);
        c3_check32(t, "stray_write_rejected",
                   c3_rd_ctrl(t, C3_CTRL_STATUS), C3_FAULT_GUARD);
        c3_check32(t, "stray_write_reject_count",
                   c3_rd_ctrl(t, C3_CTRL_DMA_REJECT_COUNT),
                   reject_before + 1);
        c3_check_true(t, "stray_write_guard_untouched",
                      c3_page_is((u8 *)t->dguard.va + PAGE_SIZE_4K,
                                 CANARY_BYTE, 4096));
    }

    c3_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_CANARY_CORRUPT);
    c3_check32(t, "canary_inject_detected",
               c3_rd_ctrl(t, C3_CTRL_STATUS), C3_FAULT_CANARY);
    c3_check_true(t, "canary_inject_byte_changed",
                  ((u8 *)t->dguard.va)[PAGE_SIZE_4K] != CANARY_BYTE);
    memset((u8 *)t->dguard.va + PAGE_SIZE_4K, CANARY_BYTE, PAGE_SIZE_4K);
    mb();
    c3_wr_ctrl(t, C3_CTRL_CMD, C3_CMD_CHECK_CANARIES);
    c3_check32(t, "canary_restored_ok", c3_rd_ctrl(t, C3_CTRL_STATUS),
               C3_OK);

    /* Final counts. */
    c3_check_true(t, "dma_count_ge_8",
                  c3_rd_ctrl(t, C3_CTRL_DMA_COUNT) >= 8);
    c3_check_true(t, "table_read_count_gt_0",
                  c3_rd_ctrl(t, C3_CTRL_TABLE_READ_COUNT) > 0);
    c3_check_true(t, "final_canary_ok",
                  c3_page_is((u8 *)t->dguard.va + PAGE_SIZE_4K,
                             CANARY_BYTE, 4096));
    return 0;
}

static int c3_probe(struct platform_device *pdev)
{
    struct c3_test *t;
    struct resource *res;
    int ret;

    t = &c3_dev;
    memset(t, 0, sizeof(*t));
    c3_ctx = t;
    atomic_set(&t->irq_count, 0);

    res = platform_get_resource(pdev, IORESOURCE_MEM, 0);
    if (!res) {
        pr_info("C3-TEST: FAIL no_mem_resource\n");
        pr_info("C3-TEST: RESULT FAIL tests=%u failures=%u alloc_fail=%u\n",
                t->passed, t->failures, t->alloc_fail);
        return 0;
    }
    t->base = ioremap(res->start, resource_size(res));
    if (!t->base) {
        pr_info("C3-TEST: FAIL ioremap\n");
        pr_info("C3-TEST: RESULT FAIL tests=%u failures=%u alloc_fail=%u\n",
                t->passed, t->failures, t->alloc_fail);
        return 0;
    }
    pr_info("C3-TEST: BEGIN base=0x%llx size=0x%llx\n",
            (unsigned long long)res->start,
            (unsigned long long)resource_size(res));

    t->irq_mmu = platform_get_irq_byname(pdev, "MMU");
    if (t->irq_mmu >= 0) {
        ret = request_threaded_irq(t->irq_mmu, c3_mmu_irq_handler, NULL,
                                   0, "c3-mmu", t);
        if (ret == 0) {
            t->irq_requested = true;
        } else {
            pr_info("C3-TEST: FAIL request_irq ret=%d\n", ret);
            t->failures++;
        }
    } else {
        pr_info("C3-TEST: FAIL platform_get_irq_byname ret=%d\n",
                t->irq_mmu);
        t->failures++;
    }
    pr_info("C3-TEST: MMU virq=%d requested=%d\n", t->irq_mmu,
            t->irq_requested ? 1 : 0);

    if (c3_alloc(t, &t->t0_root, 0) || c3_alloc(t, &t->t0_l1, 0) ||
        c3_alloc(t, &t->t0_l2, 0) || c3_alloc(t, &t->t0_l3, 0) ||
        c3_alloc(t, &t->tneg_l1, 0) ||
        c3_alloc(t, &t->t1_root, 0) || c3_alloc(t, &t->t1_l1, 0) ||
        c3_alloc(t, &t->t1_l2, 0) || c3_alloc(t, &t->t1_l3, 0) ||
        c3_alloc(t, &t->dguard, 1) ||
        c3_alloc(t, &t->data0, 0) || c3_alloc(t, &t->data_ro, 0) ||
        c3_alloc(t, &t->data2, 0) || c3_alloc(t, &t->data_noaf, 0) ||
        c3_alloc(t, &t->data1, 0) ||
        c3_alloc(t, &t->huge, 9) || c3_alloc(t, &t->unlisted, 0)) {
        pr_info("C3-TEST: RESULT FAIL tests=%u failures=%u alloc_fail=%u\n",
                t->passed, t->failures, t->alloc_fail);
        return 0;
    }
    pr_info("C3-TEST: ALLOC root0=0x%llx data0=0x%llx huge=0x%llx "
            "guard=0x%llx unlisted=0x%llx\n",
            (unsigned long long)t->t0_root.pa,
            (unsigned long long)t->data0.pa,
            (unsigned long long)t->huge.pa,
            (unsigned long long)(t->dguard.pa + PAGE_SIZE_4K),
            (unsigned long long)t->unlisted.pa);
    if (t->huge.pa & (HUGE_PAGE_SIZE_ - 1)) {
        pr_info("C3-TEST: FAIL huge_not_2mb_aligned pa=0x%llx\n",
                (unsigned long long)t->huge.pa);
        t->failures++;
    }

    c3_build_tables(t);
    c3_run_tests(t);

    if (t->failures == 0) {
        pr_info("C3-TEST: RESULT PASS tests=%u failures=0\n", t->passed);
    } else {
        pr_info("C3-TEST: RESULT FAIL tests=%u failures=%u\n",
                t->passed, t->failures);
    }
    return 0;
}

static int c3_remove(struct platform_device *pdev)
{
    struct c3_test *t = c3_ctx;

    (void)pdev;
    if (!t) {
        return 0;
    }
    if (t->irq_requested) {
        free_irq(t->irq_mmu, t);
        t->irq_requested = false;
    }
    c3_free(&t->t0_root);
    c3_free(&t->t0_l1);
    c3_free(&t->t0_l2);
    c3_free(&t->t0_l3);
    c3_free(&t->tneg_l1);
    c3_free(&t->t1_root);
    c3_free(&t->t1_l1);
    c3_free(&t->t1_l2);
    c3_free(&t->t1_l3);
    c3_free(&t->dguard);
    c3_free(&t->data0);
    c3_free(&t->data_ro);
    c3_free(&t->data2);
    c3_free(&t->data_noaf);
    c3_free(&t->data1);
    c3_free(&t->huge);
    c3_free(&t->unlisted);
    if (t->base) {
        iounmap(t->base);
        t->base = NULL;
    }
    pr_info("C3-TEST: REMOVE done\n");
    c3_ctx = NULL;
    return 0;
}

static const struct of_device_id c3_of_match[] = {
    { .compatible = "mediatek,mali" },
    { }
};
MODULE_DEVICE_TABLE(of, c3_of_match);

static struct platform_driver c3_driver = {
    .probe = c3_probe,
    .remove = c3_remove,
    .driver = {
        .name = "c3-mali-test",
        .of_match_table = of_match_ptr(c3_of_match),
    },
};

static int __init c3_init(void)
{
    pr_info("C3-TEST: module init\n");
    return platform_driver_register(&c3_driver);
}

static void __exit c3_exit(void)
{
    platform_driver_unregister(&c3_driver);
    pr_info("C3-TEST: module exit\n");
}

module_init(c3_init);
module_exit(c3_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Kbase-NG Option C C3 emulator-only GPU MMU/DMA containment test");
MODULE_AUTHOR("Kbase-NG");
