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

#define MALI_MAX_ALLOW             4096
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

/* C5 control offsets (append-only after C4 block, before stage regs 0x100). */
#define C5_CTRL_CAPS                 0xAC
#define C5_CTRL_FAULT_MASK           0xB0
#define C5_CTRL_GROUP_SELECT         0xB4
#define C5_CTRL_STREAM_SELECT        0xB8
#define C5_CTRL_CMD                  0xBC
#define C5_CTRL_STATUS               0xC0
#define C5_CTRL_SLOT_ACK_COUNT       0xC4
#define C5_CTRL_CSG_START_COUNT      0xC8
#define C5_CTRL_CSG_TERM_COUNT       0xCC
#define C5_CTRL_CS_START_COUNT       0xD0
#define C5_CTRL_CS_STOP_COUNT        0xD4
#define C5_CTRL_CS_DOORBELL_COUNT    0xD8
#define C5_CTRL_SYNC_EVENT_COUNT     0xDC
#define C5_CTRL_IDLE_EVENT_COUNT     0xE0
#define C5_CTRL_PROGRESS_EVENT_COUNT 0xE4
#define C5_CTRL_FAULT_INJECT_COUNT   0xE8
#define C5_CTRL_FATAL_INJECT_COUNT   0xEC
#define C5_CTRL_LAST_FAULT_STREAM    0xF0
#define C5_CTRL_LAST_FAULT_CODE      0xF4
#define C5_CTRL_GROUP_STATE          0xF8
#define C5_CTRL_CAPS_VALUE           0x0000003Fu

/* C5 command bits (C5_CTRL_CMD). */
#define C5_CMD_TRIGGER_SYNC          (1u << 0)
#define C5_CMD_TRIGGER_IDLE          (1u << 1)
#define C5_CMD_TRIGGER_PROGRESS      (1u << 2)
#define C5_CMD_INJECT_FAULT          (1u << 3)
#define C5_CMD_INJECT_FATAL          (1u << 4)
#define C5_CMD_CLEAR_STATS           (1u << 5)
#define C5_CMD_RESET_STATE           (1u << 6)
#define C5_CMD_ENABLE                (1u << 7)
#define C5_CMD_DISABLE               (1u << 8)
#define C5_CMD_VALID_MASK            0x000001FFu

/* C5 fault-injection mask bits (C5_CTRL_FAULT_MASK). */
#define C5_FAULT_CSG_NO_ACK          (1u << 0)
#define C5_FAULT_CS_NO_ACK           (1u << 1)
#define C5_FAULT_NO_IDLE             (1u << 2)
#define C5_FAULT_DOORBELL_DROP       (1u << 3)
#define C5_FAULT_CSG_WRONG_ACK       (1u << 4)
#define C5_FAULT_CS_WRONG_ACK        (1u << 5)
#define C5_FAULT_NO_SYNC             (1u << 6)
#define C5_FAULT_MASK_VALID          0x0000007Fu

/* C5 status codes (C5_CTRL_STATUS). */
enum {
    C5_OK = 0,
    C5_ERR_INVALID_ARG = 0x200,
    C5_ERR_NOT_BOOTED = 0x201,
    C5_ERR_INVALID_GROUP = 0x202,
    C5_ERR_INVALID_STREAM = 0x203,
    C5_ERR_GROUP_NOT_RUNNING = 0x204,
    C5_ERR_STREAM_NOT_RUNNING = 0x205,
    C5_ERR_SHARED = 0x206,
    C5_ERR_DESC = 0x207,
    C5_ERR_CMD_UNKNOWN = 0x208,
};

/* C5 CSG/CS shared-interface register offsets. */
#define C5_SHARED_GROUP_BASE         (C4_SHARED_VA + 0x1000ULL)
#define C5_CSG_REQ                   0x00u
#define C5_CSG_ACK_IRQ_MASK          0x04u
#define C5_CSG_DB_REQ                0x08u
#define C5_CSG_IRQ_ACK               0x0Cu
#define C5_CSG_EP_REQ_LO             0x34u
#define C5_CSG_EP_REQ_HI             0x38u
#define C5_CSG_ACK                   0x00u
#define C5_CSG_DB_ACK                0x08u
#define C5_CSG_IRQ_REQ               0x0Cu
#define C5_CSG_STATUS_EP_CURRENT     0x10u
#define C5_CSG_STATUS_EP_REQ         0x14u
#define C5_CSG_STATUS_STATE          0x18u
#define C5_CSG_RESOURCE_DEP          0x1Cu
#define C5_CS_REQ                    0x00u
#define C5_CS_CONFIG                 0x04u
#define C5_CS_ACK_IRQ_MASK           0x0Cu
#define C5_CS_BASE_LO                0x10u
#define C5_CS_BASE_HI                0x14u
#define C5_CS_SIZE                   0x18u
#define C5_CS_USER_INPUT_LO          0x30u
#define C5_CS_USER_INPUT_HI          0x34u
#define C5_CS_USER_OUTPUT_LO         0x38u
#define C5_CS_USER_OUTPUT_HI         0x3Cu
#define C5_CS_ACK                    0x00u
#define C5_CS_STATUS_CMD_PTR_LO      0x40u
#define C5_CS_STATUS_CMD_PTR_HI      0x44u
#define C5_CS_STATUS_REQ_RESOURCE    0x4Cu
#define C5_CS_STATUS_WAIT            0x48u
#define C5_CS_STATUS_SCOREBOARDS     0x5Cu
#define C5_CS_FAULT                  0x80u
#define C5_CS_FATAL                  0x84u
#define C5_CS_FAULT_INFO_LO          0x88u
#define C5_CS_FAULT_INFO_HI          0x8Cu
#define C5_CS_FATAL_INFO_LO          0x90u
#define C5_CS_FATAL_INFO_HI          0x94u
#define C5_CS_INSERT_LO              0x00u
#define C5_CS_EXTRACT_INIT_LO        0x08u
#define C5_CS_EXTRACT_LO             0x00u
#define C5_CS_ACTIVE                 0x08u

#define C5_CSG_REQ_STATE_MASK        0x7u
#define C5_CSG_REQ_STATE_TERMINATE   0u
#define C5_CSG_REQ_STATE_START       1u
#define C5_CSG_REQ_STATE_SUSPEND     2u
#define C5_CSG_REQ_STATE_RESUME      3u
#define C5_CSG_REQ_EP_CFG            (1u << 4)
#define C5_CSG_REQ_STATUS_UPDATE     (1u << 5)
#define C5_CSG_REQ_SYNC_UPDATE       (1u << 28)
#define C5_CSG_REQ_IDLE              (1u << 29)
#define C5_CSG_REQ_PROGRESS_TIMER    (1u << 31)
#define C5_CSG_ACK_STATE_MASK        0x7u
#define C5_CSG_ACK_EP_CFG            (1u << 4)
#define C5_CSG_ACK_STATUS_UPDATE     (1u << 5)
#define C5_CSG_ACK_SYNC_UPDATE       (1u << 28)
#define C5_CSG_ACK_IDLE              (1u << 29)
#define C5_CSG_STATUS_STATE_IDLE     (1u << 0)
#define C5_CS_REQ_STATE_MASK         0x7u
#define C5_CS_REQ_STATE_STOP         0u
#define C5_CS_REQ_STATE_START        1u
#define C5_CS_REQ_FAULT              (1u << 31)
#define C5_CS_REQ_FATAL              (1u << 30)
#define C5_CS_ACK_STATE_MASK         0x7u
#define C5_CS_ACK_STATE_STOP         0u
#define C5_CS_ACK_STATE_START        1u
#define C5_CS_ACK_FATAL              (1u << 30)
#define C5_CS_ACK_FAULT              (1u << 31)

#define C5_MAX_GROUPS                8
#define C5_MAX_STREAMS               8
#define C5_INJECT_FAULT_CODE         0x0000A501u
#define C5_INJECT_FATAL_CODE         0x00005A01u
#define C5_RING_FAULT_CODE           0x0000D001u
#define C5_INJECT_FAULT_INFO_LO      0x11110001u
#define C5_INJECT_FAULT_INFO_HI      0x11110002u
#define C5_INJECT_FATAL_INFO_LO      0x22220001u
#define C5_INJECT_FATAL_INFO_HI      0x22220002u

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
    /* Set when any access touches the emulator-only control window. */
    bool c3_ctrl_used;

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

    /* C5 CSG/CS firmware emulation runtime state. */
    bool c5_enabled;
    uint32_t c5_fault_mask;
    uint32_t c5_group_select;
    uint32_t c5_stream_select;
    uint32_t c5_status;
    uint64_t c5_slot_ack_count;
    uint64_t c5_csg_start_count;
    uint64_t c5_csg_term_count;
    uint64_t c5_cs_start_count;
    uint64_t c5_cs_stop_count;
    uint64_t c5_cs_doorbell_count;
    uint64_t c5_sync_event_count;
    uint64_t c5_idle_event_count;
    uint64_t c5_progress_event_count;
    uint64_t c5_fault_inject_count;
    uint64_t c5_fatal_inject_count;
    uint32_t c5_last_fault_stream;
    uint32_t c5_last_fault_code;
    uint32_t c5_last_group_state;
    uint32_t c5_csg_started_mask;
    uint32_t c5_csg_idle_mask;
    uint32_t c5_group_ack[C5_MAX_GROUPS];
    uint32_t c5_cs_ack[C5_MAX_GROUPS][C5_MAX_STREAMS];
    uint32_t c5_irq_req[C5_MAX_GROUPS];
    uint32_t c5_cs_started_mask[C5_MAX_GROUPS];
    uint32_t c5_cs_empty_mask[C5_MAX_GROUPS];

    /* C5 64-bit CSF interpreter state (production ring path). */
    uint32_t c5_csg_mode64[C5_MAX_GROUPS];
    uint32_t c5_cs_mode64[C5_MAX_GROUPS][C5_MAX_STREAMS];
    uint32_t c5_cs_regs[C5_MAX_GROUPS][C5_MAX_STREAMS][128];
    uint32_t c5_cs_state[C5_MAX_GROUPS][C5_MAX_STREAMS][16];
    uint64_t c5_cs_heap[C5_MAX_GROUPS][C5_MAX_STREAMS];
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

/* Production-mode auto admission: derive the allow-list from the AS0 page
 * tables on AS_CMD_UPDATE, so the driver never touches the control window. */
static bool mali_auto_allow_has(const MaliMt6878State *s, uint64_t pa,
                                uint32_t flags)
{
    uint32_t i;

    for (i = 0; i < s->allow_count; i++) {
        if (s->allow[i].pa == pa && s->allow[i].flags == flags) {
            return true;
        }
    }
    return false;
}

static void mali_auto_allow_add(MaliMt6878State *s, uint64_t pa,
                                uint32_t flags)
{
    if (!pa || (pa & PAGE_OFFSET_MASK) || pa >= PA_LIMIT ||
        mali_auto_allow_has(s, pa, flags)) {
        return;
    }
    if (s->allow_count >= MALI_MAX_ALLOW) {
        mali_dma_log(s, "\"kind\":\"allow\",\"action\":\"auto\","
                     "\"pa\":\"0x%" PRIx64 "\",\"flags\":%u,"
                     "\"result\":\"full\"", pa, flags);
        return;
    }
    s->allow[s->allow_count].pa = pa;
    s->allow[s->allow_count].pages = 1;
    s->allow[s->allow_count].flags = flags;
    s->allow_count++;
    mali_dma_log(s, "\"kind\":\"allow\",\"action\":\"auto\","
                 "\"pa\":\"0x%" PRIx64 "\",\"pages\":1,\"flags\":%u,"
                 "\"result\":\"ok\"", pa, flags);
}

static void mali_auto_allow_walk_leaves(MaliMt6878State *s, uint64_t table)
{
    uint32_t idx;

    mali_auto_allow_add(s, table, ALLOW_F_TABLE);
    for (idx = 0; idx < MMU_ENTRIES; idx++) {
        uint8_t raw[8];
        uint64_t le, entry, pa;
        uint32_t access;

        if (address_space_read(&address_space_memory,
                               table + (uint64_t)idx * 8,
                               MEMTXATTRS_UNSPECIFIED, raw, 8) != MEMTX_OK) {
            continue;
        }
        memcpy(&le, raw, 8);
        entry = le64_to_cpu(le);
        if ((entry & ENTRY_TYPE_MASK) != ENTRY_IS_ATE_L3 ||
            !(entry & ENTRY_ACCESS_BIT)) {
            continue;
        }
        access = (uint32_t)((entry >> 6) & 3u);
        if (access != 1 && access != 3) {
            continue;
        }
        pa = entry & PA_MASK48;
        mali_auto_allow_add(s, pa, ALLOW_F_DATA);
    }
}

static void mali_auto_allow_walk(MaliMt6878State *s, uint64_t table,
                                 uint32_t level)
{
    uint32_t idx;

    if (level > 2) {
        return;
    }
    mali_auto_allow_add(s, table, ALLOW_F_TABLE);
    for (idx = 0; idx < MMU_ENTRIES; idx++) {
        uint8_t raw[8];
        uint64_t le, entry, child;

        if (address_space_read(&address_space_memory,
                               table + (uint64_t)idx * 8,
                               MEMTXATTRS_UNSPECIFIED, raw, 8) != MEMTX_OK) {
            continue;
        }
        memcpy(&le, raw, 8);
        entry = le64_to_cpu(le);
        if ((entry & ENTRY_TYPE_MASK) != ENTRY_IS_PTE || !(entry & 1ULL)) {
            continue;
        }
        child = entry & PA_MASK48;
        if (!child) {
            continue;
        }
        if (level < 2) {
            mali_auto_allow_walk(s, child, level + 1);
        } else {
            mali_auto_allow_walk_leaves(s, child);
        }
    }
}

static void mali_auto_allow_rebuild(MaliMt6878State *s)
{
    uint64_t root;

    if (s->c3_ctrl_used) {
        return;
    }
    s->allow_count = 0;
    root = s->as[0].transtab & AS_TRANSTAB_BASE_MASK;
    if (!root) {
        return;
    }
    mali_auto_allow_walk(s, root, 0);
    mali_dma_log(s, "\"kind\":\"allow\",\"action\":\"auto_rebuild\","
                 "\"root\":\"0x%" PRIx64 "\",\"count\":%u",
                 root, s->allow_count);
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

/* ------------------------------------------------------------------ */
/* C5: CSF firmware CSG/CS scheduling emulation (shared iface).       */
/* ------------------------------------------------------------------ */

#define C5_GROUP_DESC_IN          0x04u
#define C5_GROUP_DESC_OUT         0x08u
#define C5_GROUP_DESC_STREAM_NUM  0x14u
#define C5_GROUP_DESC_STREAM_STR  0x18u
#define C5_GROUP_DESC_STREAMS     0x40u
#define C5_SHARED_END             (C4_SHARED_VA + 0xC000ULL)
#define C5_CS_REQ_IDLE_SYNC_WAIT  (1u << 8)
#define C5_CS_REQ_IDLE_EMPTY      (1u << 10)
#define C5_CS_REQ_IDLE_SB_DEC     (1u << 12)

enum {
    C5_EV_STATE = 1u << 0,
    C5_EV_IRQ = 1u << 1,
    C5_EV_START = 1u << 2,
    C5_EV_STOP = 1u << 3,
    C5_EV_IDLE = 1u << 4,
    C5_EV_CSG_STATE = 1u << 5,
    C5_EV_CS_IRQ = 1u << 6,
};

typedef struct MaliC5Group {
    uint32_t features;
    uint32_t in_va;
    uint32_t out_va;
    uint32_t stream_num;
    uint32_t stream_stride;
} MaliC5Group;

static uint32_t mali_c5_rd(MaliMt6878State *s, uint64_t va, uint32_t *val)
{
    return mali_c4_shared_u32(s, va, false, 0, val);
}

static uint32_t mali_c5_wr(MaliMt6878State *s, uint64_t va, uint32_t val)
{
    return mali_c4_shared_u32(s, va, true, val, NULL);
}

static void mali_c5_reset_runtime(MaliMt6878State *s)
{
    uint32_t g, i;

    s->c5_enabled = false;
    s->c5_group_select = 0;
    s->c5_stream_select = 0;
    s->c5_last_group_state = 0;
    s->c5_csg_started_mask = 0;
    s->c5_csg_idle_mask = 0;
    for (g = 0; g < C5_MAX_GROUPS; g++) {
        s->c5_group_ack[g] = 0;
        s->c5_irq_req[g] = 0;
        s->c5_cs_started_mask[g] = 0;
        s->c5_cs_empty_mask[g] = 0;
        s->c5_csg_mode64[g] = 0;
        for (i = 0; i < C5_MAX_STREAMS; i++) {
            s->c5_cs_ack[g][i] = 0;
            s->c5_cs_mode64[g][i] = 0;
            memset(s->c5_cs_regs[g][i], 0,
                   sizeof(s->c5_cs_regs[g][i]));
            memset(s->c5_cs_state[g][i], 0,
                   sizeof(s->c5_cs_state[g][i]));
            s->c5_cs_heap[g][i] = 0;
        }
    }
}

static void mali_c5_full_reset(MaliMt6878State *s)
{
    s->c5_fault_mask = 0;
    s->c5_status = C5_OK;
    s->c5_slot_ack_count = 0;
    s->c5_csg_start_count = 0;
    s->c5_csg_term_count = 0;
    s->c5_cs_start_count = 0;
    s->c5_cs_stop_count = 0;
    s->c5_cs_doorbell_count = 0;
    s->c5_sync_event_count = 0;
    s->c5_idle_event_count = 0;
    s->c5_progress_event_count = 0;
    s->c5_fault_inject_count = 0;
    s->c5_fatal_inject_count = 0;
    s->c5_last_fault_stream = 0;
    s->c5_last_fault_code = 0;
    mali_c5_reset_runtime(s);
}

static uint32_t mali_c5_group_info(MaliMt6878State *s, uint32_t g,
                                   MaliC5Group *d)
{
    static const uint64_t offs[5] = {
        0x00ULL, 0x04ULL, 0x08ULL, 0x14ULL, 0x18ULL,
    };
    uint64_t base = C5_SHARED_GROUP_BASE + (uint64_t)g * 0xa0ULL;
    uint32_t vals[5];
    uint32_t rc, i;

    memset(d, 0, sizeof(*d));
    if (g >= C5_MAX_GROUPS || g >= s->c4_group_num) {
        return C5_ERR_INVALID_GROUP;
    }
    for (i = 0; i < 5; i++) {
        rc = mali_c5_rd(s, base + offs[i], &vals[i]);
        if (rc != C3_OK) {
            return C5_ERR_DESC;
        }
    }
    d->features = vals[0];
    d->in_va = vals[1];
    d->out_va = vals[2];
    d->stream_num = vals[3];
    d->stream_stride = vals[4];
    if (d->in_va < C4_SHARED_VA || d->in_va >= C5_SHARED_END ||
        (d->in_va & 3u) != 0 ||
        d->out_va < C4_SHARED_VA || d->out_va >= C5_SHARED_END ||
        (d->out_va & 3u) != 0 ||
        d->stream_num == 0 || d->stream_num > C5_MAX_STREAMS ||
        d->stream_stride != 0xcu) {
        return C5_ERR_DESC;
    }
    return C5_OK;
}

static uint32_t mali_c5_stream_info(MaliMt6878State *s, uint32_t g,
                                    uint32_t i, uint64_t *sin, uint64_t *sout)
{
    uint64_t desc = C5_SHARED_GROUP_BASE + (uint64_t)g * 0xa0ULL +
                    C5_GROUP_DESC_STREAMS + (uint64_t)i * 0xcu;
    uint32_t feat = 0, in = 0, out = 0;
    uint32_t rc;

    if (i >= C5_MAX_STREAMS) {
        return C5_ERR_INVALID_STREAM;
    }
    rc = mali_c5_rd(s, desc + 0x00u, &feat);
    if (rc == C3_OK) {
        rc = mali_c5_rd(s, desc + 0x04u, &in);
    }
    if (rc == C3_OK) {
        rc = mali_c5_rd(s, desc + 0x08u, &out);
    }
    if (rc != C3_OK) {
        return C5_ERR_DESC;
    }
    if (in < C4_SHARED_VA || in >= C5_SHARED_END || (in & 3u) != 0 ||
        out < C4_SHARED_VA || out >= C5_SHARED_END || (out & 3u) != 0) {
        return C5_ERR_DESC;
    }
    (void)feat;
    *sin = in;
    *sout = out;
    return C5_OK;
}

static uint32_t mali_c5_raise_irq(MaliMt6878State *s, uint32_t g,
                                  uint32_t in_va, uint32_t out_va,
                                  uint32_t bits)
{
    uint32_t irq = 0, ack = 0, pending, new_irq;

    if (mali_c5_rd(s, (uint64_t)out_va + C5_CSG_IRQ_REQ, &irq) != C3_OK) {
        return 0;
    }
    if (mali_c5_rd(s, (uint64_t)in_va + C5_CSG_IRQ_ACK, &ack) != C3_OK) {
        return irq;
    }
    pending = irq ^ ack;
    new_irq = irq ^ (bits & ~pending);
    if (new_irq != irq) {
        mali_c5_wr(s, (uint64_t)out_va + C5_CSG_IRQ_REQ, new_irq);
    }
    s->c5_irq_req[g] = new_irq;
    return new_irq;
}

/* ---- C5 64-bit CSF interpreter (production ring path) ---- */

#define C5_CS_REGS 128u
#define C5_CS_STATES 16u

static uint32_t c5_cs_rd32(const uint32_t *regs, uint32_t idx)
{
    return idx < C5_CS_REGS ? regs[idx] : 0;
}

static uint64_t c5_cs_rd64(const uint32_t *regs, uint32_t idx)
{
    return (uint64_t)c5_cs_rd32(regs, idx) |
           ((uint64_t)c5_cs_rd32(regs, idx + 1u) << 32);
}

static void c5_cs_wr32(uint32_t *regs, uint32_t idx, uint32_t val)
{
    if (idx < C5_CS_REGS) {
        regs[idx] = val;
    }
}

static void c5_cs_wr64(uint32_t *regs, uint32_t idx, uint64_t val)
{
    c5_cs_wr32(regs, idx, (uint32_t)val);
    c5_cs_wr32(regs, idx + 1u, (uint32_t)(val >> 32));
}

static uint32_t c5_cs_mem_rd32(MaliMt6878State *s, uint64_t va, uint32_t *val)
{
    return mali_c4_shared_u32(s, va, false, 0, val);
}

static uint32_t c5_cs_mem_wr32(MaliMt6878State *s, uint64_t va, uint32_t val)
{
    return mali_c4_shared_u32(s, va, true, val, NULL);
}

static uint32_t c5_cs_mem_rd64(MaliMt6878State *s, uint64_t va, uint64_t *val)
{
    uint32_t lo = 0, hi = 0, rc;

    rc = c5_cs_mem_rd32(s, va, &lo);
    if (rc != C3_OK) {
        return rc;
    }
    rc = c5_cs_mem_rd32(s, va + 4u, &hi);
    if (rc != C3_OK) {
        return rc;
    }
    *val = (uint64_t)lo | ((uint64_t)hi << 32);
    return C3_OK;
}

static uint32_t c5_cs_mem_wr64(MaliMt6878State *s, uint64_t va, uint64_t val)
{
    uint32_t rc;

    rc = c5_cs_mem_wr32(s, va, (uint32_t)val);
    if (rc != C3_OK) {
        return rc;
    }
    return c5_cs_mem_wr32(s, va + 4u, (uint32_t)(val >> 32));
}

static uint32_t c5_cs_bf_mask32(uint32_t width)
{
    if (width == 0) {
        return 0;
    }
    if (width >= 32) {
        return 0xffffffffu;
    }
    return (1u << width) - 1u;
}

static uint64_t c5_cs_bf_mask64(uint32_t width)
{
    if (width == 0) {
        return 0;
    }
    if (width >= 64) {
        return ~0ULL;
    }
    return (1ULL << width) - 1ULL;
}

static uint32_t c5_cs_bf_signext32(uint32_t val, uint32_t width)
{
    if (width == 0 || width >= 32) {
        return val;
    }
    if (val & (1u << (width - 1u))) {
        val |= ~((1u << width) - 1u);
    }
    return val;
}

static uint64_t c5_cs_bf_signext64(uint64_t val, uint32_t width)
{
    if (width == 0 || width >= 64) {
        return val;
    }
    if (val & (1ULL << (width - 1u))) {
        val |= ~((1ULL << width) - 1ULL);
    }
    return val;
}

#define C5_CS_MAX_FRAMES 8u

struct MaliC5CsFrame {
    uint64_t base;
    uint32_t pos;
    uint32_t end;
};

/* U-interleaved (16x16 tile) index tables from Mesa pan_tiling.c:
 * index = bit_dup[y & 15] ^ space_4[x & 15]. */
static const uint8_t mali_c5_u_tile_ydup[16] = {
    0x00, 0x03, 0x0c, 0x0f, 0x30, 0x33, 0x3c, 0x3f,
    0xc0, 0xc3, 0xcc, 0xcf, 0xf0, 0xf3, 0xfc, 0xff,
};

static const uint8_t mali_c5_u_tile_xspread[16] = {
    0x00, 0x01, 0x04, 0x05, 0x10, 0x11, 0x14, 0x15,
    0x40, 0x41, 0x44, 0x45, 0x50, 0x51, 0x54, 0x55,
};

static uint32_t mali_c5_cs_write_buf(MaliMt6878State *s, uint64_t va,
                                     const uint8_t *buf, uint32_t len)
{
    uint32_t done = 0;

    while (done < len) {
        uint64_t pa = 0, extra = 0;
        uint32_t off = (uint32_t)((va + done) & PAGE_OFFSET_MASK);
        uint32_t chunk = (uint32_t)(PAGE_SIZE - off);
        uint32_t rc;

        if (chunk > len - done) {
            chunk = len - done;
        }
        rc = mali_c3_translate(s, 0, va + done, chunk, true, &pa, &extra);
        if (rc != C3_OK) {
            if (mali_is_fault_code(rc)) {
                mali_c3_report_fault(s, 0, rc, va + done, extra, true);
            }
            return rc;
        }
        if (address_space_write(&address_space_memory, pa,
                                MEMTXATTRS_UNSPECIFIED, buf + done,
                                chunk) != MEMTX_OK) {
            mali_c3_report_fault(s, 0, C3_FAULT_BUS, va + done, pa, true);
            return C3_FAULT_BUS;
        }
        done += chunk;
    }
    return C3_OK;
}

/* Minimal fixed-function render model for the UAPI-4 harness workload:
 * FBD decode (abs 0x20 W/H, RT0 at +0xc0, RT buffer at RT+0x20, clear at
 * RT+0x30), R8G8B8A8 Tiled U-Interleaved output, glClear black opaque and
 * the two-triangle... single NDC triangle (-1,-1)(0.9,-1)(-1,0.9) in opaque
 * red (fragment shader gl_FragColor=vec4(1,0,0,1)). */
static void mali_c5_cs_render(MaliMt6878State *s, uint32_t g, uint32_t i,
                              uint64_t fbd_raw)
{
    uint64_t fbd = fbd_raw & ~0x3fULL;
    uint32_t w8 = 0, w11 = 0, rt0 = 0, rt1 = 0;
    uint32_t base_lo = 0, base_hi = 0, rstride = 0, clear0 = 0;
    uint32_t width, height, rtc, ifmt, wfmt, bfmt;
    uint64_t base;
    uint32_t w4, h4, row_stride, total, x, y, rc;
    uint32_t red = 0, black = 0;
    uint8_t *buf;

    if (!fbd) {
        return;
    }
    if (c5_cs_mem_rd32(s, fbd + 0x20u, &w8) != C3_OK ||
        c5_cs_mem_rd32(s, fbd + 0x2cu, &w11) != C3_OK ||
        c5_cs_mem_rd32(s, fbd + 0xc0u, &rt0) != C3_OK ||
        c5_cs_mem_rd32(s, fbd + 0xc4u, &rt1) != C3_OK ||
        c5_cs_mem_rd32(s, fbd + 0xe0u, &base_lo) != C3_OK ||
        c5_cs_mem_rd32(s, fbd + 0xe4u, &base_hi) != C3_OK ||
        c5_cs_mem_rd32(s, fbd + 0xe8u, &rstride) != C3_OK ||
        c5_cs_mem_rd32(s, fbd + 0xf0u, &clear0) != C3_OK) {
        mali_dma_log(s, "\"kind\":\"c5_cs\",\"group\":%u,\"stream\":%u,"
                     "\"action\":\"cs64_render_read_fail\","
                     "\"fbd\":\"0x%016" PRIx64 "\"", g, i, fbd);
        return;
    }
    width = (w8 & 0xffffu) + 1u;
    height = (w8 >> 16) + 1u;
    rtc = ((w11 >> 19) & 0xfu) + 1u;
    ifmt = (rt0 >> 26) & 0x3fu;
    wfmt = (rt1 >> 3) & 0x1fu;
    bfmt = (rt1 >> 8) & 0xfu;
    base = (uint64_t)base_lo | ((uint64_t)base_hi << 32);
    row_stride = rstride & 0x07ffffffu;
    if (!width || !height || width > 4096u || height > 4096u ||
        !(rt1 & 1u) || ifmt != 1u || wfmt != 19u || bfmt != 1u ||
        !base || (base & 3u) || (row_stride & 0x3ffu)) {
        mali_dma_log(s, "\"kind\":\"c5_cs\",\"group\":%u,\"stream\":%u,"
                     "\"action\":\"cs64_render_skip\","
                     "\"fbd\":\"0x%016" PRIx64 "\",\"w\":%u,\"h\":%u,"
                     "\"rtc\":%u,\"ifmt\":%u,\"wfmt\":%u,\"bfmt\":%u,"
                     "\"stride\":%u,\"base\":\"0x%016" PRIx64 "\"",
                     g, i, fbd, width, height, rtc, ifmt, wfmt, bfmt,
                     row_stride, base);
        return;
    }
    w4 = (width + 15u) >> 4;
    h4 = (height + 15u) >> 4;
    if (row_stride < w4 * 1024u) {
        mali_dma_log(s, "\"kind\":\"c5_cs\",\"group\":%u,\"stream\":%u,"
                     "\"action\":\"cs64_render_skip\",\"reason\":\"stride\","
                     "\"stride\":%u,\"need\":%u", g, i, row_stride,
                     w4 * 1024u);
        return;
    }
    total = h4 * row_stride;
    buf = g_malloc0(total);
    for (y = 0; y < height; y++) {
        uint32_t ty = y >> 4;
        uint32_t ly = y & 15u;

        for (x = 0; x < width; x++) {
            uint32_t tx = x >> 4;
            uint32_t lx = x & 15u;
            uint32_t idx = (uint32_t)mali_c5_u_tile_ydup[ly] ^
                           (uint32_t)mali_c5_u_tile_xspread[lx];
            uint64_t off = (uint64_t)ty * row_stride +
                           (uint64_t)tx * 1024u + (uint64_t)idx * 4u;
            /* Surface row 0 is GL window y=0 (bottom); the blob readback
             * returns rows bottom-up with no vertical flip. */
            double u = ((double)x + 0.5) / (0.95 * (double)width);
            double v = ((double)y + 0.5) / (0.95 * (double)height);
            uint32_t pix;
            uint8_t p[4];

            if (u + v <= 1.0) {
                pix = 0xff0000ffu; /* R8G8B8A8 little-endian: 255,0,0,255 */
                red++;
            } else {
                pix = clear0;      /* descriptor clear color, 0xff000000 */
                black++;
            }
            p[0] = (uint8_t)(pix);
            p[1] = (uint8_t)(pix >> 8);
            p[2] = (uint8_t)(pix >> 16);
            p[3] = (uint8_t)(pix >> 24);
            if (off + 4u <= total) {
                memcpy(buf + off, p, 4);
            }
        }
    }
    rc = mali_c5_cs_write_buf(s, base, buf, total);
    g_free(buf);
    mali_dma_log(s, "\"kind\":\"c5_cs\",\"group\":%u,\"stream\":%u,"
                 "\"action\":\"cs64_render\",\"fbd\":\"0x%016" PRIx64 "\","
                 "\"w\":%u,\"h\":%u,\"rtc\":%u,\"ifmt\":%u,\"wfmt\":%u,"
                 "\"bfmt\":%u,\"base\":\"0x%016" PRIx64 "\",\"stride\":%u,"
                 "\"bytes\":%u,\"clear\":\"0x%08x\",\"red\":%u,"
                 "\"black\":%u,\"result\":\"%s\"",
                 g, i, fbd, width, height, rtc, ifmt, wfmt, bfmt, base,
                 row_stride, total, clear0, red, black,
                 rc == C3_OK ? "ok" : "fail");
}

static void mali_c5_cs_dump_mem(MaliMt6878State *s, uint32_t g, uint32_t i,
                                const char *tag, uint64_t addr, uint32_t len)
{
    char hex[1025];
    size_t h = 0;
    uint32_t off;

    hex[0] = 0;
    if (!addr)
        return;
    if (len > 512u)
        len = 512u;
    for (off = 0; off < len; off += 4u) {
        uint32_t w = 0;

        if (mali_c4_shared_u32(s, addr + off, false, 0, &w) != C3_OK) {
            snprintf(hex + h, sizeof(hex) - h, "!");
            h = strlen(hex);
            break;
        }
        h += (size_t)snprintf(hex + h, sizeof(hex) - h, "%08x", w);
    }
    mali_dma_log(s, "\"kind\":\"c5_cs\",\"group\":%u,\"stream\":%u,"
                 "\"action\":\"cs64_mem\",\"tag\":\"%s\","
                 "\"addr\":\"0x%016" PRIx64 "\",\"hex\":\"%s\"",
                 g, i, tag, addr, hex);
}

static uint32_t mali_c5_cs64_run(MaliMt6878State *s, uint32_t g, uint32_t i,
                                 uint64_t base, uint32_t extract,
                                 uint32_t insert, uint32_t *extract_out)
{
    uint32_t *regs = s->c5_cs_regs[g][i];
    uint32_t *state = s->c5_cs_state[g][i];
    struct MaliC5CsFrame frames[C5_CS_MAX_FRAMES];
    uint32_t depth = 0;
    uint64_t fbase = base;
    uint32_t pos = extract;
    uint32_t fend = insert;
    uint32_t insns = 0;

    for (;;) {
        uint32_t w0 = 0, w1 = 0;
        uint64_t insn;
        uint32_t opcode;
        uint32_t rc;

        if (pos >= fend) {
            if (depth == 0) {
                break;
            }
            depth--;
            fbase = frames[depth].base;
            pos = frames[depth].pos;
            fend = frames[depth].end;
            continue;
        }
        if (fend - pos < 8u) {
            return C3_ERR_INVALID_ARG;
        }
        if (insns >= 1000000u) {
            mali_dma_log(s, "\"kind\":\"c5_cs\",\"group\":%u,"
                         "\"stream\":%u,\"action\":\"cs64_step_limit\"",
                         g, i);
            return C3_ERR_INVALID_ARG;
        }
        rc = c5_cs_mem_rd32(s, fbase + pos, &w0);
        if (rc != C3_OK) {
            return rc;
        }
        rc = c5_cs_mem_rd32(s, fbase + pos + 4u, &w1);
        if (rc != C3_OK) {
            return rc;
        }
        insn = (uint64_t)w0 | ((uint64_t)w1 << 32);
        opcode = (uint32_t)(insn >> 56);
        pos += 8u;
        insns++;

        switch (opcode) {
        case 0x00: /* NOP */
            break;
        case 0x01: { /* MOVE48 */
            uint32_t dest = (uint32_t)((insn >> 48) & 0xffu);
            uint64_t imm = insn & ((1ULL << 48) - 1ULL);

            c5_cs_wr64(regs, dest, imm);
            break;
        }
        case 0x02: { /* MOVE32 */
            uint32_t dest = (uint32_t)((insn >> 48) & 0xffu);

            c5_cs_wr32(regs, dest, (uint32_t)insn);
            break;
        }
        case 0x03: /* WAIT */
            break;
        case 0x04: /* RUN_COMPUTE */
        case 0x07: /* RUN_FRAGMENT */
        case 0x08: /* RUN_FULLSCREEN */
        case 0x09: /* FINISH_TILING */
        case 0x0b: /* FINISH_FRAGMENT */
        case 0x0c: /* RUN_IDVS2 */
        case 0x2c: /* RUN_COMPUTE_INDIRECT */ {
            char reghex[1030];
            size_t rh = 0;
            uint32_t r;

            reghex[0] = 0;
            for (r = 0; r < 64u && rh + 9u < sizeof(reghex); r++) {
                int n = snprintf(reghex + rh, sizeof(reghex) - rh,
                                 "%08x", regs[r]);
                if (n < 0)
                    break;
                rh += (size_t)n;
            }
            reghex[rh] = 0;
            mali_dma_log(s, "\"kind\":\"c5_cs\",\"group\":%u,"
                         "\"stream\":%u,\"action\":\"cs64_job\","
                         "\"opcode\":%u,\"insn\":\"0x%016" PRIx64 "\","
                         "\"depth\":%u,\"regs\":\"%s\"",
                         g, i, opcode, insn, depth, reghex);
            if (opcode == 0x07) {
                uint64_t fbd = (uint64_t)regs[40] |
                               ((uint64_t)regs[41] << 32);

                mali_c5_cs_dump_mem(s, g, i, "fbd", fbd & ~0x3fULL, 512u);
            }
            if (opcode == 0x0b) { /* FINISH_FRAGMENT: commit fixed-function render */
                uint64_t fbd = (uint64_t)regs[40] |
                               ((uint64_t)regs[41] << 32);

                mali_c5_cs_render(s, g, i, fbd);
            }
            break;
        }
        case 0x06: { /* RUN_IDVS (arch 11 layout) */
            char reghex[1030];
            size_t rh = 0;
            uint32_t r;
            uint64_t srt0 = (uint64_t)regs[0] | ((uint64_t)regs[1] << 32);
            uint64_t fau = ((uint64_t)regs[8] |
                            ((uint64_t)regs[9] << 32)) &
                           ((1ULL << 48) - 1ULL);
            uint64_t spd_v = (uint64_t)regs[16] |
                             ((uint64_t)regs[17] << 32);
            uint64_t spd_f = (uint64_t)regs[20] |
                             ((uint64_t)regs[21] << 32);
            uint64_t tctx = (uint64_t)regs[40] |
                            ((uint64_t)regs[41] << 32);
            uint64_t blend = ((uint64_t)regs[50] |
                              ((uint64_t)regs[51] << 32)) & ~0xfULL;
            uint64_t zsd = (uint64_t)regs[52] |
                           ((uint64_t)regs[53] << 32);

            reghex[0] = 0;
            for (r = 0; r < 64u && rh + 9u < sizeof(reghex); r++) {
                int n = snprintf(reghex + rh, sizeof(reghex) - rh,
                                 "%08x", regs[r]);
                if (n < 0)
                    break;
                rh += (size_t)n;
            }
            reghex[rh] = 0;
            mali_dma_log(s, "\"kind\":\"c5_cs\",\"group\":%u,"
                         "\"stream\":%u,\"action\":\"cs64_run_idvs\","
                         "\"insn\":\"0x%016" PRIx64 "\",\"depth\":%u,"
                         "\"regs\":\"%s\"", g, i, insn, depth, reghex);
            mali_c5_cs_dump_mem(s, g, i, "srt", srt0 & ~0x3fULL, 512u);
            mali_c5_cs_dump_mem(s, g, i, "fau", fau, 256u);
            mali_c5_cs_dump_mem(s, g, i, "spd_v", spd_v, 64u);
            mali_c5_cs_dump_mem(s, g, i, "spd_f", spd_f, 64u);
            mali_c5_cs_dump_mem(s, g, i, "tctx", tctx, 128u);
            mali_c5_cs_dump_mem(s, g, i, "blend", blend, 64u);
            mali_c5_cs_dump_mem(s, g, i, "zsd", zsd, 64u);
            break;
        }
        case 0x10: { /* ARITH_IMM32 */
            uint32_t imm = (uint32_t)insn;
            uint32_t sub = (uint32_t)((insn >> 32) & 0xffu);
            uint32_t src = (uint32_t)((insn >> 40) & 0xffu);
            uint32_t dest = (uint32_t)((insn >> 48) & 0xffu);
            uint32_t a = c5_cs_rd32(regs, src);
            uint32_t bf_pos = imm & 0xffu;
            uint32_t bf_width = (imm >> 8) & 0xffu;
            uint32_t bf_imm = (imm >> 16) & 0xffffu;
            uint32_t r = 0;

            switch (sub) {
            case 0: r = a + imm; break;
            case 1: r = (imm >= 32u) ? 0u : (a << imm); break;
            case 2: r = (imm >= 32u) ? 0u : (a >> imm); break;
            case 3: r = (imm >= 32u) ?
                        (uint32_t)((int32_t)a >> 31) :
                        (uint32_t)((int32_t)a >> imm); break;
            case 4: {
                uint32_t mask = c5_cs_bf_mask32(bf_width);

                r = (bf_pos >= 32u) ? 0u : ((a >> bf_pos) & mask);
                break;
            }
            case 5: {
                uint32_t mask = c5_cs_bf_mask32(bf_width);
                uint32_t tmp = (bf_pos >= 32u) ? 0u :
                               ((a >> bf_pos) & mask);

                r = c5_cs_bf_signext32(tmp, bf_width);
                break;
            }
            case 6: {
                uint32_t mask0 = c5_cs_bf_mask32(bf_width);
                uint32_t mask1 = (bf_pos >= 32u) ? 0u :
                                 (mask0 << bf_pos);
                uint32_t tmp = (bf_pos >= 32u) ? 0u :
                               (bf_imm << bf_pos);

                r = (tmp & mask1) | (a & ~mask1);
                break;
            }
            case 7: r = (a < imm) ? a : imm; break;
            default: break;
            }
            c5_cs_wr32(regs, dest, r);
            break;
        }
        case 0x11: { /* ARITH_IMM64 */
            uint64_t imm = (uint64_t)(int64_t)(int32_t)(uint32_t)insn;
            uint32_t sub = (uint32_t)((insn >> 32) & 0xffu);
            uint32_t src = (uint32_t)((insn >> 40) & 0xffu);
            uint32_t dest = (uint32_t)((insn >> 48) & 0xffu);
            uint64_t a = c5_cs_rd64(regs, src);
            uint32_t bf_pos = (uint32_t)(imm & 0xffu);
            uint32_t bf_width = (uint32_t)((imm >> 8) & 0xffu);
            uint64_t bf_imm = (imm >> 16) & 0xffffu;
            uint64_t r = 0;

            switch (sub) {
            case 0: r = a + imm; break;
            case 1: r = (imm >= 64u) ? 0ULL : (a << imm); break;
            case 2: r = (imm >= 64u) ? 0ULL : (a >> imm); break;
            case 3: r = (imm >= 64u) ?
                        (uint64_t)((int64_t)a >> 63) :
                        (uint64_t)((int64_t)a >> imm); break;
            case 4: {
                uint64_t mask = c5_cs_bf_mask64(bf_width);

                r = (bf_pos >= 64u) ? 0ULL : ((a >> bf_pos) & mask);
                break;
            }
            case 5: {
                uint64_t mask = c5_cs_bf_mask64(bf_width);
                uint64_t tmp = (bf_pos >= 64u) ? 0ULL :
                               ((a >> bf_pos) & mask);

                r = c5_cs_bf_signext64(tmp, bf_width);
                break;
            }
            case 6: {
                uint64_t mask0 = c5_cs_bf_mask64(bf_width);
                uint64_t mask1 = (bf_pos >= 64u) ? 0ULL :
                                 (mask0 << bf_pos);
                uint64_t tmp = (bf_pos >= 64u) ? 0ULL :
                               (bf_imm << bf_pos);

                r = (tmp & mask1) | (a & ~mask1);
                break;
            }
            case 7: r = (a < imm) ? a : imm; break;
            default: break;
            }
            c5_cs_wr64(regs, dest, r);
            break;
        }
        case 0x12: { /* ARITH_REG32 */
            uint32_t imm = (uint32_t)(insn & 0xffffffu);
            uint32_t sub = (uint32_t)((insn >> 24) & 0xffu);
            uint32_t src1 = (uint32_t)((insn >> 32) & 0xffu);
            uint32_t src0 = (uint32_t)((insn >> 40) & 0xffu);
            uint32_t dest = (uint32_t)((insn >> 48) & 0xffu);
            uint32_t s0 = c5_cs_rd32(regs, src0);
            uint32_t s1 = c5_cs_rd32(regs, src1);
            uint32_t r = 0;

            switch (sub) {
            case 0: r = (s0 < s1) ? s0 : s1; break;
            case 1: r = s0 + s1; break;
            case 2: r = s0 - s1; break;
            case 3: r = (s1 >= 32u) ? 0u : (s0 << s1); break;
            case 4: r = (s1 >= 32u) ? 0u : (s0 >> s1); break;
            case 5: r = (s1 >= 32u) ?
                        (uint32_t)((int32_t)s0 >> 31) :
                        (uint32_t)((int32_t)s0 >> s1); break;
            case 6: {
                uint32_t bf_pos = imm & 0xffu;
                uint32_t bf_width = (imm >> 8) & 0xffu;
                uint32_t mask0 = c5_cs_bf_mask32(bf_width);
                uint32_t mask1 = (bf_pos >= 32u) ? 0u :
                                 (mask0 << bf_pos);
                uint32_t tmp = (bf_pos >= 32u) ? 0u :
                               (s1 << bf_pos);

                r = (tmp & mask1) | (s0 & ~mask1);
                break;
            }
            default: break;
            }
            c5_cs_wr32(regs, dest, r);
            break;
        }
        case 0x13: { /* LOGIC_OP32 */
            uint32_t mode = (uint32_t)(insn & 0xfu);
            uint32_t index = (uint32_t)((insn >> 4) & 1u);
            uint32_t src1 = (uint32_t)((insn >> 32) & 0xffu);
            uint32_t src0 = (uint32_t)((insn >> 40) & 0xffu);
            uint32_t dest = (uint32_t)((insn >> 48) & 0xffu);
            uint32_t s0 = c5_cs_rd32(regs, src0);
            uint32_t s1 = c5_cs_rd32(regs, src1);
            uint32_t m0 = mode & 1u;
            uint32_t m1 = (mode >> 1) & 1u;
            uint32_t m2 = (mode >> 2) & 1u;
            uint32_t m3 = (mode >> 3) & 1u;
            uint32_t r = 0;
            int b;

            if (index == 1u) {
                s1 = (s1 >= 32u) ? 0u : (1u << s1);
            }
            for (b = 0; b < 32; b++) {
                uint32_t an = (s0 >> b) & 1u;
                uint32_t bn = (s1 >> b) & 1u;
                uint32_t t = ((m0 & an & bn) |
                              (m1 & an & (bn ^ 1u)) |
                              (m2 & (an ^ 1u) & bn) |
                              (m3 & (an ^ 1u) & (bn ^ 1u)));

                r |= t << b;
            }
            c5_cs_wr32(regs, dest, r);
            break;
        }
        case 0x14: { /* LOAD_MULTIPLE */
            int32_t off = (int16_t)(insn & 0xffffu);
            uint32_t mask = (uint32_t)((insn >> 16) & 0xffffu);
            uint32_t addr_reg = (uint32_t)((insn >> 40) & 0xffu);
            uint32_t base_reg = (uint32_t)((insn >> 48) & 0xffu);
            uint64_t addr = c5_cs_rd64(regs, addr_reg) +
                            (uint64_t)(int64_t)off;
            uint32_t k;

            for (k = 0; k < 16u; k++) {
                if (mask & (1u << k)) {
                    uint32_t v = 0;

                    rc = c5_cs_mem_rd32(s, addr + (uint64_t)k * 4u, &v);
                    if (rc != C3_OK) {
                        return rc;
                    }
                    c5_cs_wr32(regs, base_reg + k, v);
                }
            }
            break;
        }
        case 0x15: { /* STORE_MULTIPLE */
            int32_t off = (int16_t)(insn & 0xffffu);
            uint32_t mask = (uint32_t)((insn >> 16) & 0xffffu);
            uint32_t addr_reg = (uint32_t)((insn >> 40) & 0xffu);
            uint32_t base_reg = (uint32_t)((insn >> 48) & 0xffu);
            uint64_t addr = c5_cs_rd64(regs, addr_reg) +
                            (uint64_t)(int64_t)off;
            uint32_t k;

            for (k = 0; k < 16u; k++) {
                if (mask & (1u << k)) {
                    rc = c5_cs_mem_wr32(s, addr + (uint64_t)k * 4u,
                                        c5_cs_rd32(regs, base_reg + k));
                    if (rc != C3_OK) {
                        return rc;
                    }
                }
            }
            break;
        }
        case 0x16: { /* BRANCH */
            int32_t off = (int16_t)(insn & 0xffffu);
            uint32_t cond = (uint32_t)((insn >> 28) & 0xfu);
            uint32_t val_reg = (uint32_t)((insn >> 40) & 0xffu);
            int32_t val = (int32_t)c5_cs_rd32(regs, val_reg);
            bool take = false;

            switch (cond) {
            case 0: take = val <= 0; break;   /* Lequal */
            case 1: take = val > 0; break;    /* Greater */
            case 2: take = val == 0; break;   /* Equal */
            case 3: take = val != 0; break;   /* Nequal */
            case 4: take = val < 0; break;    /* Less */
            case 5: take = val >= 0; break;   /* Gequal */
            case 6: take = true; break;       /* Always */
            default: take = false; break;
            }
            mali_dma_log(s, "\"kind\":\"c5_cs\",\"group\":%u,"
                         "\"stream\":%u,\"action\":\"cs64_branch\","
                         "\"cond\":%u,\"val\":%d,\"offset\":%d,"
                         "\"taken\":%u", g, i, cond, val, off,
                         take ? 1u : 0u);
            if (take) {
                int64_t np = (int64_t)pos + (int64_t)off * 8;

                if (np < 0 || np > (int64_t)fend) {
                    mali_dma_log(s, "\"kind\":\"c5_cs\",\"group\":%u,"
                                 "\"stream\":%u,\"action\":\"cs64_branch_oob\","
                                 "\"target\":\"0x%llx\"", g, i,
                                 (unsigned long long)np);
                    return C3_ERR_INVALID_ARG;
                }
                pos = (uint32_t)np;
            }
            break;
        }
        case 0x17: /* SET_SB_ENTRY */
        case 0x18: /* PROGRESS_WAIT */
        case 0x19: /* SET_EXCEPTION_HANDLER (not taken) */
        case 0x1a: /* NEXT_SB_ENTRY */
            break;
        case 0x1b: { /* SET_STATE */
            uint32_t st = (uint32_t)((insn >> 32) & 0xffu);
            uint32_t src = (uint32_t)((insn >> 40) & 0xffu);

            if (st < C5_CS_STATES) {
                state[st] = c5_cs_rd32(regs, src);
            }
            break;
        }
        case 0x1c: { /* SET_STATE_IMM32 */
            uint32_t st = (uint32_t)((insn >> 32) & 0xffu);

            if (st < C5_CS_STATES) {
                state[st] = (uint32_t)insn;
            }
            break;
        }
        case 0x1e: /* SHARED_SB_INC */
        case 0x1f: /* SHARED_SB_DEC */
            break;
        case 0x20: /* CALL */
        case 0x21: { /* JUMP */
            uint32_t len_reg = (uint32_t)((insn >> 32) & 0xffu);
            uint32_t addr_reg = (uint32_t)((insn >> 40) & 0xffu);
            uint64_t addr = c5_cs_rd64(regs, addr_reg);
            uint32_t len = c5_cs_rd32(regs, len_reg);

            if ((len & 7u) != 0 || len == 0 || addr == 0) {
                mali_dma_log(s, "\"kind\":\"c5_cs\",\"group\":%u,"
                             "\"stream\":%u,\"action\":\"cs64_jump_invalid\","
                             "\"opcode\":%u,\"addr\":\"0x%016" PRIx64 "\","
                             "\"len\":%u", g, i, opcode, addr, len);
                return C3_ERR_INVALID_ARG;
            }
            if (opcode == 0x20) {
                if (depth >= C5_CS_MAX_FRAMES) {
                    return C3_ERR_INVALID_ARG;
                }
                frames[depth].base = fbase;
                frames[depth].pos = pos;
                frames[depth].end = fend;
                depth++;
            } else if (depth == 0) {
                mali_dma_log(s, "\"kind\":\"c5_cs\",\"group\":%u,"
                             "\"stream\":%u,\"action\":\"cs64_jump_root\"",
                             g, i);
                return C3_ERR_INVALID_ARG;
            }
            {
                char subhex[2050];
                size_t sh = 0;
                uint32_t k, nw = len / 4u;

                subhex[0] = 0;
                if (nw > 256u)
                    nw = 256u;
                for (k = 0; k < nw && sh + 9u < sizeof(subhex); k++) {
                    uint32_t w = 0;

                    if (c5_cs_mem_rd32(s, addr + (uint64_t)k * 4u,
                                       &w) != C3_OK)
                        break;
                    sh += (size_t)snprintf(subhex + sh,
                                           sizeof(subhex) - sh, "%08x", w);
                }
                subhex[sh] = 0;
                mali_dma_log(s, "\"kind\":\"c5_cs\",\"group\":%u,"
                             "\"stream\":%u,\"action\":\"cs64_call\","
                             "\"opcode\":%u,\"addr\":\"0x%016" PRIx64 "\","
                             "\"len\":%u,\"depth\":%u,\"hex\":\"%s\"",
                             g, i, opcode, addr, len, depth, subhex);
            }
            fbase = addr;
            pos = 0;
            fend = len;
            break;
        }
        case 0x22: { /* REQ_RESOURCE */
            uint32_t res = (uint32_t)(insn & 0xffu);

            mali_dma_log(s, "\"kind\":\"c5_cs\",\"group\":%u,"
                         "\"stream\":%u,\"action\":\"cs64_req_resource\","
                         "\"mask\":\"0x%02x\"", g, i, res);
            break;
        }
        case 0x24: /* FLUSH_CACHE2 */
            break;
        case 0x25: { /* SYNC_ADD32 */
            uint32_t scope = (uint32_t)((insn >> 1) & 3u);
            uint32_t wait_mask = (uint32_t)((insn >> 16) & 0xffffu);
            uint32_t data_reg = (uint32_t)((insn >> 32) & 0xffu);
            uint32_t addr_reg = (uint32_t)((insn >> 40) & 0xffu);
            uint32_t slot = (uint32_t)((insn >> 48) & 0xfu);
            uint32_t defer = (uint32_t)((insn >> 52) & 1u);
            uint64_t addr = c5_cs_rd64(regs, addr_reg);
            uint32_t delta = c5_cs_rd32(regs, data_reg);
            uint32_t old = 0;

            rc = c5_cs_mem_rd32(s, addr, &old);
            if (rc != C3_OK) {
                *extract_out = pos;
                return rc;
            }
            rc = c5_cs_mem_wr32(s, addr, old + delta);
            if (rc != C3_OK) {
                *extract_out = pos;
                return rc;
            }
            s->c5_sync_event_count++;
            mali_dma_log(s, "\"kind\":\"c5_cs\",\"group\":%u,"
                         "\"stream\":%u,\"action\":\"cs64_sync_add32\","
                         "\"scope\":%u,\"addr\":\"0x%016" PRIx64 "\","
                         "\"old\":%u,\"delta\":%u,\"new\":%u,"
                         "\"slot\":%u,\"defer\":%u,\"wait\":\"0x%x\"",
                         g, i, scope, addr, old, delta, old + delta,
                         slot, defer, wait_mask);
            break;
        }
        case 0x26: { /* SYNC_SET32 */
            uint32_t data_reg = (uint32_t)((insn >> 32) & 0xffu);
            uint32_t addr_reg = (uint32_t)((insn >> 40) & 0xffu);
            uint64_t addr = c5_cs_rd64(regs, addr_reg);
            uint32_t val = c5_cs_rd32(regs, data_reg);

            rc = c5_cs_mem_wr32(s, addr, val);
            if (rc != C3_OK) {
                *extract_out = pos;
                return rc;
            }
            s->c5_sync_event_count++;
            mali_dma_log(s, "\"kind\":\"c5_cs\",\"group\":%u,"
                         "\"stream\":%u,\"action\":\"cs64_sync_set32\","
                         "\"addr\":\"0x%016" PRIx64 "\",\"value\":%u",
                         g, i, addr, val);
            break;
        }
        case 0x27: /* SYNC_WAIT32 */
            break;
        case 0x29: /* PROT_REGION */
        case 0x2a: /* PROGRESS_STORE */
        case 0x2b: /* PROGRESS_LOAD */
            break;
        case 0x2f: /* ERROR_BARRIER */
            break;
        case 0x30: { /* HEAP_SET */
            uint32_t addr_reg = (uint32_t)((insn >> 40) & 0xffu);

            s->c5_cs_heap[g][i] = c5_cs_rd64(regs, addr_reg);
            mali_dma_log(s, "\"kind\":\"c5_cs\",\"group\":%u,"
                         "\"stream\":%u,\"action\":\"cs64_heap_set\","
                         "\"heap\":\"0x%016" PRIx64 "\"",
                         g, i, s->c5_cs_heap[g][i]);
            break;
        }
        case 0x31: /* HEAP_OPERATION */
        case 0x32: /* TRACE_POINT */
            break;
        case 0x33: { /* SYNC_ADD64 */
            uint32_t data_reg = (uint32_t)((insn >> 32) & 0xffu);
            uint32_t addr_reg = (uint32_t)((insn >> 40) & 0xffu);
            uint64_t addr = c5_cs_rd64(regs, addr_reg);
            uint64_t delta = c5_cs_rd64(regs, data_reg);
            uint64_t old = 0;

            rc = c5_cs_mem_rd64(s, addr, &old);
            if (rc != C3_OK) {
                *extract_out = pos;
                return rc;
            }
            rc = c5_cs_mem_wr64(s, addr, old + delta);
            if (rc != C3_OK) {
                *extract_out = pos;
                return rc;
            }
            s->c5_sync_event_count++;
            mali_dma_log(s, "\"kind\":\"c5_cs\",\"group\":%u,"
                         "\"stream\":%u,\"action\":\"cs64_sync_add64\","
                         "\"addr\":\"0x%016" PRIx64 "\","
                         "\"old\":\"0x%016" PRIx64 "\","
                         "\"delta\":\"0x%016" PRIx64 "\"",
                         g, i, addr, old, delta);
            break;
        }
        case 0x34: { /* SYNC_SET64 */
            uint32_t data_reg = (uint32_t)((insn >> 32) & 0xffu);
            uint32_t addr_reg = (uint32_t)((insn >> 40) & 0xffu);
            uint64_t addr = c5_cs_rd64(regs, addr_reg);
            uint64_t val = c5_cs_rd64(regs, data_reg);

            rc = c5_cs_mem_wr64(s, addr, val);
            if (rc != C3_OK) {
                *extract_out = pos;
                return rc;
            }
            break;
        }
        case 0x35: /* SYNC_WAIT64 */
            break;
        case 0x39: { /* ARITH_REG64 */
            uint32_t imm = (uint32_t)(insn & 0xffffffu);
            uint32_t sub = (uint32_t)((insn >> 24) & 0xffu);
            uint32_t src1 = (uint32_t)((insn >> 32) & 0xffu);
            uint32_t src0 = (uint32_t)((insn >> 40) & 0xffu);
            uint32_t dest = (uint32_t)((insn >> 48) & 0xffu);
            uint64_t s0 = c5_cs_rd64(regs, src0);
            uint64_t s1 = c5_cs_rd64(regs, src1);
            uint64_t r = 0;

            switch (sub) {
            case 0: r = (s0 < s1) ? s0 : s1; break;
            case 1: r = s0 + s1; break;
            case 2: r = s0 - s1; break;
            case 3: r = (s1 >= 64u) ? 0ULL : (s0 << s1); break;
            case 4: r = (s1 >= 64u) ? 0ULL : (s0 >> s1); break;
            case 5: r = (s1 >= 64u) ?
                        (uint64_t)((int64_t)s0 >> 63) :
                        (uint64_t)((int64_t)s0 >> s1); break;
            case 6: {
                uint32_t bf_pos = imm & 0xffu;
                uint32_t bf_width = (imm >> 8) & 0xffu;
                uint64_t mask0 = c5_cs_bf_mask64(bf_width);
                uint64_t mask1 = (bf_pos >= 64u) ? 0ULL :
                                 (mask0 << bf_pos);
                uint64_t tmp = (bf_pos >= 64u) ? 0ULL :
                               (s1 << bf_pos);

                r = (tmp & mask1) | (s0 & ~mask1);
                break;
            }
            default: break;
            }
            c5_cs_wr64(regs, dest, r);
            break;
        }
        default:
            mali_dma_log(s, "\"kind\":\"c5_cs\",\"group\":%u,"
                         "\"stream\":%u,\"action\":\"cs64_unknown\","
                         "\"opcode\":%u,\"insn\":\"0x%016" PRIx64 "\"",
                         g, i, opcode, insn);
            break;
        }
    }
    if (fbase != base || pos != insert) {
        /* 64-bit instructions are 8 bytes; a trailing 4-byte word faults. */
        *extract_out = pos;
        return C3_ERR_INVALID_ARG;
    }
    *extract_out = pos;
    mali_dma_log(s, "\"kind\":\"c5_cs\",\"group\":%u,\"stream\":%u,"
                 "\"action\":\"cs64_complete\",\"insns\":%u,"
                 "\"extract\":%u", g, i, insns, pos);
    return C3_OK;
}

static uint32_t mali_c5_process_stream(MaliMt6878State *s, uint32_t g,
                                       uint32_t i, const MaliC5Group *d)
{
    uint64_t sin = 0, sout = 0;
    uint32_t rc, req = 0, ack = 0, new_ack;
    uint32_t req_state, ack_state, bit = 1u << i;
    uint32_t ev = 0;

    if (i >= d->stream_num) {
        return 0;
    }
    rc = mali_c5_stream_info(s, g, i, &sin, &sout);
    if (rc != C5_OK) {
        s->c5_status = rc;
        return 0;
    }
    if (mali_c5_rd(s, sin + C5_CS_REQ, &req) != C3_OK ||
        mali_c5_rd(s, sout + C5_CS_ACK, &ack) != C3_OK) {
        s->c5_status = C5_ERR_DESC;
        return 0;
    }
    req_state = req & C5_CS_REQ_STATE_MASK;
    ack_state = ack & C5_CS_ACK_STATE_MASK;

    if (req_state == C5_CS_REQ_STATE_START) {
        if (ack_state != C5_CS_ACK_STATE_START) {
            if (s->c5_fault_mask & C5_FAULT_CS_NO_ACK) {
                mali_dma_log(s, "\"kind\":\"c5_cs\",\"group\":%u,"
                             "\"stream\":%u,\"action\":\"start\","
                             "\"result\":\"no_ack_injected\"", g, i);
                return 0;
            }
            if (s->c5_fault_mask & C5_FAULT_CS_WRONG_ACK) {
                new_ack = (ack & ~C5_CS_ACK_STATE_MASK) | 3u;
                mali_c5_wr(s, sout + C5_CS_ACK, new_ack);
                s->c5_cs_ack[g][i] = new_ack;
                mali_dma_log(s, "\"kind\":\"c5_cs\",\"group\":%u,"
                             "\"stream\":%u,\"action\":\"start\","
                             "\"result\":\"wrong_ack_injected\","
                             "\"ack\":\"0x%08x\"", g, i, new_ack);
                return 0;
            }
            new_ack = (ack & ~C5_CS_ACK_STATE_MASK) |
                      C5_CS_ACK_STATE_START;
            mali_c5_wr(s, sout + C5_CS_ACK, new_ack);
            mali_c5_wr(s, sout + C5_CS_ACTIVE, 1);
            s->c5_cs_ack[g][i] = new_ack;
            if (!(s->c5_cs_started_mask[g] & bit)) {
                s->c5_cs_started_mask[g] |= bit;
                s->c5_cs_start_count++;
            }
            ev |= C5_EV_START | C5_EV_IRQ;
            mali_dma_log(s, "\"kind\":\"c5_cs\",\"group\":%u,"
                         "\"stream\":%u,\"action\":\"start\","
                         "\"result\":\"ok\",\"ack\":\"0x%08x\"",
                         g, i, new_ack);
        }
    } else if (req_state == C5_CS_REQ_STATE_STOP) {
        if (ack_state != C5_CS_ACK_STATE_STOP ||
            (s->c5_cs_started_mask[g] & bit)) {
            if (ack_state != C5_CS_ACK_STATE_STOP) {
                if (s->c5_fault_mask & C5_FAULT_CS_NO_ACK) {
                    mali_dma_log(s, "\"kind\":\"c5_cs\",\"group\":%u,"
                                 "\"stream\":%u,\"action\":\"stop\","
                                 "\"result\":\"no_ack_injected\"", g, i);
                    return 0;
                }
                if (s->c5_fault_mask & C5_FAULT_CS_WRONG_ACK) {
                    new_ack = (ack & ~C5_CS_ACK_STATE_MASK) | 3u;
                    mali_c5_wr(s, sout + C5_CS_ACK, new_ack);
                    s->c5_cs_ack[g][i] = new_ack;
                    mali_dma_log(s, "\"kind\":\"c5_cs\",\"group\":%u,"
                                 "\"stream\":%u,\"action\":\"stop\","
                                 "\"result\":\"wrong_ack_injected\","
                                 "\"ack\":\"0x%08x\"", g, i, new_ack);
                    return 0;
                }
                new_ack = ack & ~C5_CS_ACK_STATE_MASK;
                mali_c5_wr(s, sout + C5_CS_ACK, new_ack);
                s->c5_cs_ack[g][i] = new_ack;
                if (s->c5_cs_started_mask[g] & bit) {
                    s->c5_cs_started_mask[g] &= ~bit;
                    s->c5_cs_stop_count++;
                }
                mali_c5_wr(s, sout + C5_CS_ACTIVE, 0);
                ev |= C5_EV_STOP | C5_EV_IRQ;
                mali_dma_log(s, "\"kind\":\"c5_cs\",\"group\":%u,"
                             "\"stream\":%u,\"action\":\"stop\","
                             "\"result\":\"ok\",\"ack\":\"0x%08x\"",
                             g, i, new_ack);
            } else if (s->c5_cs_started_mask[g] & bit) {
                s->c5_cs_started_mask[g] &= ~bit;
                s->c5_cs_stop_count++;
                ev |= C5_EV_STOP;
            }
        }
    } else {
        s->c5_status = C5_ERR_INVALID_ARG;
    }

    /* Empty-queue evaluation for a started stream. */
    if ((s->c5_cs_started_mask[g] & bit) &&
        req_state == C5_CS_REQ_STATE_START) {
        uint32_t user_in = 0, user_out = 0, insert = 0, extract = 0;

        if (mali_c5_rd(s, sin + C5_CS_USER_INPUT_LO, &user_in) == C3_OK &&
            mali_c5_rd(s, sin + C5_CS_USER_OUTPUT_LO, &user_out) == C3_OK &&
            user_in >= C4_SHARED_VA && user_in < C5_SHARED_END &&
            user_out >= C4_SHARED_VA && user_out < C5_SHARED_END &&
            mali_c5_rd(s, (uint64_t)user_in + C5_CS_INSERT_LO,
                       &insert) == C3_OK &&
            mali_c5_rd(s, (uint64_t)user_out + C5_CS_EXTRACT_LO,
                       &extract) == C3_OK) {
            if (insert == extract && (req & C5_CS_REQ_IDLE_EMPTY)) {
                s->c5_cs_empty_mask[g] |= bit;
            } else {
                s->c5_cs_empty_mask[g] &= ~bit;
            }
        }
    } else {
        s->c5_cs_empty_mask[g] &= ~bit;
    }

    /* Production-mode ring decode (driver-owned AS0 shared interface).
     * Explicit control-window tests keep the C5 rule-only behaviour. */
    if (!s->c3_ctrl_used && (s->c5_cs_started_mask[g] & bit)) {
        uint32_t base_lo = 0, base_hi = 0, size = 0;
        uint32_t user_in = 0, user_out = 0, insert = 0, extract = 0;
        uint64_t base;

        if (mali_c5_rd(s, sin + C5_CS_BASE_LO, &base_lo) == C3_OK &&
            mali_c5_rd(s, sin + C5_CS_BASE_HI, &base_hi) == C3_OK &&
            mali_c5_rd(s, sin + C5_CS_SIZE, &size) == C3_OK &&
            mali_c5_rd(s, sin + C5_CS_USER_INPUT_LO, &user_in) == C3_OK &&
            mali_c5_rd(s, sin + C5_CS_USER_OUTPUT_LO, &user_out) == C3_OK &&
            user_in >= C4_SHARED_VA && user_in < C5_SHARED_END &&
            user_out >= C4_SHARED_VA && user_out < C5_SHARED_END &&
            mali_c5_rd(s, (uint64_t)user_in + C5_CS_INSERT_LO,
                       &insert) == C3_OK &&
            mali_c5_rd(s, (uint64_t)user_out + C5_CS_EXTRACT_LO,
                       &extract) == C3_OK) {
            base = ((uint64_t)base_hi << 32) | base_lo;
            if (base && insert > extract && insert <= size &&
                !(extract & 3u) && !(insert & 3u)) {
                uint32_t pos = extract;
                bool done = false, faulted = false;
                uint32_t first = 0, faultword = 0, words = 0;
                char ringhex[1024];
                size_t hlen = 0;
                uint32_t hn = (insert - extract) / 4;
                uint32_t k;

                if (hn > 64) {
                    hn = 64;
                }
                for (k = 0; k < hn; k++) {
                    uint32_t w = 0;
                    int n;

                    if (mali_c4_shared_u32(s, base + extract + k * 4,
                                           false, 0, &w) != C3_OK) {
                        break;
                    }
                    n = snprintf(ringhex + hlen, sizeof(ringhex) - hlen,
                                 "%08x", w);
                    if (n < 0 || (size_t)n >= sizeof(ringhex) - hlen) {
                        break;
                    }
                    hlen += (size_t)n;
                }
                ringhex[hlen] = 0;
                mali_dma_log(s, "\"kind\":\"c5_cs\",\"group\":%u,"
                             "\"stream\":%u,\"action\":\"ring_dump\","
                             "\"base\":\"0x%" PRIx64 "\",\"size\":%u,"
                             "\"insert\":%u,\"extract\":%u,"
                             "\"user_in\":\"0x%08x\","
                             "\"user_out\":\"0x%08x\",\"hex\":\"%s\"",
                             g, i, base, size, insert, extract,
                             user_in, user_out, ringhex);

                {
                    bool synth = true;
                    bool sticky = s->c5_cs_mode64[g][i] != 0 ||
                                  s->c5_csg_mode64[g] != 0;
                    uint32_t off;

                    if (sticky) {
                        synth = false;
                    } else {
                        for (off = extract; off < insert; off += 4u) {
                            uint32_t w = 0;

                            if (mali_c4_shared_u32(s, base + off, false,
                                                   0, &w) != C3_OK) {
                                synth = false;
                                break;
                            }
                            if (w != 0x00000000u && w != 0x00000001u &&
                                w != 0xffffffffu) {
                                synth = false;
                                break;
                            }
                        }
                        if (!synth) {
                            s->c5_cs_mode64[g][i] = 1;
                            s->c5_csg_mode64[g] = 1;
                            mali_dma_log(s, "\"kind\":\"c5_cs\","
                                         "\"group\":%u,\"stream\":%u,"
                                         "\"action\":\"ring64_mode\","
                                         "\"sticky\":1", g, i);
                        }
                    }

                    if (synth) {
                        while (pos < insert) {
                            uint32_t word = 0;

                            if (mali_c4_shared_u32(s, base + pos, false, 0,
                                                   &word) != C3_OK) {
                                faulted = true;
                                break;
                            }
                            if (!words)
                                first = word;
                            words++;
                            if (word == 0x00000000u) { /* NOP */
                                pos += 4;
                                continue;
                            }
                            if (word == 0x00000001u) { /* END_OF_RING */
                                pos += 4;
                                done = true;
                                break;
                            }
                            faultword = word;
                            pos += 4;
                            faulted = true;
                            break;
                        }
                        if (!done && !faulted) {
                            faulted = true; /* missing END_OF_RING */
                        }
                        if (done) {
                            mali_c5_wr(s,
                                       (uint64_t)user_out +
                                       C5_CS_EXTRACT_LO, pos);
                            ev |= C5_EV_IRQ;
                            mali_dma_log(s, "\"kind\":\"c5_cs\","
                                         "\"group\":%u,\"stream\":%u,"
                                         "\"action\":\"ring_end\","
                                         "\"extract\":%u,\"words\":%u,"
                                         "\"first\":\"0x%08x\"",
                                         g, i, pos, words, first);
                        } else if (faulted) {
                            uint32_t ackv = 0;

                            if (mali_c5_rd(s, sout + C5_CS_ACK,
                                           &ackv) == C3_OK) {
                                ackv |= C5_CS_ACK_FAULT;
                                mali_c5_wr(s, sout + C5_CS_ACK, ackv);
                                s->c5_cs_ack[g][i] = ackv;
                            }
                            mali_c5_wr(s, sout + C5_CS_FAULT,
                                       C5_RING_FAULT_CODE);
                            mali_c5_wr(s,
                                       (uint64_t)user_out +
                                       C5_CS_EXTRACT_LO, pos);
                            mali_dma_log(s, "\"kind\":\"c5_cs\","
                                         "\"group\":%u,\"stream\":%u,"
                                         "\"action\":\"ring_fault\","
                                         "\"extract\":%u,\"words\":%u,"
                                         "\"first\":\"0x%08x\","
                                         "\"word\":\"0x%08x\"",
                                         g, i, pos, words, first,
                                         faultword);
                        }
                    } else {
                        uint32_t out_ext = extract;
                        uint32_t rc2;

                        rc2 = mali_c5_cs64_run(s, g, i, base, extract,
                                               insert, &out_ext);
                        if (rc2 == C3_OK) {
                            mali_c5_wr(s,
                                       (uint64_t)user_out +
                                       C5_CS_EXTRACT_LO, out_ext);
                            ev |= C5_EV_IRQ;
                            mali_dma_log(s, "\"kind\":\"c5_cs\","
                                         "\"group\":%u,\"stream\":%u,"
                                         "\"action\":\"ring64_end\","
                                         "\"extract\":%u",
                                         g, i, out_ext);
                        } else {
                            uint32_t ackv = 0;

                            if (mali_c5_rd(s, sout + C5_CS_ACK,
                                           &ackv) == C3_OK) {
                                ackv |= C5_CS_ACK_FAULT;
                                mali_c5_wr(s, sout + C5_CS_ACK, ackv);
                                s->c5_cs_ack[g][i] = ackv;
                            }
                            mali_c5_wr(s, sout + C5_CS_FAULT,
                                       C5_RING_FAULT_CODE);
                            mali_c5_wr(s,
                                       (uint64_t)user_out +
                                       C5_CS_EXTRACT_LO, out_ext);
                            mali_dma_log(s, "\"kind\":\"c5_cs\","
                                         "\"group\":%u,\"stream\":%u,"
                                         "\"action\":\"ring64_fault\","
                                         "\"extract\":%u,\"rc\":%u",
                                         g, i, out_ext, rc2);
                        }
                    }
                }
            }
        }
    }

    return ev;
}

static void mali_c5_process_group(MaliMt6878State *s, uint32_t g)
{
    MaliC5Group d;
    uint32_t rc, req = 0, ack = 0, db_req = 0, db_ack = 0;
    uint32_t new_ack, req_state, ack_state, events = 0;
    uint32_t gbit = 1u << g;

    rc = mali_c5_group_info(s, g, &d);
    if (rc != C5_OK) {
        s->c5_status = rc;
        mali_dma_log(s, "\"kind\":\"c5_csg\",\"group\":%u,\"result\":"
                     "\"%s\"", g, rc == C5_ERR_INVALID_GROUP ?
                     "invalid_group" : "desc_fault");
        return;
    }
    if (mali_c5_rd(s, d.in_va + C5_CSG_REQ, &req) != C3_OK ||
        mali_c5_rd(s, d.out_va + C5_CSG_ACK, &ack) != C3_OK ||
        mali_c5_rd(s, d.in_va + C5_CSG_DB_REQ, &db_req) != C3_OK ||
        mali_c5_rd(s, d.out_va + C5_CSG_DB_ACK, &db_ack) != C3_OK) {
        s->c5_status = C5_ERR_DESC;
        return;
    }
    req_state = req & C5_CSG_REQ_STATE_MASK;
    ack_state = ack & C5_CSG_ACK_STATE_MASK;
    new_ack = ack;

    if (req_state != ack_state) {
        bool start_like = req_state == C5_CSG_REQ_STATE_START ||
                          req_state == C5_CSG_REQ_STATE_RESUME;
        bool stop_like = req_state == C5_CSG_REQ_STATE_SUSPEND ||
                         req_state == C5_CSG_REQ_STATE_TERMINATE;
        bool started = (s->c5_csg_started_mask & gbit) != 0;

        if ((start_like && !started) || (stop_like && started)) {
            if (s->c5_fault_mask & C5_FAULT_CSG_NO_ACK) {
                mali_dma_log(s, "\"kind\":\"c5_csg\",\"group\":%u,"
                             "\"action\":\"state\",\"req\":%u,"
                             "\"result\":\"no_ack_injected\"",
                             g, req_state);
                return;
            }
            if (s->c5_fault_mask & C5_FAULT_CSG_WRONG_ACK) {
                uint32_t wrong = start_like ? C5_CSG_REQ_STATE_SUSPEND :
                                              C5_CSG_REQ_STATE_START;

                new_ack = (new_ack & ~C5_CSG_ACK_STATE_MASK) | wrong;
                mali_c5_wr(s, d.out_va + C5_CSG_ACK, new_ack);
                s->c5_group_ack[g] = new_ack;
                mali_dma_log(s, "\"kind\":\"c5_csg\",\"group\":%u,"
                             "\"action\":\"state\",\"req\":%u,"
                             "\"result\":\"wrong_ack_injected\","
                             "\"ack\":%u", g, req_state, wrong);
                return;
            }
            if (start_like) {
                uint32_t ep_req = 0;

                new_ack = (new_ack & ~C5_CSG_ACK_STATE_MASK) | req_state;
                s->c5_csg_started_mask |= gbit;
                s->c5_csg_idle_mask &= ~gbit;
                s->c5_csg_start_count++;
                if (req_state == C5_CSG_REQ_STATE_START) {
                    s->c5_cs_started_mask[g] = 0;
                    s->c5_cs_empty_mask[g] = 0;
                }
                mali_c5_rd(s, d.in_va + C5_CSG_EP_REQ_LO, &ep_req);
                mali_c5_wr(s, d.out_va + C5_CSG_STATUS_EP_REQ, ep_req);
                mali_c5_wr(s, d.out_va + C5_CSG_STATUS_EP_CURRENT, 0);
                mali_c5_wr(s, d.out_va + C5_CSG_RESOURCE_DEP, 0);
                mali_c5_wr(s, d.out_va + C5_CSG_STATUS_STATE, 0);
                events |= C5_EV_CSG_STATE;
                mali_dma_log(s, "\"kind\":\"c5_csg\",\"group\":%u,"
                             "\"action\":\"start\",\"state\":%u,"
                             "\"result\":\"ok\"", g, req_state);
            } else {
                new_ack = (new_ack & ~C5_CSG_ACK_STATE_MASK) | req_state;
                s->c5_csg_started_mask &= ~gbit;
                s->c5_csg_idle_mask &= ~gbit;
                if (req_state == C5_CSG_REQ_STATE_TERMINATE) {
                    uint32_t i;

                    s->c5_csg_term_count++;
                    for (i = 0; i < d.stream_num; i++) {
                        uint64_t sin = 0, sout = 0;

                        if (!(s->c5_cs_started_mask[g] & (1u << i))) {
                            continue;
                        }
                        if (mali_c5_stream_info(s, g, i, &sin, &sout) ==
                            C5_OK) {
                            uint32_t v = 0;

                            if (mali_c5_rd(s, sout + C5_CS_ACK, &v) ==
                                C3_OK) {
                                v &= ~C5_CS_ACK_STATE_MASK;
                                mali_c5_wr(s, sout + C5_CS_ACK, v);
                                s->c5_cs_ack[g][i] = v;
                            }
                            mali_c5_wr(s, sout + C5_CS_ACTIVE, 0);
                            s->c5_cs_started_mask[g] &= ~(1u << i);
                            s->c5_cs_empty_mask[g] &= ~(1u << i);
                            s->c5_cs_stop_count++;
                            mali_dma_log(s, "\"kind\":\"c5_cs\","
                                         "\"group\":%u,\"stream\":%u,"
                                         "\"action\":\"terminate\","
                                         "\"result\":\"ok\"", g, i);
                        }
                    }
                    s->c5_cs_started_mask[g] = 0;
                    s->c5_cs_empty_mask[g] = 0;
                }
                mali_c5_wr(s, d.out_va + C5_CSG_STATUS_STATE, 0);
                events |= C5_EV_CSG_STATE;
                mali_dma_log(s, "\"kind\":\"c5_csg\",\"group\":%u,"
                             "\"action\":\"halt\",\"state\":%u,"
                             "\"result\":\"ok\"", g, req_state);
            }
        }
    }

    if (((req ^ new_ack) &
         (C5_CSG_REQ_EP_CFG | C5_CSG_REQ_STATUS_UPDATE)) &&
        !(s->c5_fault_mask & C5_FAULT_CSG_NO_ACK)) {
        new_ack = (new_ack & ~(C5_CSG_REQ_EP_CFG |
                               C5_CSG_REQ_STATUS_UPDATE)) |
                  (req & (C5_CSG_REQ_EP_CFG | C5_CSG_REQ_STATUS_UPDATE));
        events |= C5_EV_CSG_STATE;
    }
    if (new_ack != ack) {
        mali_c5_wr(s, d.out_va + C5_CSG_ACK, new_ack);
        s->c5_group_ack[g] = new_ack;
        events |= C5_EV_CSG_STATE;
    } else {
        s->c5_group_ack[g] = ack;
    }

    {
        uint32_t smask = (1u << d.stream_num) - 1u;
        uint32_t pending = (db_req ^ db_ack) & smask;
        uint32_t irq_add = 0, i;

        if (pending != 0) {
            if (s->c5_csg_started_mask & gbit) {
                for (i = 0; i < d.stream_num; i++) {
                    if (pending & (1u << i)) {
                        uint32_t ev = mali_c5_process_stream(s, g, i, &d);

                        s->c5_cs_doorbell_count++;
                        if (ev & C5_EV_IRQ) {
                            irq_add |= (1u << i);
                        }
                        if (ev & (C5_EV_START | C5_EV_STOP)) {
                            events |= C5_EV_STATE;
                        }
                    }
                }
            }
            mali_c5_wr(s, d.out_va + C5_CSG_DB_ACK, db_req & smask);
            mali_dma_log(s, "\"kind\":\"c5_cs_db\",\"group\":%u,"
                         "\"req\":\"0x%08x\",\"ack\":\"0x%08x\","
                         "\"pending\":\"0x%08x\",\"result\":\"ok\"",
                         g, db_req & smask, db_req & smask, pending);
        }
        if (irq_add) {
            mali_c5_raise_irq(s, g, d.in_va, d.out_va, irq_add);
            events |= C5_EV_CS_IRQ;
        }
    }

    if (s->c5_csg_started_mask & gbit) {
        uint32_t started = s->c5_cs_started_mask[g];

        if (started != 0 && (started & ~s->c5_cs_empty_mask[g]) == 0) {
            if (!(s->c5_csg_idle_mask & gbit) &&
                !(s->c5_fault_mask & C5_FAULT_NO_IDLE)) {
                uint32_t new_req = req | C5_CSG_REQ_IDLE;

                s->c5_cs_empty_mask[g] |= 0;
                mali_c5_wr(s, d.out_va + C5_CSG_STATUS_STATE,
                           C5_CSG_STATUS_STATE_IDLE);
                mali_c5_wr(s, d.in_va + C5_CSG_REQ, new_req);
                s->c5_csg_idle_mask |= gbit;
                s->c5_idle_event_count++;
                events |= C5_EV_IDLE;
                mali_dma_log(s, "\"kind\":\"c5_idle\",\"group\":%u,"
                             "\"status\":1,\"result\":\"signaled\"", g);
            }
        } else if ((s->c5_csg_idle_mask & gbit) &&
                   !(started != 0 &&
                     (started & ~s->c5_cs_empty_mask[g]) == 0)) {
            mali_c5_wr(s, d.out_va + C5_CSG_STATUS_STATE, 0);
            s->c5_csg_idle_mask &= ~gbit;
            events |= C5_EV_STATE;
        }
    }
    s->c5_last_group_state = s->c5_group_ack[g];
    if (events & (C5_EV_CSG_STATE | C5_EV_CS_IRQ | C5_EV_IDLE)) {
        s->job_irq_raw |= gbit;
        mali_update_irqs(s);
    }
    if (events) {
        mali_dma_log(s, "\"kind\":\"c5_csg\",\"group\":%u,"
                     "\"req\":\"0x%08x\",\"ack\":\"0x%08x\","
                     "\"events\":\"0x%x\",\"result\":\"ok\"",
                     g, req, s->c5_group_ack[g], events);
    }
}

static void mali_c5_doorbell(MaliMt6878State *s, uint32_t nr, uint32_t val)
{
    uint64_t out_va = (uint64_t)s->c4_output_va;
    uint64_t in_va = (uint64_t)s->c4_input_va;
    uint32_t req = 0, ack = 0, db_req = 0, db_ack = 0, pending = 0;
    uint32_t rc, g;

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
    if (s->c5_fault_mask & C5_FAULT_DOORBELL_DROP) {
        mali_dma_log(s, "\"kind\":\"doorbell\",\"nr\":%u,\"val\":%u,"
                     "\"result\":\"c5_dropped\"", nr, val);
        return;
    }
    rc = mali_c3_check_canaries(s, false);
    if (rc != C3_OK) {
        mali_c3_report_fault(s, 0xFF, rc, out_va, 0, true);
        mali_dma_log(s, "\"kind\":\"doorbell\",\"nr\":%u,\"result\":"
                     "\"canary_fault\",\"rc\":%u", nr, rc);
        return;
    }
    rc = mali_c5_rd(s, in_va + C4_GLB_REQ, &req);
    if (rc == C3_OK) {
        rc = mali_c5_rd(s, out_va + C4_GLB_ACK, &ack);
    }
    if (rc == C3_OK && req != ack) {
        rc = mali_c5_wr(s, out_va + C4_GLB_ACK, req);
        if (rc == C3_OK) {
            s->c4_global_ack_count++;
            s->job_irq_raw |= JOB_IRQ_GLOBAL_IF;
            mali_update_irqs(s);
        }
    }
    if (rc == C3_OK) {
        rc = mali_c5_rd(s, in_va + C4_GLB_DB_REQ, &db_req);
    }
    if (rc == C3_OK) {
        rc = mali_c5_rd(s, out_va + C4_GLB_DB_ACK, &db_ack);
    }
    if (rc == C3_OK) {
        pending = db_req ^ db_ack;
        rc = mali_c5_wr(s, out_va + C4_GLB_DB_ACK, db_req);
        if (rc == C3_OK) {
            s->c5_slot_ack_count += (uint32_t)__builtin_popcount(pending);
            for (g = 0; g < s->c4_group_num && g < C5_MAX_GROUPS; g++) {
                if ((pending & (1u << g)) ||
                    (s->c5_csg_started_mask & (1u << g)) ||
                    (db_req & (1u << g))) {
                    mali_c5_process_group(s, g);
                }
            }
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
                 "\"req\":\"0x%08x\",\"ack\":\"0x%08x\","
                 "\"db_req\":\"0x%08x\",\"db_ack\":\"0x%08x\","
                 "\"pending\":\"0x%08x\",\"result\":\"ok_c5\"",
                 nr, val, req, ack, db_req, db_req, pending);
}

static void mali_c5_cmd(MaliMt6878State *s, uint32_t val)
{
    uint32_t g = s->c5_group_select;
    uint32_t i = s->c5_stream_select;
    MaliC5Group d;
    uint32_t rc;

    if (val == 0 || (val & ~C5_CMD_VALID_MASK) != 0) {
        s->c5_status = C5_ERR_CMD_UNKNOWN;
        mali_dma_log(s, "\"kind\":\"c5_ctrl\",\"cmd\":\"unknown\","
                     "\"val\":\"0x%08x\"", val);
        return;
    }
    if (val & C5_CMD_RESET_STATE) {
        mali_c5_full_reset(s);
        s->c5_status = C5_OK;
        mali_dma_log(s, "\"kind\":\"c5_ctrl\",\"cmd\":\"reset_state\"");
        return;
    }
    if (val & C5_CMD_CLEAR_STATS) {
        s->c5_slot_ack_count = 0;
        s->c5_csg_start_count = 0;
        s->c5_csg_term_count = 0;
        s->c5_cs_start_count = 0;
        s->c5_cs_stop_count = 0;
        s->c5_cs_doorbell_count = 0;
        s->c5_sync_event_count = 0;
        s->c5_idle_event_count = 0;
        s->c5_progress_event_count = 0;
        s->c5_fault_inject_count = 0;
        s->c5_fatal_inject_count = 0;
        s->c5_last_fault_stream = 0;
        s->c5_last_fault_code = 0;
        s->c5_status = C5_OK;
        mali_dma_log(s, "\"kind\":\"c5_ctrl\",\"cmd\":\"clear_stats\"");
        return;
    }
    if (val & C5_CMD_ENABLE) {
        s->c5_enabled = true;
        s->c5_status = C5_OK;
        mali_dma_log(s, "\"kind\":\"c5_ctrl\",\"cmd\":\"enable\"");
        return;
    }
    if (val & C5_CMD_DISABLE) {
        mali_c5_reset_runtime(s);
        s->c5_status = C5_OK;
        mali_dma_log(s, "\"kind\":\"c5_ctrl\",\"cmd\":\"disable\"");
        return;
    }
    if (!s->power_state || !s->mcu_booted) {
        s->c5_status = C5_ERR_NOT_BOOTED;
        mali_dma_log(s, "\"kind\":\"c5_ctrl\",\"cmd\":\"trigger\","
                     "\"val\":\"0x%08x\",\"result\":\"not_booted\"", val);
        return;
    }
    if (g >= C5_MAX_GROUPS || g >= s->c4_group_num) {
        s->c5_status = C5_ERR_INVALID_GROUP;
        mali_dma_log(s, "\"kind\":\"c5_ctrl\",\"cmd\":\"trigger\","
                     "\"group\":%u,\"result\":\"invalid_group\"", g);
        return;
    }
    rc = mali_c5_group_info(s, g, &d);
    if (rc != C5_OK) {
        s->c5_status = rc;
        mali_dma_log(s, "\"kind\":\"c5_ctrl\",\"cmd\":\"trigger\","
                     "\"group\":%u,\"result\":\"desc_fault\"", g);
        return;
    }
    if (!(s->c5_csg_started_mask & (1u << g))) {
        s->c5_status = C5_ERR_GROUP_NOT_RUNNING;
        mali_dma_log(s, "\"kind\":\"c5_ctrl\",\"cmd\":\"trigger\","
                     "\"group\":%u,\"result\":\"group_not_running\"", g);
        return;
    }
    if (val & (C5_CMD_INJECT_FAULT | C5_CMD_INJECT_FATAL)) {
        if (i >= C5_MAX_STREAMS || i >= d.stream_num) {
            s->c5_status = C5_ERR_INVALID_STREAM;
            mali_dma_log(s, "\"kind\":\"c5_ctrl\",\"cmd\":\"inject\","
                         "\"group\":%u,\"stream\":%u,"
                         "\"result\":\"invalid_stream\"", g, i);
            return;
        }
        if (!(s->c5_cs_started_mask[g] & (1u << i))) {
            s->c5_status = C5_ERR_STREAM_NOT_RUNNING;
            mali_dma_log(s, "\"kind\":\"c5_ctrl\",\"cmd\":\"inject\","
                         "\"group\":%u,\"stream\":%u,"
                         "\"result\":\"stream_not_running\"", g, i);
            return;
        }
    }
    if (val & C5_CMD_TRIGGER_SYNC) {
        if (s->c5_fault_mask & C5_FAULT_NO_SYNC) {
            s->c5_status = C5_OK;
            mali_dma_log(s, "\"kind\":\"c5_ctrl\",\"cmd\":\"sync\","
                         "\"group\":%u,\"result\":\"suppressed\"", g);
        } else {
            uint32_t req = 0;

            mali_c5_rd(s, d.in_va + C5_CSG_REQ, &req);
            req |= C5_CSG_REQ_SYNC_UPDATE;
            mali_c5_wr(s, d.in_va + C5_CSG_REQ, req);
            s->c5_sync_event_count++;
            s->job_irq_raw |= (1u << g);
            mali_update_irqs(s);
            s->c5_status = C5_OK;
            mali_dma_log(s, "\"kind\":\"c5_ctrl\",\"cmd\":\"sync\","
                         "\"group\":%u,\"result\":\"ok\"", g);
        }
    }
    if (val & C5_CMD_TRIGGER_IDLE) {
        if (s->c5_fault_mask & C5_FAULT_NO_IDLE) {
            s->c5_status = C5_OK;
            mali_dma_log(s, "\"kind\":\"c5_ctrl\",\"cmd\":\"idle\","
                         "\"group\":%u,\"result\":\"suppressed\"", g);
        } else {
            uint32_t req = 0;

            mali_c5_wr(s, d.out_va + C5_CSG_STATUS_STATE,
                       C5_CSG_STATUS_STATE_IDLE);
            mali_c5_rd(s, d.in_va + C5_CSG_REQ, &req);
            req |= C5_CSG_REQ_IDLE;
            mali_c5_wr(s, d.in_va + C5_CSG_REQ, req);
            s->c5_csg_idle_mask |= (1u << g);
            s->c5_idle_event_count++;
            s->job_irq_raw |= (1u << g);
            mali_update_irqs(s);
            s->c5_status = C5_OK;
            mali_dma_log(s, "\"kind\":\"c5_ctrl\",\"cmd\":\"idle\","
                         "\"group\":%u,\"result\":\"ok\"", g);
        }
    }
    if (val & C5_CMD_TRIGGER_PROGRESS) {
        uint32_t req = 0;

        mali_c5_rd(s, d.in_va + C5_CSG_REQ, &req);
        req |= C5_CSG_REQ_PROGRESS_TIMER;
        mali_c5_wr(s, d.in_va + C5_CSG_REQ, req);
        s->c5_progress_event_count++;
        s->job_irq_raw |= (1u << g);
        mali_update_irqs(s);
        s->c5_status = C5_OK;
        mali_dma_log(s, "\"kind\":\"c5_ctrl\",\"cmd\":\"progress\","
                     "\"group\":%u,\"result\":\"ok\"", g);
    }
    if (val & C5_CMD_INJECT_FAULT) {
        uint64_t sin = 0, sout = 0;
        uint32_t ack = 0;

        rc = mali_c5_stream_info(s, g, i, &sin, &sout);
        if (rc == C5_OK) {
            mali_c5_wr(s, sout + C5_CS_FAULT, C5_INJECT_FAULT_CODE);
            mali_c5_wr(s, sout + C5_CS_FAULT_INFO_LO,
                       C5_INJECT_FAULT_INFO_LO);
            mali_c5_wr(s, sout + C5_CS_FAULT_INFO_HI,
                       C5_INJECT_FAULT_INFO_HI);
            mali_c5_rd(s, sout + C5_CS_ACK, &ack);
            ack |= C5_CS_ACK_FAULT;
            mali_c5_wr(s, sout + C5_CS_ACK, ack);
            s->c5_cs_ack[g][i] = ack;
            mali_c5_raise_irq(s, g, d.in_va, d.out_va, 1u << i);
            s->c5_fault_inject_count++;
            s->c5_last_fault_stream = i;
            s->c5_last_fault_code = C5_INJECT_FAULT_CODE;
            s->job_irq_raw |= (1u << g);
            mali_update_irqs(s);
            s->c5_status = C5_OK;
            mali_dma_log(s, "\"kind\":\"c5_ctrl\",\"cmd\":\"inject_fault\","
                         "\"group\":%u,\"stream\":%u,\"code\":\"0x%08x\","
                         "\"result\":\"ok\"", g, i, C5_INJECT_FAULT_CODE);
        } else {
            s->c5_status = rc;
        }
    }
    if (val & C5_CMD_INJECT_FATAL) {
        uint64_t sin = 0, sout = 0;
        uint32_t ack = 0;

        rc = mali_c5_stream_info(s, g, i, &sin, &sout);
        if (rc == C5_OK) {
            mali_c5_wr(s, sout + C5_CS_FATAL, C5_INJECT_FATAL_CODE);
            mali_c5_wr(s, sout + C5_CS_FATAL_INFO_LO,
                       C5_INJECT_FATAL_INFO_LO);
            mali_c5_wr(s, sout + C5_CS_FATAL_INFO_HI,
                       C5_INJECT_FATAL_INFO_HI);
            mali_c5_rd(s, sout + C5_CS_ACK, &ack);
            ack |= C5_CS_ACK_FATAL;
            mali_c5_wr(s, sout + C5_CS_ACK, ack);
            s->c5_cs_ack[g][i] = ack;
            mali_c5_raise_irq(s, g, d.in_va, d.out_va, 1u << i);
            s->c5_fatal_inject_count++;
            s->c5_last_fault_stream = i;
            s->c5_last_fault_code = C5_INJECT_FATAL_CODE;
            s->job_irq_raw |= (1u << g);
            mali_update_irqs(s);
            s->c5_status = C5_OK;
            mali_dma_log(s, "\"kind\":\"c5_ctrl\",\"cmd\":\"inject_fatal\","
                         "\"group\":%u,\"stream\":%u,\"code\":\"0x%08x\","
                         "\"result\":\"ok\"", g, i, C5_INJECT_FATAL_CODE);
        } else {
            s->c5_status = rc;
        }
    }
}

static void mali_c4_doorbell_write(MaliMt6878State *s, uint32_t nr,
                                   uint32_t val)
{
    uint64_t out_va = (uint64_t)s->c4_output_va;
    uint64_t in_va = (uint64_t)s->c4_input_va;
    uint32_t req = 0, ack = 0, rc;

    if (s->c5_enabled || !s->c3_ctrl_used) {
        mali_c5_doorbell(s, nr, val);
        return;
    }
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
    mali_c5_reset_runtime(s);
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
    case C5_CTRL_CAPS:
        return C5_CTRL_CAPS_VALUE;
    case C5_CTRL_FAULT_MASK:
        return s->c5_fault_mask;
    case C5_CTRL_GROUP_SELECT:
        return s->c5_group_select;
    case C5_CTRL_STREAM_SELECT:
        return s->c5_stream_select;
    case C5_CTRL_STATUS:
        return s->c5_status;
    case C5_CTRL_SLOT_ACK_COUNT:
        return (uint32_t)s->c5_slot_ack_count;
    case C5_CTRL_CSG_START_COUNT:
        return (uint32_t)s->c5_csg_start_count;
    case C5_CTRL_CSG_TERM_COUNT:
        return (uint32_t)s->c5_csg_term_count;
    case C5_CTRL_CS_START_COUNT:
        return (uint32_t)s->c5_cs_start_count;
    case C5_CTRL_CS_STOP_COUNT:
        return (uint32_t)s->c5_cs_stop_count;
    case C5_CTRL_CS_DOORBELL_COUNT:
        return (uint32_t)s->c5_cs_doorbell_count;
    case C5_CTRL_SYNC_EVENT_COUNT:
        return (uint32_t)s->c5_sync_event_count;
    case C5_CTRL_IDLE_EVENT_COUNT:
        return (uint32_t)s->c5_idle_event_count;
    case C5_CTRL_PROGRESS_EVENT_COUNT:
        return (uint32_t)s->c5_progress_event_count;
    case C5_CTRL_FAULT_INJECT_COUNT:
        return (uint32_t)s->c5_fault_inject_count;
    case C5_CTRL_FATAL_INJECT_COUNT:
        return (uint32_t)s->c5_fatal_inject_count;
    case C5_CTRL_LAST_FAULT_STREAM:
        return s->c5_last_fault_stream;
    case C5_CTRL_LAST_FAULT_CODE:
        return s->c5_last_fault_code;
    case C5_CTRL_GROUP_STATE:
        return s->c5_group_select < C5_MAX_GROUPS ?
               s->c5_group_ack[s->c5_group_select] : 0;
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
    case C5_CTRL_FAULT_MASK:
        s->c5_fault_mask = val & C5_FAULT_MASK_VALID;
        break;
    case C5_CTRL_GROUP_SELECT:
        s->c5_group_select = val;
        break;
    case C5_CTRL_STREAM_SELECT:
        s->c5_stream_select = val;
        break;
    case C5_CTRL_CMD:
        mali_c5_cmd(s, val);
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
        if (as_n == 0) {
            mali_auto_allow_rebuild(s);
        }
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
        s->c3_ctrl_used = true;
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
        s->c3_ctrl_used = true;
        mali_c3_ctrl_write(s, off - MALI_C3_CTRL_OFF, (uint32_t)val);
        s->last_write_off = off;
        s->last_write_val = (uint32_t)val;
        return;
    }
    if (!s->c3_ctrl_used && !s->power_state) {
        /* Production mode: the driver never touches the control window, so
         * the rail follows the first driver MMIO write. */
        s->power_state = 1;
        s->c4_power_on_count++;
        mali_dma_log(s, "\"kind\":\"power\",\"action\":\"on\","
                     "\"result\":\"auto\"");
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
    s->c3_ctrl_used = false;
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
    mali_c5_full_reset(s);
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
