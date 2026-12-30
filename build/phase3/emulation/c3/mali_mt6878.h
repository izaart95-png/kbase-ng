/*
 * MediaTek MT6878 Mali-G615 MC2 emulation device (Kbase-NG Option C).
 * QEMU sysbus device "mali-mt6878": register window model, 5 IRQ lines,
 * MMIO JSONL trace, AArch64 GPU MMU walker, allow-list/canary DMA engine.
 */
#ifndef HW_MISC_MALI_MT6878_H
#define HW_MISC_MALI_MT6878_H

#include "hw/sysbus.h"
#include "qom/object.h"

#define TYPE_MALI_MT6878 "mali-mt6878"
OBJECT_DECLARE_SIMPLE_TYPE(MaliMt6878State, MALI_MT6878)

#endif /* HW_MISC_MALI_MT6878_H */
