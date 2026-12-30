// SPDX-License-Identifier: GPL-2.0
/*
 * vendor_shim.c - QEMU emulation bench stand-in for the 7 MTK vendor exports
 * imported by kbase_ng.ko.  Values mirror the attempt-9 on-device probe
 * observations (bringup=0, ctrl_enable=1, shader_present=0x5, power ON=1,
 * power OFF=0, working_table[0]=1047000).  Emulator-only; never loaded on a
 * physical device.
 */
#include <linux/module.h>
#include <linux/types.h>

static const u32 ng_shim_opp_table[] = { 1047000, 0 };

unsigned int gpufreq_bringup(void)
{
	return 0;
}
EXPORT_SYMBOL(gpufreq_bringup);

unsigned int gpufreq_power_ctrl_enable(void)
{
	return 1;
}
EXPORT_SYMBOL(gpufreq_power_ctrl_enable);

int gpufreq_power_control(int power_state)
{
	return power_state ? 1 : 0;
}
EXPORT_SYMBOL(gpufreq_power_control);

unsigned int gpufreq_get_shader_present(void)
{
	return 0x5;
}
EXPORT_SYMBOL(gpufreq_get_shader_present);

const u32 *gpufreq_get_working_table(unsigned int target)
{
	return ng_shim_opp_table;
}
EXPORT_SYMBOL(gpufreq_get_working_table);

void mtk_notify_gpu_power_change(int power_state)
{
}
EXPORT_SYMBOL(mtk_notify_gpu_power_change);

void ged_dvfs_gpu_clock_switch_notify(unsigned int state)
{
}
EXPORT_SYMBOL(ged_dvfs_gpu_clock_switch_notify);

static int __init vendor_shim_init(void)
{
	return 0;
}

static void __exit vendor_shim_exit(void)
{
}

module_init(vendor_shim_init);
module_exit(vendor_shim_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Kbase-NG QEMU bench MTK vendor export shim");
MODULE_AUTHOR("Kbase-NG");
