// SPDX-License-Identifier: GPL-2.0
/*
 * vendor_shim.mod.c - modpost-equivalent metadata for vendor_shim.ko.
 * SYMBOL_CRC carries the exact CRCs kbase_ng.ko expects in its __versions
 * section so CONFIG_MODVERSIONS check_version() accepts the shim exports.
 */
#define INCLUDE_VERMAGIC
#include <linux/module.h>
#include <linux/export-internal.h>
#include <linux/vermagic.h>

__visible struct module __this_module
__section(".gnu.linkonce.this_module") = {
	.name = KBUILD_MODNAME,
	.init = init_module,
#ifdef CONFIG_MODULE_UNLOAD
	.exit = cleanup_module,
#endif
	.arch = MODULE_ARCH_INIT,
};

MODULE_INFO(vermagic, VERMAGIC_STRING);
MODULE_INFO(name, KBUILD_MODNAME);
MODULE_INFO(license, "GPL");
MODULE_INFO(description, "Kbase-NG QEMU bench MTK vendor export shim");
MODULE_INFO(author, "Kbase-NG");

/*
 * Every module under CONFIG_MODVERSIONS is checked for the module_layout
 * symbol version before layout; without a __versions section the loader
 * returns -ENOEXEC ("invalid module format").  CRC matches the target
 * kernel's module_layout export (same value kbase_ng.ko carries).
 */
static const struct modversion_info ____versions[]
__used __section("__versions") = {
	{ 0xea759d7fUL, "module_layout" },
};

SYMBOL_CRC(gpufreq_bringup, 0xfb01b4e5, "");
SYMBOL_CRC(gpufreq_power_ctrl_enable, 0xea926b14, "");
SYMBOL_CRC(gpufreq_power_control, 0xf43c8e9e, "");
SYMBOL_CRC(gpufreq_get_shader_present, 0x82667f4d, "");
SYMBOL_CRC(gpufreq_get_working_table, 0xd11990b4, "");
SYMBOL_CRC(mtk_notify_gpu_power_change, 0x06a043ba, "");
SYMBOL_CRC(ged_dvfs_gpu_clock_switch_notify, 0xcca965ad, "");
