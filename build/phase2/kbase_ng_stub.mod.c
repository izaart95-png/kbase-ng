// SPDX-License-Identifier: GPL-2.0
/*
 * kbase_ng_stub.mod.c - modpost-equivalent metadata for kbase_ng_stub.ko.
 * Defines __this_module, .modinfo records, and the __versions CRC table
 * (CONFIG_MODVERSIONS=1). CRCs from symbols/all-modules-crcs.tsv.
 */
#define INCLUDE_VERMAGIC
#include <linux/module.h>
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
MODULE_INFO(description, "Kbase-NG phase2 driver-handover stub (platform bind, GPU ID read)");
MODULE_INFO(author, "Kbase-NG");

static const struct modversion_info ____versions[]
__used __section("__versions") = {
	{ 0xea759d7fUL, "module_layout" },
	{ 0x92997ed8UL, "_printk" },
	{ 0x894c433aUL, "__platform_driver_register" },
	{ 0xe1b15563UL, "platform_driver_unregister" },
	{ 0xdf05713cUL, "platform_get_resource" },
	{ 0x7923336fUL, "platform_get_irq_byname" },
	{ 0x40863ba1UL, "ioremap_prot" },
	{ 0xedc03953UL, "iounmap" },
	{ 0xaf56600aUL, "arm64_use_ng_mappings" },
	{ 0x6b722180UL, "log_read_mmio" },
	{ 0x0c1a5ee3UL, "log_post_read_mmio" },
	{ 0xfb01b4e5UL, "gpufreq_bringup" },
	{ 0xea926b14UL, "gpufreq_power_ctrl_enable" },
	{ 0xf43c8e9eUL, "gpufreq_power_control" },
	{ 0x82667f4dUL, "gpufreq_get_shader_present" },
	{ 0x0bfda5a8UL, "gpufreq_get_cur_freq" },
	{ 0xdffed6fbUL, "gpufreq_get_cur_volt" },
	{ 0xc2fa1ae0UL, "gpufreq_get_cur_oppidx" },
	{ 0x06a043baUL, "mtk_notify_gpu_power_change" },
	{ 0xcca965adUL, "ged_dvfs_gpu_clock_switch_notify" },
};
