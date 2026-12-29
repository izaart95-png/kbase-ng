// SPDX-License-Identifier: GPL-2.0
/*
 * kbase_ng.mod.c - modpost-equivalent metadata for kbase_ng.ko.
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
MODULE_INFO(description, "Kbase-NG phase3 M3.1 non-DMA core and query driver");
MODULE_INFO(author, "Kbase-NG");

static const struct modversion_info ____versions[]
__used __section("__versions") = {
	{ 0xea759d7fUL, "module_layout" },
	{ 0x92997ed8UL, "_printk" },
	{ 0xb0f4ab9fUL, "kthread_create_on_node" },
	{ 0x73e2bcf1UL, "wake_up_process" },
	{ 0x4fa9ae5cUL, "kthread_stop" },
	{ 0xb3f7646eUL, "kthread_should_stop" },
	{ 0xf9a482f9UL, "msleep" },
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
	{ 0xd11990b4UL, "gpufreq_get_working_table" },
	{ 0x06a043baUL, "mtk_notify_gpu_power_change" },
	{ 0xcca965adUL, "ged_dvfs_gpu_clock_switch_notify" },
	{ 0x06987aebUL, "misc_register" },
	{ 0x94a9d12bUL, "misc_deregister" },
	{ 0xf43d4bfeUL, "sysfs_create_group" },
	{ 0xf1d806dbUL, "sysfs_remove_group" },
	{ 0xf181d237UL, "get_device" },
	{ 0xc0052169UL, "put_device" },
	{ 0xef3cb484UL, "_dev_info" },
	{ 0x0f55bd9bUL, "_dev_warn" },
	{ 0xf27ed00bUL, "_dev_err" },
	{ 0x96848186UL, "scnprintf" },
	{ 0xb78e7543UL, "kmalloc_trace" },
	{ 0x0f15b38aUL, "kmalloc_caches" },
	{ 0x037a0cbaUL, "kfree" },
	{ 0x88db9f48UL, "__check_object_size" },
	{ 0x2be0c009UL, "__arch_copy_from_user" },
	{ 0x9a85eebbUL, "__arch_copy_to_user" },
	{ 0xa571f6b0UL, "__mutex_init" },
	{ 0xd5977bfbUL, "mutex_lock" },
	{ 0xed55cabdUL, "mutex_unlock" },
	{ 0x1edb69d6UL, "ktime_get_raw_ts64" },
	{ 0x944375dbUL, "_totalram_pages" },
	{ 0xc2c193d2UL, "__stack_chk_fail" },
	{ 0x68f31cbdUL, "__list_add_valid" },
	{ 0xe1537255UL, "__list_del_entry_valid" },
	{ 0x1348649eUL, "alt_cb_patch_nops" },
	{ 0x79e4c52bUL, "cpu_hwcaps" },
	{ 0x4b0a3f52UL, "gic_nonsecure_priorities" },
};
