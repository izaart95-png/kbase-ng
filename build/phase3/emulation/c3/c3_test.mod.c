// SPDX-License-Identifier: GPL-2.0
/*
 * c3_test.mod.c - modpost-equivalent metadata for c3_test.ko.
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
MODULE_INFO(description, "Kbase-NG Option C C3 emulator-only GPU MMU/DMA containment test");
MODULE_INFO(author, "Kbase-NG");

static const struct modversion_info ____versions[]
__used __section("__versions") = {
	{ 0xea759d7fUL, "module_layout" },
	{ 0xc2c193d2UL, "__stack_chk_fail" },
	{ 0x92997ed8UL, "_printk" },
	{ 0x7870d49bUL, "__alloc_pages" },
	{ 0xcd5271aaUL, "__free_pages" },
	{ 0x4829a47eUL, "memcpy" },
	{ 0xdcb764adUL, "memset" },
	{ 0xf9a482f9UL, "msleep" },
	{ 0x894c433aUL, "__platform_driver_register" },
	{ 0xe1b15563UL, "platform_driver_unregister" },
	{ 0xdf05713cUL, "platform_get_resource" },
	{ 0x7923336fUL, "platform_get_irq_byname" },
	{ 0x40863ba1UL, "ioremap_prot" },
	{ 0xedc03953UL, "iounmap" },
	{ 0x92d5838eUL, "request_threaded_irq" },
	{ 0xc1514a3bUL, "free_irq" },
	{ 0x9688de8bUL, "memstart_addr" },
	{ 0x7f02188fUL, "__msecs_to_jiffies" },
	{ 0x6b722180UL, "log_read_mmio" },
	{ 0x0c1a5ee3UL, "log_post_read_mmio" },
	{ 0xc905402bUL, "log_write_mmio" },
	{ 0xfa4d3c24UL, "log_post_write_mmio" },
	{ 0xaf56600aUL, "arm64_use_ng_mappings" },
	{ 0xa6f6226cUL, "kasan_flag_enabled" },
	{ 0x1348649eUL, "alt_cb_patch_nops" },
};
