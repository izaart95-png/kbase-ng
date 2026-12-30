/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Minimal arm64 kernel module linker script for c3_test.ko.
 * Same gate-recipe script as Phase 2 / kbase_ng.ko:
 * arm64 module_frob_arch_sections requires .plt and .init.plt to exist under
 * CONFIG_ARM64_MODULE_PLTS=y; ftrace trampoline stub included as in
 * scripts/module.lds.S.
 */
SECTIONS
{
	.plt 0 : { BYTE(0) }
	.init.plt 0 : { BYTE(0) }
	.text.ftrace_trampoline 0 : { BYTE(0) }
}
