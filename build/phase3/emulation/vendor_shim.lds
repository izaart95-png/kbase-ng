/* SPDX-License-Identifier: GPL-2.0-only */
/* Module linker script for vendor_shim.ko: PLT/init.plt requirements plus
 * the __ksymtab/__kcrctab output sections the module loader expects. */
SECTIONS
{
	.plt 0 : { BYTE(0) }
	.init.plt 0 : { BYTE(0) }
	.text.ftrace_trampoline 0 : { BYTE(0) }
	__ksymtab 0 : { *(SORT(___ksymtab+*)) }
	__ksymtab_gpl 0 : { *(SORT(___ksymtab_gpl+*)) }
	__kcrctab 0 : { *(SORT(___kcrctab+*)) }
	__kcrctab_gpl 0 : { *(SORT(___kcrctab_gpl+*)) }
}
