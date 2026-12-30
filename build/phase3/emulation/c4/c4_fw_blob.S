/* SPDX-License-Identifier: GPL-2.0 */
/*
 * c4_fw_blob.S - embeds artifacts/mali_csffw.bin into c4_test.ko.
 * The build script copies mali_csffw.bin into the build output directory
 * before assembling this file (.incbin resolves relative to cwd).
 */
	.section .rodata
	.balign 8
	.global c4_fw_blob
	.global c4_fw_blob_end
c4_fw_blob:
	.incbin "mali_csffw.bin"
c4_fw_blob_end:
