#!/usr/bin/env bash
# build_ng.sh - build kbase_ng.ko (host-side, clang 17, no device access).
# Output: ${OUT_DIR:-<repo>/build/phase3/out}/kbase_ng.ko
# Recipe pinned by Phase 1 gate (KCFI/PAC/SSP sysreg SP_EL0 offset 1592, no SCS,
# module.lds PLT sections), identical to build/phase2/build_stub.sh except for
# -ffixed-x18: target CONFIG_SHADOW_CALL_STACK=y makes the kernel reserve x18
# (dynamic SCS uses it as scs_sp) and arch/arm64/Makefile adds -ffixed-x18 to
# all kernel/module CFLAGS. Without it clang allocates x18 and corrupts the
# live shadow call stack pointer.
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SRC_DIR/../.." && pwd)"
OUT_DIR="${OUT_DIR:-$REPO_ROOT/build/phase3/out}"

# Defaults are the in-repo pinned Phase 1 toolchain (build/phase1/toolchain) and
# extracted kheaders (build/kheaders from ci/kheaders.tar.gz). CI overrides with
# KBASE_TC (e.g. /usr/lib/llvm-17), KBASE_TC_EXTRA_LIB (may be empty), KBASE_KH,
# KBASE_GCC, KBASE_CLANG, KBASE_LLD; the compiler flags below are unchanged from
# the accepted stub recipe.
TC="${KBASE_TC:-$REPO_ROOT/build/phase1/toolchain/usr/lib/llvm-17}"
EXTRA_LIB="${KBASE_TC_EXTRA_LIB-$REPO_ROOT/build/phase1/toolchain/usr/lib/aarch64-linux-gnu}"
export LD_LIBRARY_PATH="$TC/lib${EXTRA_LIB:+:$EXTRA_LIB}${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
export PATH="$TC/bin:$PATH"
CLANG="${KBASE_CLANG:-$TC/bin/clang}"
LLD="${KBASE_LLD:-$TC/bin/ld.lld}"

KH="${KBASE_KH:-$REPO_ROOT/build/kheaders}"
if [ ! -f "$KH/include/linux/kconfig.h" ] && [ -f "$REPO_ROOT/ci/kheaders.tar.gz" ]; then
	mkdir -p "$REPO_ROOT/build"
	tar -xzf "$REPO_ROOT/ci/kheaders.tar.gz" -C "$REPO_ROOT/build"
fi
GCC_BIN="${KBASE_GCC:-aarch64-linux-gnu-gcc}"
GCC_INC="$("$GCC_BIN" -print-file-name=include)"

INCLUDES=(
	-nostdinc
	-isystem "$GCC_INC"
	-I "$KH/arch/arm64/include"
	-I "$KH/arch/arm64/include/generated"
	-I "$KH/arch/arm64/include/generated/uapi"
	-I "$KH/arch/arm64/include/uapi"
	-I "$KH/include"
	-I "$KH/include/generated"
	-I "$KH/include/uapi"
	-include "$KH/include/linux/kconfig.h"
	-include "$KH/include/linux/compiler-version.h"
	-D__KERNEL__
	-DMODULE
	-DKBUILD_MODNAME='"kbase_ng"'
	-DKBUILD_BASENAME='"kbase_ng"'
)

CFLAGS=(
	--target=aarch64-linux-gnu
	-O2
	-std=gnu11
	-Wall
	"${INCLUDES[@]}"
	-fsanitize=kcfi
	-mbranch-protection=pac-ret
	-ffixed-x18
	-fstack-protector-strong
	-mstack-protector-guard=sysreg
	-mstack-protector-guard-reg=sp_el0
	-mstack-protector-guard-offset=1592
	-mgeneral-regs-only
	-march=armv8-a
	-fno-pic
	-fno-PIE
	-fno-common
	-fno-asynchronous-unwind-tables
	-fno-unwind-tables
)

mkdir -p "$OUT_DIR"
cd "$OUT_DIR"

"$CLANG" "${CFLAGS[@]}" -c "$SRC_DIR/kbase_ng.c" -o kbase_ng.o
"$CLANG" "${CFLAGS[@]}" -c "$SRC_DIR/kbase_ng.mod.c" -o kbase_ng.mod.o
"$LLD" -r -m aarch64elf -T "$SRC_DIR/module.lds" -o kbase_ng.ko kbase_ng.o kbase_ng.mod.o

echo "built: $OUT_DIR/kbase_ng.ko"
sha256sum "$OUT_DIR/kbase_ng.ko"
