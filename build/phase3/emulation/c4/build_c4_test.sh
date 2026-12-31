#!/usr/bin/env bash
# build_c4_test.sh - build c4_test.ko (Option C C4 emulator-only guest test
# driver, clang 17 recipe pinned by the Phase 1 gate, no device access).
# Output: ${OUT_DIR:-<repo>/build/phase3/emulation/out/c4}/c4_test.ko
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SRC_DIR/../../../.." && pwd)"
OUT_DIR="${OUT_DIR:-$REPO_ROOT/build/phase3/emulation/out/c4}"
FW_BLOB="${FW_BLOB:-$REPO_ROOT/artifacts/mali_csffw.bin}"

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
	-DKBUILD_MODNAME='"c4_test"'
	-DKBUILD_BASENAME='"c4_test"'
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
cp "$FW_BLOB" "$OUT_DIR/mali_csffw.bin"
cd "$OUT_DIR"

"$CLANG" --target=aarch64-linux-gnu -c "$SRC_DIR/c4_fw_blob.S" -o c4_fw_blob.o
"$CLANG" "${CFLAGS[@]}" -c "$SRC_DIR/c4_test.c" -o c4_test.o
"$CLANG" "${CFLAGS[@]}" -c "$SRC_DIR/c4_test.mod.c" -o c4_test.mod.o
"$LLD" -r -m aarch64elf -T "$SRC_DIR/c4_test.lds" -o c4_test.ko \
	c4_test.o c4_fw_blob.o c4_test.mod.o

echo "=== undefined symbols ==="
nm -u c4_test.ko || true
echo "built: $OUT_DIR/c4_test.ko"
sha256sum "$OUT_DIR/c4_test.ko"
