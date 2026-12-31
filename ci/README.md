# ci/ — build inputs for GitHub Actions

## kheaders.tar.gz

Pinned kernel headers extracted from the target device's kernel build (GKI
`6.1.145-android14-11-g9b69cc399ae1-ab14819715`), used only to cross-compile
`kbase_ng*.ko` in CI with clang-17 + lld-17 (same include layout as the accepted
Phase 2 build recipe in `build/phase2/build_stub.sh`).

- Archive: `kheaders.tar.gz` (extracts to `kheaders/`)
- SHA-256: `fc1db724f8590f10087faa406b931647597fa62c208a6456bd8db6df9ea8e7b8`
- Contents: `include/` and `arch/arm64/include/` headers (6,263 files, ~43 MB unpacked)
- License: GPL-2.0 (kernel headers; UAPI parts Linux-syscall-note)
- No device secrets, no keys, no vendor userspace binaries.

The CI `kernel-module-build` job extracts this archive and builds both modules
with the pinned toolchain:

```
KBASE_TC=/usr/lib/llvm-17 KBASE_TC_EXTRA_LIB="" \
KBASE_KH="$PWD/kheaders" KBASE_GCC=aarch64-linux-gnu-gcc \
OUT_DIR="$PWD/out" bash build/phase2/build_stub.sh

KBASE_TC=/usr/lib/llvm-17 KBASE_TC_EXTRA_LIB="" \
KBASE_KH="$PWD/kheaders" KBASE_GCC=aarch64-linux-gnu-gcc \
OUT_DIR="$PWD/out-ng" bash build/phase3/build_ng.sh
```

Then `python3 tools/ci_checks.py --module out/kbase_ng_stub.ko --ng-module
out-ng/kbase_ng.ko` verifies the ELF identity, the frozen import allowlists, and the
50-entry `__versions` CRC table (49 imports + `module_layout`). `build/phase2/build_stub.sh` and
`build/phase3/build_ng.sh` keep the original local paths as defaults, so the host
build recipe is unchanged unless the `KBASE_*` overrides are set.
