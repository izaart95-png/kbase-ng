<!-- README.md — Kbase-NG Option C C3: QEMU GPU MMU + DMA engine + containment -->
# C3 — QEMU `mali-mt6878` GPU MMU, DMA engine, and containment (source bundle)

Target: QEMU 8.2.2 aarch64-softmmu on the operator VM, device `mali-mt6878`
at MMIO `0x13000000+0x480000`, 5 level IRQ outputs on GIC GPIO 176..180.
All C3 execution is emulator-only; zero device-side DMA-active code and zero
phone access/mutation.

## Files

| File | sha256 | Notes |
|---|---|---|
| `mali_mt6878.h` | `93f11209b9052ff315608f2dbea79f83e041ac48ab4d7b71b44b48b17b45fc4f` | `TYPE_MALI_MT6878` + `OBJECT_DECLARE_SIMPLE_TYPE` |
| `mali_mt6878.c` | `08f92a56ca0dc64281b1da4292a3909b2d8c9d7c104460938e9fe403f02e67da` | C3 device model: register map, AS0..AS7, IRQ raw/clear/mask, AArch64 4-level walker, allow-list/canary DMA, JSONL traces |
| `virt-mali.patch` | `f47191f69eec587a2d494b66debb0e1c487a082241de6f972f022c0019c6f4a3` | `hw/arm/virt.c`: device creation, MMIO, GIC IRQs, DT node, `tracefile`/`dmatracefile` env wiring |
| `meson-mali.patch` | `d3c1f1446d59eb06fd114804afd0b1be3db3bd7058754ed135cb43c9803ba656` | `hw/misc/meson.build`: `system_ss.add(files('mali_mt6878.c'))` |
| `c3_test.c` | `2382d44d33b6426005d6a95468df0ae11ac95fa346fa9061068b39cf14bcaf18` | Guest C3 test driver (94 checks): positive/negative MMU, DMA, IRQ, canary, containment, AS isolation |
| `c3_test.mod.c` | `4819ec686bd5dec6d4d2f24c8a472945fe9f2d9d77ebac30d55caf70f26a371e` | Kernel module metadata and `__versions` CRCs for all imports |
| `c3_test.lds` | `f6d2f290147478de9c971c4d06b3c407a66dbf2e5e0be940cc9b0409f468db55` | Module linker script |
| `build_c3_test.sh` | `71957c9693a6413c028f32fb5e84b6084308ee80effb91d9593c978fd65a8a43` | Pinned clang-17 module build recipe (canonical output 65,720 B `78767209...`) |
| `init` | `2efd2dc95748957ed0d642792a9e7cbc07e7e94d509806ed6854ce3c07510312` | Initramfs `/init`: insmod c3_test, dump C3-TEST lines, rmmod, poweroff |
| `run-c3.sh` | `e9c6a24bb70002f0ef65ea5b36f9b721a73b5d97d544ca523d9814b0fa40b209` | VM runner: boots exact target `Image` + C3 initramfs, sets `MALI_TRACE_FILE`/`MALI_DMA_TRACE_FILE` |

## Build outputs (VM)

- `c3_test.ko` 65,720 B `78767209621611220d772d3dd11e3dc85416751b81b1337e56f5f0de0d805e4f`;
  vermagic matches `kbase_ng.ko` (`6.1.145-android14-11-g9b69cc399ae1-ab14819715 SMP
  preempt mod_unload modversions aarch64`).
- Initramfs `build/phase3/emulation/evidence/bench/initramfs-c3.cpio.gz` 1,021,964 B
  `ae78c6faf2bd290694f64c6aa2402fffc09b1086dd0dbb897fbb7af13f75a239`.
- QEMU binary `build/phase3/emulation/evidence/bench/qemu-system-aarch64` 103,738,608 B
  `39940bebe858642c394a9b73dad86ccb97ca019962c70d0e4a91244f8de7efea`
  (`BUILD_RC=0`), built from patched `hw/arm/virt.c` `0a53c03c...` and
  `hw/misc/meson.build` `f19d62cf...`.

## C3 model (emulator-only control block at offset `0x440000`)

- Magic `0x4333474D` ("MG3C"), version `0x00030001`, size `0x1000`.
  The control window is not part of the Mali register map and is excluded from
  real-register parity coverage; every trace entry still reports `known=true`.
- Allow-list add/clear: up to 64 entries, flags `DATA=0`, `GUARD=1`, `TABLE=2`;
  rejects overlap, bad flags, and full list; guard frames are 0xA5 canaries.
- AS select, TRANSLATE, DMA READ/WRITE through 64-byte staging (`STAGE[0..15]`);
  DMA length 1..64, single page/2MB range, rejected before any access if the
  allow-list or canary check fails; CHECK_CANARIES, STRAY_WRITE_ATTEMPT,
  CANARY_CORRUPT; stats (DMA/fault/reject/canary/table-read counters), last
  fault AS/code/level, result PA.
- AArch64 4-level/4KB walker: 48-bit VA/PA, 512 entries per table, 2MB block
  leaf at L2 (2MB-aligned, all 512 frames must be DATA allow-listed); root
  TRANSTAB must be a TABLE entry; L3 leaf must be a DATA ATE with AF set;
  permission checks (read=2/3, write=1); negative faults map to
  TABLE_UNLISTED/TABLE_KIND, UNSUP_LEVEL, HUGE_ALIGN, GUARD, ACCESS_FLAG,
  PERMISSION, ADDRESS_SIZE, TRANSTAB, AS_UNMAPPED, TRANSLATION.
- Fault encoding: `(exc_code << 3) | low | (access_type << 8) | 0x0001<<16`;
  translation type 0 low byte `0xC0`; read=2, write=3; source `0x0001`;
  MMU_IRQ_RAWSTAT bit `1<<as`; MMU_IRQ_CLEAR clears FAULTSTATUS/ADDRESS/EXTRA
  and raw bit; MMU_IRQ_MASK gates STATUS and the GIC line.
- Static oracle registers are read-only (writes ignored). Dynamic registers:
  GPU/JOB/MMU IRQ raw/clear/mask/status, AS0..AS7 at `0x2400+n*0x40`,
  GPU_COMMAND/STATUS/FAULTSTATUS/ADDRESS, L2_CONFIG, MCU_CONTROL/STATUS,
  CSF_CONFIG, L2_MMU_CONFIG. JSONL MMIO trace via `MALI_TRACE_FILE`; separate
  JSONL walk/translate/DMA/fault/canary trace via `MALI_DMA_TRACE_FILE`.
- Trace `irq` field on fault entries reports the actual MMU IRQ line level at
  fault time (false when masked, true when asserted); raw latching is always
  verified by the guest tests.

## C3 verification (2026-12-29, VM; zero phone access/mutation)

- Build/run fixes: missing `DEFINE_PROP_END_OF_LIST()` in
  `mali_mt6878_properties[]` caused a QEMU startup segfault at
  `qdev_class_add_legacy_property` (`prop->info` at +0x20); sentinel added.
  Fault trace `irq` field changed from "raw latched" to actual line level.
- Guest run `c3-boot.log` 28,868 B
  `870f2b4dead1726d28294c4eec93f33e798fcf7d1bba41719a94663155b612ea`:
  target kernel `6.1.145-android14-11-g9b69cc399ae1-ab14819715`; `c3_test`
  insmod OK, `C3-TEST: RESULT PASS tests=94 failures=0`, rmmod OK, clean
  poweroff; 154 PASS occurrences / 77 unique check lines, 0 FAIL. `MMU virq=18`
  is Linux lazy virq allocation (only the MMU IRQ is mapped by C3; C2 maps JOB
  first then MMU 19); GIC line 177 maps to that virq and `irq_handler_fired`
  proves the handler ran. Unmasked fault trace `irq=true`; masked faults
  `irq=false` with `MMU_IRQ_STATUS=0` and handler count 0.
- MMIO trace `c3-mali-trace.jsonl` 100,400 B
  `73501ef2778c014d019e37b46da9f2aebe0564123da8f93477214c3150dab9be`:
  801 entries (298 R, 503 W), all 4-byte, 801/801 `known=true`, power 0
  throughout, 46 unique write addresses; zero writes to static oracle
  registers. Writes only to C3 control (435), MMU IRQ (23), AS0/AS1 (45).
- DMA trace `c3-mali-dma-trace.jsonl` 23,713 B
  `a6a72543d2bebd4e0fef18cf3b6af5424a2f2944d8853bec64f697b106277037`:
  176 entries — 17 allow adds (9 TABLE, 7 DATA, 1 GUARD), 10 DMA records
  (6 write ok, 3 read ok, 1 cross-page invalid_arg), 5 translate ok,
  110 page-table walks, 19 faults (translation 5, permission 2, guard 2,
  access_flag/address_size/table_unlisted/table_kind/ate_unlisted/ate_kind/
  huge_align/unsup_level/transtab/as_unmapped 1 each; 18 masked `irq=false`,
  1 unmasked `irq=true`), 1 stray-write reject (guard frame, blocked), 1
  canary-corrupt inject, 3 canary checks (ok, corrupt at offset 0 value 0x5a,
  ok after restore), 1 control clear_stats.
- C2 regression on final binary: `c3-c2-boot.log` 31,871 B
  `6b5fc8cfb88f222c50c92483c5933ead12552b785d86c28f2ccb8a3407284b7f`;
  probe `JOB=18 MMU=19 GPU=20 EVENT=21 PWR=22`, `ngbrd: final stage=31
  name=probe_done detail=0x0 result=0`, query rc=0, rmmod OK; gpuprops 723 B
  raw `1332a7b6...`, normalized `93c718a0...` = phone oracle; MMIO trace
  `c3-c2-mali-trace.jsonl` 3,304 B
  `a83596b6199c76a2ce1737d7a74ae575d792b46da31c8cc794c3bd72297575c5`
  normalized-identical to C2 (27 reads, 0 writes, 27/27 known).
- Evidence bundles: `build/phase3/emulation/evidence/tmp/opencode/optionc/c3/c3-evidence.tar.gz` 21,153 B
  `0fc1ab763e87be5d114291e9f6ed58406f3f01d39034eaf0baece132ca582d36`;
  `build/phase3/emulation/evidence/tmp/opencode/optionc/c3/c3-c2-regression.tar.gz` 10,177 B
  `efa6f718e5e790dea726a3a1d6caa48192f2f737544d5291d7edcbb086d50143`.
  Manifests `c3-src.sha256`, `c3-artifacts.sha256`, `c3-remote.sha256` in
  `build/phase3/emulation/evidence/tmp/opencode/optionc/c3/`.

C6 parity audit PASSED 2026-12-30 (emulator execution only; primary phone
excluded); M3.2/M3.3 remain emulator-only; primary phone receives no DMA-active
code and no device mutation was performed for C3.
