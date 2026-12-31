<!-- README.md — Kbase-NG Option C C4: QEMU firmware/MCU boot, GLB interface, doorbell, paired power -->
# C4 — QEMU `mali-mt6878` firmware parse/load, MCU boot, GLB interface, doorbell, paired power (source bundle)

Target: QEMU 8.2.2 aarch64-softmmu on the operator VM; device `mali-mt6878`
at MMIO `0x13000000+0x480000`, 5 level IRQ outputs on GIC GPIO 176..180.
All C4 execution is emulator-only; zero device-side DMA-active code and zero
phone access/mutation.

## Files

| File | sha256 | Notes |
|---|---|---|
| `mali_mt6878.h` | `93f11209b9052ff315608f2dbea79f83e041ac48ab4d7b71b44b48b17b45fc4f` | `TYPE_MALI_MT6878` + `OBJECT_DECLARE_SIMPLE_TYPE` (unchanged from C3) |
| `mali_mt6878.c` | `cae2dc805ab97429e71d330e483a098a43ca457e3647abd88caddab60f91e39f` | C4 device model: C3 MMU/DMA/containment + C4 MCU/GLB/doorbell/paired power (73,989 B) |
| `virt-mali.patch` | `f47191f69eec587a2d494b66debb0e1c487a082241de6f972f022c0019c6f4a3` | `hw/arm/virt.c`: device creation, MMIO, GIC IRQs, DT node, trace env wiring (unchanged from C3) |
| `meson-mali.patch` | `d3c1f1446d59eb06fd114804afd0b1be3db3bd7058754ed135cb43c9803ba656` | `hw/misc/meson.build: system_ss.add(files('mali_mt6878.c'))` (unchanged) |
| `c4_test.c` | `d1768c891e7b31074653ffe0a84874ee1e7e81879b53080f1efd66c2c7e2518d` | Guest C4 test driver (111,627 B, 350 checks) |
| `c4_test.mod.c` | `7ea7d7df486b720eeb89fa94e6c9170b9f755a8abf141888796ec4792583ae38` | Kernel module metadata and `__versions` CRCs for all imports |
| `c4_test.lds` | `d2a19ce03f481a3cee7eb5e104ea3aa66f9ffe46a9ca6dd51158331ee4337bd0` | Module linker script |
| `c4_fw_blob.S` | `97e6e7cb21516d4e510346a6cd55bf6849b934a8785dde19b8c9ac83fd577e81` | `.incbin artifacts/mali_csffw.bin` + `_end` label |
| `build_c4_test.sh` | `e00950f73a3170a76bea7bfc8b035a2e4d0027f2cf86e2241f48b96a789176ab` | Pinned clang-17 module build recipe (0 warnings) |
| `init` | `49a7fe9b7d41ed490245fa9b8ba94e0b24df2cce78e72ffb2f7dc936a48eb8b7` | Initramfs `/init`: insmod c4_test, dump C4-TEST lines, rmmod, poweroff |
| `run-c4.sh` | `a03c7cf64a50f46622fd8b0d4b322dfc3b86650d2901d647341644bcd7ba4063` | VM runner: exact target `Image` + C4 initramfs, sets `MALI_TRACE_FILE`/`MALI_DMA_TRACE_FILE` |

Firmware input: `artifacts/mali_csffw.bin` 290,816 B
`4e41030636f730feef28e0dc00c98b9846beb5f98f0dc5836b616509f3d7d46c`.

## Build outputs (VM)

- `c4_test.ko` 512,312 B
  `2cd98b25e918ff58bc1bdf0125f90075ac1cde4f3a0ffec7f0de7dfd444378ea`;
  vermagic matches `kbase_ng.ko` (`6.1.145-android14-11-g9b69cc399ae1-ab14819715 SMP
  preempt mod_unload modversions aarch64`); 25 undefined imports are exactly the
  25 `__versions` entries.
- Initramfs `build/phase3/emulation/evidence/bench/initramfs-c4.cpio.gz` 1,112,816 B
  `cc1f3a35e12d2a281b03e8ec95a59457d682dd8253fb58669b709a559a43233b`.
- QEMU binary `build/phase3/emulation/evidence/bench/qemu-system-aarch64` 103,756,624 B
  `14ade51c5b5350bb8d8c5abdb133255891023c0494b0232ed575826aad612e49`
  (QEMU rebuild log clean), built with
  `build/phase3/emulation/c4/mali_mt6878.c` 73,989 B `cae2dc80...`.

## C4 model (emulator-only control block at offset `0x440000`)

- C4 control offsets (same `0x440000` window as C3, version `0x00030001`,
  CAPS `0x0F`): `0x68` CAPS (`0x0F`), `0x6C` MCU_STATE, `0x70` FAULT_MASK,
  `0x74` GLB_VERSION (default `0x03020000`), `0x78` GROUP_NUM (default 8),
  `0x7C` GLB_INPUT_VA (`0x04002000`), `0x80` GLB_OUTPUT_VA (`0x04006000`),
  `0x84` BOOT_COUNT, `0x88` DOORBELL_COUNT, `0x8C` GLOBAL_ACK_COUNT,
  `0x90` POWER_STATE, `0x94` POWER_ON_COUNT, `0x98` POWER_OFF_COUNT,
  `0x9C` POWER_BAD_COUNT, `0xA0` BOOT_EVENT_COUNT, `0xA4` LAST_GLB_VERSION,
  `0xA8` RESET_DEFAULTS.
- Real registers: `MCU_CONTROL=0x700` (ENABLE bit 0, AUTO bit 1, DISABLE=0,
  DOORBELL_DISABLE bit 31), `MCU_STATUS=0x704` (0 disabled, 1 running);
  doorbells at `0x80000 + n*0x10000`.
- Fault-injection bits: 0 `NO_BOOT_EVENT`, 1 `STALL_DISABLE`, 2
  `DOORBELL_NO_ACK`. `RESET_DEFAULTS` restores GLB config, fault mask, last
  version and status; it does not clear counters.
- MCU enable requires `power_state=1` and AS0 configured with
  `TRANSCFG_AARCH64_4K`; it increments `BOOT_COUNT`. `NO_BOOT_EVENT` leaves
  MCU state/booted clear and status 0 with no boot IRQ. Otherwise firmware
  boot populates the 8 GLB fields at VA `0x4000000` through AS0 translation
  and writes with canary checks before/after, sets running/booted,
  `LAST_GLB_VERSION`, increments `BOOT_EVENT_COUNT`, raises JOB raw
  `GLOBAL_IF` and logs a firmware boot event. A populate fault leaves
  `MCU_STATUS=0`.
- GLB shared fields populated: VERSION (configured), FEATURES 0,
  INPUT_VA `0x04002000`, OUTPUT_VA `0x04006000`, GROUP_NUM, STRIDE `0xa0`,
  PRFCNT_SIZE 0, INSTR_FEATURES `0x71`; shared page 1 group descriptors at
  offset `0x1000..0x14ff` are preserved (FNV-1a-64 `ff7bf81a038f75cd`).
- Doorbell: increments `DOORBELL_COUNT`; refuses when not booted, when
  doorbell-disabled (CONTROL bit 31) or when `DOORBELL_NO_ACK` is injected;
  otherwise writes `DB_ACK=1`, reads REQ/ACK, writes `ACK=req` when they
  differ, increments `GLOBAL_ACK_COUNT` and raises JOB raw `GLOBAL_IF`.
- Power: CMD bits `1<<8` ON / `1<<9` OFF; unpaired commands increment
  `POWER_BAD_COUNT` and return status `0x105`; OFF resets MCU, doorbell, IRQ
  and AS state. Paired on/off counters are checked after every cycle.
- IRQ lines: JOB/MMU raw/clear/mask/status with level outputs; JOB raw
  `GLOBAL_IF` is `1<<31`. Guest handlers acknowledge by reading STATUS and
  writing CLEAR with the observed bits (fixes the level-IRQ storm).

## Guest test driver (`c4_test.c`, emulator-only)

- Platform driver `mediatek,mali`: ioremap, `platform_get_irq_byname("JOB")`
  and `"MMU"`, allocates firmware copy (order-7, 512 KiB), copies 290,816 B
  blob, runs the strict CSF parser mirrored from `framework/kbase_ng_sim/
  firmware.py`, golden header/entry/interface/config/trace-buffer/timeline/
  build-info/func-call/core-dump checks, and parser negative mutations.
- Page tables: 9 pages from one order-4 alloc (L0, L1, L2, L3 pages for L2
  indices 0, 2, 4, 8, 16, 32); interface pages (order 0/1/0/5/6/6/order-4
  shared); 7 order-0 guard pages filled with `0xA5`; 15 allow-list entries;
  DMA load of all non-protected interface data in 7,330 chunks / 469,080 B
  (<=64 B per operation).
- Positive flow: control/caps/init defaults; allow/AS0 programming; DMA load
  and canary checks; preboot shared fields; paired power-on; AS0 active; JOB
  masked boot; MCU boot + GLB populate; JOB unmask with handler ack; postboot
  shared fields + page 1 FNV; capability/version/group validation; global
  request mask `0x40E` + doorbell 0 ack; idempotent doorbell; MCU disable;
  paired power-off.
- Negative tests neg1..neg9 (165 checks): (1) enable before AS0 active;
  (2) `NO_BOOT_EVENT`; (3) bad GLB versions `0`, `2.0.0`, `3.1.0`;
  (4) wrong shared mapping via invalidated L3[0] -> translation write fault
  at `0x04000000`, faultstatus `0x000103C0`, extra L3_32 PA; (5)
  `STALL_DISABLE` (1024 `MCU_STATUS` reads stay 1, reset defaults then
  disable); (6) `DOORBELL_NO_ACK` (no ack write, no IRQ); (7)
  `DOORBELL_DISABLE` bit 31 (ring ignored; clearing bit 31 acks without
  reboot); (8) `GROUP_NUM` 2 and 32 injected, populated, then rejected by
  capability validation; (9) DMA containment (unmapped VA read -> translation
  fault status `0x000102C0`; guard leaf write -> guard fault; guards intact;
  canaries OK).
- Total: 350 checks (185 parser/golden/load/positive/final + 165 negative).

## Verification (2026-12-29, VM; zero phone access/mutation)

- Build: 0 compiler warnings; `c4_test.ko` 512,312 B `2cd98b25...`.
- Boot run: exact target `Image`; `C4-TEST: RESULT PASS tests=350 failures=0`,
  insmod OK, rmmod OK, clean poweroff; 350 unique PASS names, 0 FAIL, no
  lockup/watchdog/oops. Boot log 61,997 B
  `34697a6585e78b7159bfec16b475e30489e9054cd94f01289bb6c5059202c0dd`.
- Run 1 (before IRQ ack fix) hit a level-IRQ storm at MCU boot (soft lockup in
  `writel`); fixed in the guest handler (read STATUS + write CLEAR) and test
  sequencing (observe raw/status while masked, then unmask to let the handler
  ack). Model unchanged; run 2 green.
- MMIO trace (gzip) 2,474,247 B
  `ab78834e245ac7588c9910f8f13d785b9fed7f576329c7a3f98e213ba8e09807`:
  170,393 entries = 8,788 R + 161,605 W, 78 unique names, 170,393/170,393
  `known=true`, no sequence gaps, `power` ends at 0. Write addresses only:
  C3/C4 control, `MCU_CONTROL`, `JOB_IRQ_CLEAR`/`MASK`, `AS0_*`,
  `DOORBELL_0`, `MMU_IRQ_CLEAR`/`MASK`; zero writes to static oracle
  registers.
- DMA trace (gzip) 754,635 B
  `171500293850d41f5fc2b126a69c9c0dfad085c87d1204f06a50da16054d6765`:
  44,476 entries — allow 15, as_cmd 13, control 4 (clear_stats + 3
  reset_defaults), walk 29,696 (7,424 per level), dma 7,338 (7,330 load + 8
  shared reads), power 26 (13 on / 13 off, all ok, final 13/13), glb_populate
  10 (9 ok + 1 injected fault), mcu 26, doorbell 5, fault 3, canary_check 2
  ok (7 guards), reject 0.
- Doorbell results in order: `ok`, `ok`, `no_ack_injected`,
  `doorbell_disabled`, `ok`.
- Faults exactly 3: neg4 translation write `va=0x4000000` `fs=0x103c0`
  `extra=0x446c8000`; neg9 translation read `va=0x403000` `fs=0x102c0`
  `extra=0x446c4000`; neg9 guard write `va=0x410000` `fs=0x103c0`
  `extra=0x44634000`.
- Final invariants (from guest + trace): power 13/13, power_bad 0, boot 11,
  boot_event 9, doorbell 5, global_ack 2, faults 3, dma_reject 0, allow 15,
  guards 7 intact, canary status OK, shared page 1 FNV `ff7bf81a038f75cd`.
- Audit script output `audit.txt` 3,332 B: `ALL TRACE ASSERTIONS PASS`.
- C3 regression on the same QEMU binary: `C3-TEST: RESULT PASS tests=94
  failures=0`, rmmod OK, done; boot log 28,868 B `496c7d47...`; MMIO trace 801
  entries (298 R / 503 W, 801/801 known) `fa0743fe...`; DMA trace 23,713 B
  `819a52a9...`.
- C2 regression: probe `JOB=18 MMU=19 GPU=20 EVENT=21 PWR=22`, `ngbrd: final
  stage=31 name=probe_done detail=0x0 result=0`, `query_rc=0`, gpuprops 723 B
  raw `1332a7b6...` normalized `93c718a0...` = phone oracle, rmmod OK/shim OK;
  boot log 31,873 B `1471768c...`; MMIO trace 27 reads / 0 writes / 27 known
  `fa4ff3bc...`.
- Evidence under `build/phase3/emulation/evidence/tmp/opencode/optionc/c4/` (`c4-evidence.tar.gz`,
  `c4-regression.tar.gz`, manifests `c4-src.sha256`, `c4-artifacts.sha256`,
  `c4-remote.sha256`).

C6 parity audit PASSED 2026-12-30 (emulator execution only; primary phone
excluded); M3.2/M3.3 remain emulator-only; the primary phone receives no
DMA-active code and no device mutation was performed for C4.
