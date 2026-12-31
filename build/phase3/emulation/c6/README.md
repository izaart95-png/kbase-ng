# Kbase-NG Phase 3 — C6 Six-Dimension Parity Audit (Option C, QEMU `mali-mt6878`)

Date: 2026-12-30
Bench: QEMU 8.2.2 `qemu-system-aarch64` (x86_64 VM) + `mali-mt6878` SysBus device,
`-machine virt -cpu max -m 1024 -smp 2 -nic none`, guest RAM 1 GiB.
Target: iQOO I2404i / MediaTek MT6878 / Mali-G615 MC2 r1p3 (`0xB8A3`) / DDK
`r44p1-01eac0` / kernel `6.1.145-android14-11-g9b69cc399ae1-ab14819715`.
Scope: emulator-only. Zero phone access, zero phone mutation, no DMA-active code on
the device side.

**Verdict: C6 PASS — all P1–P6 assertions pass.**
`audit.txt`: `C6 AUDIT: ALL P1-P6 ASSERTIONS PASS` (exit 0).
This records D19 as satisfied for **emulator execution** of M3.2/M3.3 only; real
hardware execution on the primary phone remains excluded.

## 0. Audit tooling

| Tool | Purpose |
|---|---|
| `build/phase3/emulation/c6/gen_regmap.py` | Parses the DDK r44p1 headers into a machine-readable register map (`c6-regmap.json`): GPU/JOB/MMU/AS, CSF GPU control regs, doorbell/user bases, shared-interface blocks. Nothing invented; all values parsed from headers. |
| `build/phase3/emulation/c6/c6_coverage.py` | Resolves every MMIO offset touched by C2/C3/C4/C5 (+3 regression runs) against the generated map; emulator-only control window `0x440000..0x440fff` is reported separately and excluded from real-register parity. |
| `build/phase3/emulation/c6/c6_repeat.py` | C5 run 1 vs run 2 determinism: MMIO/DMA traces + C5 boot lines normalized for guest physical addresses / kernel module load VA and timestamps. |
| `build/phase3/emulation/c6/c6_audit.py` | Runs P1–P6 assertions over the frozen evidence and prints `audit.txt`. |

Generator inputs (parsed, hashes audited in P2 and pinned in P4
`build/phase3/emulation/evidence/tmp/opencode/phase3/refsrc/MANIFEST.sha256`):

- `gpu_mali_kbase_gpu_regmap.h` `e369f3bb503a987f332234a1b24dbbc8b5d96ad21c71e1b1315f8c64879dc00d` (34,125 B)
- `gpu_backend_mali_kbase_gpu_regmap_csf.h` `f6b2f4f38f7f1cf032e779aaa2eebf18c6fe5664e4bb2810a3e4dc1b44b6448c` (18,440 B)
- `include_uapi_gpu_arm_midgard_gpu_backend_mali_kbase_gpu_regmap_csf.h` `8103e2aa71e09674c82938e664952028a09d7a2d07f3a704db0874e05244527d` (2,025 B)
- `csf_mali_kbase_csf_registers.h` `5b87c21d38467e78fb4997672ae9426b2090595046aefe33ce28ee051d30771c` (104,525 B)

## P1 — Kernel / ABI parity (100 %)

| Check | Evidence | Result |
|---|---|---|
| Exact target `Image` | `build/phase3/emulation/evidence/tmp/opencode/diag/target/Image`, 35,564,032 B, `878c9a09fa87dd9c88cd175cc8217a092bcdbd6ea94db494f6ba3146ea0b44eb` | PASS |
| Boot kernel string | `c5-boot.log`, `c5-run2-boot.log`, `c5-c2-boot.log`: `Linux version 6.1.145-android14-11-g9b69cc399ae1-ab14819715 (...)` | PASS |
| Module ELF = phone ELF | `build/phase3/emulation/evidence/tmp/opencode/optionc/rootfs/kbase_ng.ko` `e404b855df152eab55b85f59af5d914a4e20d307f206db31f68edffe4cf673a5` | PASS |
| Module vermagic | `vermagic=6.1.145-android14-11-g9b69cc399ae1-ab14819715 SMP preempt mod_unload modversions aarch64` (`.modinfo`) | PASS |
| `kbase_ng.ko` loads in guest | `c5-c2-boot.log`: `OPTIONC-BOOT: kbase_ng insmod OK`; probe line `probe dev=13000000.mali mem=13000000+480000 irqs JOB=18 MMU=19 GPU=20 EVENT=21 PWR=22`, `ngbrd: final stage=31 name=probe_done detail=0x0 result=0` | PASS |
| Guest test module | `c5_test.ko` `283a0a55091a12538e451484c5212a533b5e0ffc3a2c987c3cab54f84840541f`; both runs: `C5-TEST: RESULT PASS tests=648 failures=0`, 1,296 PASS occurrences / 648 unique names, 0 FAIL, insmod/rmmod OK | PASS |

## P2 — Register-map coverage (100 % of touched addresses)

Generated absolute map: **252 entries** (GPU control 100 + CSF GPU control 4 + JOB 4 +
MMU 4 + AS 8×15 + 24 doorbell pages), base/stride constants parsed from the headers
(`GPU_CONTROL_BASE=0`, `JOB_CONTROL_BASE=0x1000`, `MMU_CONTROL_BASE=0x2000`,
`MMU_AS0=0x400`, AS stride `0x40`, `DOORBELLS_BASE=0x80000`, doorbell stride `0x10000`,
`DOORBELL_COUNT=1024`, AS slots present `0xff`). Shared-interface blocks
(GLB/CSG/CS/group/stream) parsed from `csf_mali_kbase_csf_registers.h`.

First run failed with name mismatches only (trace `AS0_TRANSTAB_LO` vs map
`AS_...`, `DOORBELL_0` vs page-table entry); fixed the checker's name composition
(`AS<n>_<reg-without-AS_>` and `DOORBELL_<n>`) — no model or map change.

| Trace | Lines | known=false | seq gaps | Unique offsets | DDK | Emu ctrl | Unmapped | Name mismatch |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| C2 M3.1 | 27 | 0 | 0 | 27 | 27 | 0 | 0 | 0 |
| C3 MMU/DMA | 801 | 0 | 0 | 73 | 36 | 37 | 0 | 0 |
| C4 M3.2 | 170,393 | 0 | 0 | 78 | 24 | 54 | 0 | 0 |
| C5 M3.3 | 170,776 | 0 | 0 | 98 | 24 | 74 | 0 | 0 |
| C5 regress C2 | 27 | 0 | 0 | 27 | 27 | 0 | 0 | 0 |
| C5 regress C3 | 801 | 0 | 0 | 73 | 36 | 37 | 0 | 0 |
| C5 regress C4 | 170,393 | 0 | 0 | 78 | 24 | 54 | 0 | 0 |

**100 % of touched non-control offsets resolve to the generated DDK map or the
allowed per-AS / doorbell replication; 0 unmapped.** Emulator-only control window
`0x440000..0x440fff` (C3/C4/C5 test controls) stays excluded from real-register parity.
Trace-name alias: model `MMUF` at `0x014` = DDK `MMU_FEATURES`.
`coverage.txt` verdict: `ALL COVERAGE ASSERTIONS PASS`.

## P3 — Static value parity vs real hardware oracle (byte-exact)

`mali_regs.bin` (C1 oracle register dump, 4,718,592 B,
`9602efdb9debcedf1dcac2150b098d878c47342c77d5806a42d1f198adfe2539`) vs the model's
27-entry static table: **27/27 identical**. All 27 are also the registers read by the
C2 guest trace: 27/27 reads equal model == oracle.

```
0x000 GPU_ID                 0xb8a31030   0x004 L2_FEATURES            0x07120306
0x008 CORE_FEATURES          0x00000004   0x00c TILER_FEATURES         0x00000809
0x010 MEM_FEATURES           0x00000101   0x014 MMUF (MMU_FEATURES)    0x00002830
0x018 AS_PRESENT             0x000000ff   0x060 GPU_FEATURES_LO        0x0000000b
0x064 GPU_FEATURES_HI        0x00000000   0x0a0 THREAD_MAX_THREADS     0x00000800
0x0a4 THREAD_MAX_WORKGROUP   0x00000400   0x0a8 THREAD_MAX_BARRIER     0x00000400
0x0ac THREAD_FEATURES        0x04010000   0x0b0 TEXTURE_FEATURES_0     0xc7fe001e
0x0b4..0x0bc TEXTURE_FEATURES_1..3 = 0
0x100 SHADER_PRESENT_LO      0x00000005   0x104 SHADER_PRESENT_HI      0
0x110 TILER_PRESENT_LO       0x00000001   0x114 TILER_PRESENT_HI       0
0x120 L2_PRESENT_LO          0x00000001   0x124 L2_PRESENT_HI          0
0x300 COHERENCY_FEATURES     0x0000001f   0x310 THREAD_TLS_ALLOC        0
0xe00 STACK_PRESENT_LO       0x00000005   0xe04 STACK_PRESENT_HI        0
```

Hardware oracle fixtures (attempt-9 on-device captures):

| Oracle | Value |
|---|---|
| `gpuprops` 723 B normalized (guest C2 == stock) | `93c718a03bad9081b27fbe8c0c7fa182299d2112c0b1618d058d6545b15f4655` |
| `gpuprops` raw diff vs stock | offsets `79,80,81,82` only (inside `GPU_AVAILABLE_MEMORY_SIZE`, guest RAM 1 GiB vs phone), normalized bytes 78..85 zeroed |
| `ioctl` trace normalized (attempt-9 stock == ours) | `79e2f4fb0f17b59eef3b355d89ca65f1ac90394b27c45eb1e528086e05c3220e` |
| Attempt-9 oracle dmesg | `gpu_id=0xb8a31030`, `shader_present=0x5` |
| Attempt-9 DDK version string | bytes `4b3a72343470312d3031656163302847504c2900` = `K:r44p1-01eac0(GPL)` |

## P4 — Behavioural parity anchors (DDK r44p1 source lines)

All four source files match `build/phase3/emulation/evidence/tmp/opencode/phase3/refsrc/MANIFEST.sha256`
(`mali_kbase_csf.c` `2cd5c340…`, `mali_kbase_csf_firmware.c` `b68782a7…`,
`mali_kbase_csf_scheduler.c` `80d13294…`, `mali_kbase_mmu_mode_aarch64.c` `dd06cec1…`).
**26/26 cited line anchors resolve** (token present at line):

| Anchor | Modelled behaviour |
|---|---|
| `mali_kbase_csf.c:828,851-856` | GLB doorbell batch: `GLB_DB_REQ = GLB_DB_ACK ^ slot_bitmap` masked write + kernel doorbell ring |
| `mali_kbase_csf.c:870` | CS kernel doorbell (`csg_nr`, `csi_index`) |
| `mali_kbase_csf.c:2886` | `process_csg_interrupts`: early return when `(req==ack)&&(irqreq==irqack)` |
| `mali_kbase_csf.c:2895` | `CSG_IRQ_ACK` written to `irqreq` before REQ/ACK processing |
| `mali_kbase_csf.c:2915,3417` | `kbase_csf_handle_csg_sync_update` SYNC_UPDATE ack masking |
| `mali_kbase_csf.c:3233` | `kbase_csf_interrupt` GLOBAL_IF / CSG / CS dispatch |
| `mali_kbase_csf.c:929` | pending-kick queue bookkeeping (`pending_kick_link`) |
| `mali_kbase_csf_firmware.c:1591,1593` | doorbell register write: page stride `0x10000`, write `1` |
| `mali_kbase_csf_firmware.c:1963` | `glb_init_request_pending` after firmware boot |
| `mali_kbase_csf_firmware.c:2401,2500` | firmware early init + parse/load + GLB interface init |
| `mali_kbase_csf_scheduler.c:1813` | `program_cs` (CS base/size/user pages) |
| `mali_kbase_csf_scheduler.c:2112` | `halt_csg_slot` (terminate/suspend) |
| `mali_kbase_csf_scheduler.c:2993` | `program_csg_slot` (REQ/EP_CFG/state) |
| `mali_kbase_csf_scheduler.c:2906` | scheduler-side sync update |
| `mali_kbase_csf_scheduler.c:4951` | idle-slot tracking (`csg_slots_idle_mask`) |
| `mali_kbase_csf_scheduler.c:5911` | `schedule_on_tick` scheduler tick |
| `mali_kbase_mmu_mode_aarch64.c:34,93,101` | AArch64 ATE type bits (L0–2 = 1, L3 = 3), ATE/PTE validity by level |

Model implements the anchored mechanisms in `mali_c4_populate_shared`,
`mali_c4_mcu_control_write`, `mali_c4_power_reset_state`, `mali_c4_power_cmd`,
`mali_c4_doorbell_write`, `mali_c5_process_group`, `mali_c5_process_stream`,
`mali_c5_doorbell`, `mali_c5_cmd`, plus `mali_addr_known` / `mali_trace` /
`mali_dma_log`.

## P5 — Differential parity

### Repeat-run determinism (same QEMU binary, module, initramfs, Image)

| Stream | Run 1 | Run 2 | Normalized result |
|---|---|---|---|
| MMIO trace | 170,776 lines, `b9c3b605fcf1cca2cd76858463048e7be277cb9391247428f8658fdcb257ff4f` | 170,776 lines, `bfb5deaf65b8ffd5a7de476e11097f3d8ad1b469e60413a7902e350718b110fa` | identical after dropping timestamps and renumbering 1,897 guest PAs (1,897/1,897 tokens) |
| DMA trace | 39,635 lines, `a084e0c809a307a8ad16ccd5867c35dc0aa9543826e03b0db067287ac03a1836` | 39,635 lines, `2b0b242167c92ca8b4d7c31fb9030edf0db4033a8fedee05cc8f6e3f9cb2de1b` | identical after dropping timestamps/seq and renumbering 7,481 guest PAs |
| C5 boot lines | 1,322 (`C5-TEST:`/`C5-BOOT:`) | 1,322 | identical after stripping log prefixes and renumbering guest PAs + kernel module load VA (`0xffff…`) |

Run 2 hashes: `c5-run2-boot.log` `fea959b7123e675c374687c4a5461802176507efa1f7d9807b4fad8c8d46fb64`,
`run-c5-run2.out` `4ce737e3e761b8b1b4d14d1a1cd07c312b9c94128df3d5b088a0a2fa3bf185bd`;
remote pins in `remote-run2.sha256`.
`repeat.txt` verdict: `REPEAT DETERMINISM PASS`.

### Stock-vs-ours differential basis

The stock vendor module `artifacts/mali_kbase_mt6878_r44.ko` **cannot be loaded in
the QEMU guest**: its vermagic is `6.1.145-android14-11-g36f2cb2dec9e` (not the
target `…-g9b69cc399ae1-ab14819715`), it declares `depends=zsmalloc,aee_aed,mtk_gpufreq_wrapper,ged,mtk_gpu_hal,tinysys-scmi,mrdump,emi,mtk_sec_heap,tmem_ffa,irq-dbg`
(11 MTK vendor modules absent from the guest); it has 476 undefined symbols and no
MTK vendor stack is present. Therefore P5 uses:

1. the attempt-9 on-device stock-vs-ours differential oracle captures
   (`gpuprops`/ioctl normalized traces byte-identical, P3 table), and
2. the DDK r44p1 source anchors (P4) plus the stock module ELF facts above.

No divergence is claimed to be waived; the qualification is explicit: the emulator
differential is against captured hardware oracles and DDK contract, not a co-loaded
stock driver inside QEMU.

## P6 — DMA containment proof

Static-oracle writes: **0** in every MMIO trace (C2 27, C3 801, C4 170,393, C5
170,776, C5 run2 170,776, C5 C3 regress 801, C5 C4 regress 170,393 lines scanned;
static offsets are the 27 read-only registers listed in P3).

| Trace | Allow adds | DMA (all inside allow-listed frames) | Stray rejects | Canary guards | Injected faults |
|---|---:|---:|---|---|---|
| C3 | 17 ok | 9 ok + 1 expected `invalid_arg` cross-page (negative test) | 1 `stray_write` blocked (`guard_frame`) | ok(1) / corrupt `0x5a` / ok(1), `inject canary_corrupt` | 19 exact negative-path faults (18 `irq=false`, 1 `irq=true`) |
| C4 | 15 ok | 7,338 ok (7,330 W + 8 R) | 0 | 2 checks ok, 7 guards | 3 exact: translation write `0x4000000 fs=0x103c0`; translation read `0x403000 fs=0x102c0`; guard write `0x410000 fs=0x103c0` |
| C5 | 15 ok | 7,338 ok (7,330 W + 8 R) | 0 | 3 checks ok, 7 guards | 3 exact (same) |
| C5 run2 | 15 ok | 7,338 ok | 0 | 3 checks ok, 7 guards | 3 exact (same) |
| C5 C3 regress | 17 ok | 9 ok + 1 expected `invalid_arg` | 1 blocked | ok/corrupt/ok, 1 guard | 19 exact (same as C3) |
| C5 C4 regress | 15 ok | 7,338 ok | 0 | 2 checks ok, 7 guards | 3 exact (same as C4) |

C5-specific probes: 20 control entries (`c5_ctrl`) and 22 CSG entries (`c5_csg`)
parsed; `inject_fault` and `inject_fatal` control commands both acknowledged `ok`;
C5 trace audit `ALL TRACE ASSERTIONS PASS`.

## D19 gate record (emulator execution)

- C0–C5 DONE (frozen evidence under `build/phase3/emulation/evidence/tmp/opencode/optionc/c2..c5/`).
- **C6 DONE, PASS** (this report): P1–P6 all pass; repeat run determinism passes;
  generated DDK register map covers 100 % of touched addresses; static values match
  the hardware oracle byte-for-byte; containment is proven with 0 stray writes and
  exact injected-fault expectations.
- **D19 Option C is satisfied for emulator execution of M3.2 and M3.3.**
- Primary phone remains excluded: no DMA-active code was added to device-side
  `kbase_ng`; no phone access or mutation occurred in C0–C6. Any real-hardware DMA
  run requires a fresh explicit operator GO (D11) and, per operator, a second test
  unit — not the primary iQOO.

## Evidence inventory (`build/phase3/emulation/evidence/tmp/opencode/optionc/c6/`)

- `audit.txt` 8,238 B `b99e4a454347a9ef12ccdbbf5f2903191e5f4b0cad2975a2708a5510a74e22cc`
  (`C6 AUDIT: ALL P1-P6 ASSERTIONS PASS`)
- `coverage.txt` 3,422 B `0f4c297bf3a373a13b06a09237296d1bff9a813fdb58d8375900a45443829e6b`
- `repeat.txt` 529 B `9fbc5e60cb2157566844e3976ffed6891b21c01202be509ec34b6bdbb1fd6089`
- `c6-regmap.json` 9,429 B `80a2aedd2f0efa18ae71444fbfba69e11cabbc5c209e0f04fdb297a807e0d236`
- `remote-run2.sha256` 877 B `8de74a868ba3c75b73f16265f548f604733eeb7c0882fb603f8ab7d0cc55b2e9`
- `c5-run2-boot.log` 97,309 B `fea959b7123e675c374687c4a5461802176507efa1f7d9807b4fad8c8d46fb64`
- `c5-run2-mali-trace.jsonl.gz` `1,744,802 B` (raw `bfb5deaf65b8ffd5a7de476e11097f3d8ad1b469e60413a7902e350718b110fa`)
- `c5-run2-mali-dma-trace.jsonl.gz` `576,644 B` (raw `2b0b242167c92ca8b4d7c31fb9030edf0db4033a8fedee05cc8f6e3f9cb2de1b`)
- `run-c5-run2.out` 24,209 B `4ce737e3e761b8b1b4d14d1a1cd07c312b9c94128df3d5b088a0a2fa3bf185bd`
- Manifests `c6-src.sha256`, `c6-artifacts.sha256`; bundles `c6-evidence.tar.gz`,
  `c6-repeat.tar.gz`.

Sources in `build/phase3/emulation/c6/`: `gen_regmap.py` `a9be30b3fc5ebf4f4fa852dfff884206e9b6c640e87dba81a8c095eab728a8ac` 9,374 B,
`c6_coverage.py` `0e1fc629258b355ec8a13d3f097005550eeec2e825a9bef9071ad9bab6e6315a` 7,460 B, `c6_repeat.py` `fe62cfd2e68be689254336736caddce0281c64c811020c7359dc8463235e94e2` 5,748 B,
`c6_audit.py` `80b158826937758e24ce805c2018c093543878b4e76d97533a11df1e6dd7102d` 24,317 B; frozen C5 model `27c7bafe…`, test `583bfcf4…`.

## Reproduction

```
python3 build/phase3/emulation/c6/gen_regmap.py -o build/phase3/emulation/out/c6-regmap.json
python3 build/phase3/emulation/c6/c6_coverage.py --regmap build/phase3/emulation/out/c6-regmap.json
python3 build/phase3/emulation/c6/c6_repeat.py
python3 build/phase3/emulation/c6/c6_audit.py
```

Evidence is read in place from `build/phase3/emulation/evidence/tmp/opencode`
(override with `KBASE_EVIDENCE`). All four exit 0 on the frozen evidence. Audit
inputs were read from the frozen artifacts only; the only live interaction in C6
was the second C5 guest run on the operator VM (same pinned QEMU binary,
`c5_test.ko`, initramfs and target `Image`).
