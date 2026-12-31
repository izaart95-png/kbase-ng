<!-- README.md — Kbase-NG Option C C5: CSF CSG/CS scheduling, doorbell/IRQ/idle handshake, fault injection, teardown -->
# C5 — QEMU `mali-mt6878` CSF CSG/CS shared interface, empty-queue submit, teardown (source bundle)

Target: QEMU 8.2.2 aarch64-softmmu on the operator VM; device `mali-mt6878`
at MMIO `0x13000000+0x480000`, 5 level IRQ outputs on GIC GPIO 176..180.
All C5 execution is emulator-only; zero device-side DMA-active code and zero
phone access/mutation.

## Files

| File | sha256 | Notes |
|---|---|---|
| `mali_mt6878.h` | `93f11209b9052ff315608f2dbea79f83e041ac48ab4d7b71b44b48b17b45fc4f` | `TYPE_MALI_MT6878` + `OBJECT_DECLARE_SIMPLE_TYPE` (unchanged from C4) |
| `mali_mt6878.c` | `27c7bafede3dea86a004041c7727d24b3f7d7dced72ed127c4b059d78eb0c98f` | C5 device model: C3 MMU/DMA/containment + C4 MCU/GLB/doorbell/paired power + C5 CSG/CS scheduler (113,102 B) |
| `virt-mali.patch` | `f47191f69eec587a2d494b66debb0e1c487a082241de6f972f022c0019c6f4a3` | `hw/arm/virt.c`: device creation, MMIO, GIC IRQs, DT node, trace env wiring (unchanged from C4) |
| `meson-mali.patch` | `d3c1f1446d59eb06fd114804afd0b1be3db3bd7058754ed135cb43c9803ba656` | `hw/misc/meson.build: system_ss.add(files('mali_mt6878.c'))` (unchanged) |
| `c5_test.c` | `583bfcf4c6eeec0904fb8ea8c1efa0cbfe1e9e4516ddc21e7f4b53af8924a9b7` | Guest C5 test driver (165,094 B, 648 checks) |
| `c5_test.mod.c` | `db3f902fd30c9977ad8ac2f61d6c8dfd95c508875b867c37bcb0a485913a70e8` | Kernel module metadata and `__versions` CRCs for all imports |
| `c5_test.lds` | `7235a352184fed50732b22f06fddee3de050ae3cfe1eff9e35588fccb153df3f` | Module linker script |
| `c5_fw_blob.S` | `27c146c75cbe15a25bdeabfec5ba27a5593615626aee4f22c3d8aaa8bb989e07` | `.incbin artifacts/mali_csffw.bin` + `_end` label |
| `build_c5_test.sh` | `d20e834e92cfe943fe54fd6c8e4dc73c68f51452dc1e0d6c716eee6fd70ff2c6` | Pinned clang-17 module build recipe (0 warnings) |
| `init` | `8cd3902595c3503f1977c9180d60fdc9429797e92127d169a9aa1a507d706bf7` | Initramfs `/init`: insmod c5_test, dump C5-TEST lines, rmmod, poweroff |
| `run-c5.sh` | `5b5f454952f106b81b0854a9ca0509a31e15d11dd04d28f30dcdfed01f5651e7` | VM runner: exact target `Image` + C5 initramfs, sets `MALI_TRACE_FILE`/`MALI_DMA_TRACE_FILE` |

Firmware input: `artifacts/mali_csffw.bin` 290,816 B
`4e41030636f730feef28e0dc00c98b9846beb5f98f0dc5836b616509f3d7d46c`.

## Build outputs (VM)

- `c5_test.ko` 681,264 B
  `283a0a55091a12538e451484c5212a533b5e0ffc3a2c987c3cab54f84840541f`;
  vermagic matches `kbase_ng.ko` (`6.1.145-android14-11-g9b69cc399ae1-ab14819715 SMP
  preempt mod_unload modversions aarch64`); 23 undefined imports are exactly the
  23 `__versions` entries.
- Initramfs `build/phase3/emulation/evidence/bench/initramfs-c5.cpio.gz` 1,137,119 B
  `be8b21d5e5ee3fba2b87ec27710811350a5e5aaad73decc93a90c57cd7ad9627`.
- QEMU binary `build/phase3/emulation/evidence/bench/qemu-system-aarch64` 103,660,680 B
  `37e0057fdfdda2722508d9d5ae2de555e773954950f31616806d1d5a7b0e243e`,
  built with `build/phase3/emulation/c5/mali_mt6878.c` 113,102 B
  `27c7bafe...` (`[3/3] Linking target qemu-system-aarch64`).

## C5 model additions (emulator-only control block at offset `0x440000`)

C5 control offsets append-only after C4 (`0xAC`..`0xF8`), version unchanged
(`0x00030001`), CAPS `0x3F`:

- `0xAC` CAPS, `0xB0` FAULT_MASK (valid `0x7F`), `0xB4` GROUP_SELECT,
  `0xB8` STREAM_SELECT, `0xBC` CMD, `0xC0` STATUS, `0xC4` SLOT_ACK_COUNT,
  `0xC8` CSG_START_COUNT, `0xCC` CSG_TERM_COUNT, `0xD0` CS_START_COUNT,
  `0xD4` CS_STOP_COUNT, `0xD8` CS_DOORBELL_COUNT, `0xDC` SYNC_EVENT_COUNT,
  `0xE0` IDLE_EVENT_COUNT, `0xE4` PROGRESS_EVENT_COUNT, `0xE8`
  FAULT_INJECT_COUNT, `0xEC` FATAL_INJECT_COUNT, `0xF0` LAST_FAULT_STREAM,
  `0xF4` LAST_FAULT_CODE, `0xF8` GROUP_STATE.
- CMD bits: `1<<0` TRIGGER_SYNC, `1<<1` TRIGGER_IDLE, `1<<2`
  TRIGGER_PROGRESS, `1<<3` INJECT_FAULT, `1<<4` INJECT_FATAL, `1<<5`
  CLEAR_STATS, `1<<6` RESET_STATE, `1<<7` ENABLE, `1<<8` DISABLE (valid
  mask `0x1FF`); status `0` OK, `1` NOT_BOOTED, `2` INVALID_GROUP, `3`
  INVALID_STREAM, `4` GROUP_NOT_RUNNING, `5` STREAM_NOT_RUNNING, `6` DESC,
  `7` INVALID_ARG, `8` CMD_UNKNOWN.
- FAULT_MASK bits: `1<<0` CSG_NO_ACK, `1<<1` CS_NO_ACK, `1<<2` NO_IDLE,
  `1<<3` DOORBELL_DROP, `1<<4` CSG_WRONG_ACK, `1<<5` CS_WRONG_ACK, `1<<6`
  NO_SYNC.
- Shared interface (VA `0x04000000..0x0400c000`, 12 pages): header page 0
  (VERSION, FEATURES, INPUT_VA `0x04002000`, OUTPUT_VA `0x04006000`,
  GROUP_NUM 8, STRIDE `0xa0`, PRFCNT_SIZE 0, INSTR_FEATURES `0x71`);
  group descriptors page 1 at `0x04001000 + g*0xa0` (features, input_va,
  output_va, suspend_size, protm_suspend_size, stream_num, stream_stride
  `0xc`, stream descriptors at `+0x40 + i*0xc` with features/in_va/out_va).
  Group 0: in `0x04003000` out `0x04007000`; group 1: `0x04003080` /
  `0x04007040`; stream 0/1 of group 0: in `0x04003400`/`0x04003480`, out
  `0x04007200`/`0x04007300`; group 1: `0x04003800`/`0x04003880`,
  `0x04007a00`/`0x04007b00`.
- Doorbell path (when `c5_enabled`, set by CMD ENABLE): increments
  `DOORBELL_COUNT`; `GLB_REQ != GLB_ACK` writes `GLB_ACK`, increments
  `GLOBAL_ACK_COUNT` and raises JOB `GLOBAL_IF`; reads `GLB_DB_REQ/ACK`,
  writes `GLB_DB_ACK = db_req`, adds popcount(pending) to
  `SLOT_ACK_COUNT`, and processes each group whose slot bit is pending,
  started, or requested. Canary checks run before/after.
- Group processing (`mali_c5_process_group`): CSG input/output registers
  `REQ 0x00, ACK_IRQ_MASK 0x04, DB_REQ 0x08, IRQ_ACK 0x0C, EP_REQ 0x34` /
  `ACK 0x00, DB_ACK 0x08, IRQ_REQ 0x0C, STATUS_EP_CURRENT 0x10,
  STATUS_EP_REQ 0x14, STATUS_STATE 0x18, RESOURCE_DEP 0x1C`. State
  handshake TERMINATE=0/START=1/SUSPEND=2/RESUME=3; EP_CFG bit4 and
  STATUS_UPDATE bit5 copy to CSG_ACK; IDLE bit29 and PROGRESS_TIMER bit31
  are firmware-raised in CSG_REQ; SYNC_UPDATE bit28 via CMD TRIGGER_SYNC.
  Group start writes `EP_REQ`, `EP_CURRENT=0`, `RESOURCE_DEP=0`,
  `STATUS_STATE=0`; terminate clears started stream ACKs/ACTIVE and counts
  each stopped stream; stream doorbells (`pending = db_req ^ db_ack`) process
  CS requests and echo `DB_ACK = db_req & stream_mask`.
- Stream processing (`mali_c5_process_stream`): CS input/output `REQ 0x00,
  CONFIG 0x04, ACK_IRQ_MASK 0x0C, BASE_LO 0x10, SIZE 0x18,
  USER_INPUT_LO 0x30, USER_OUTPUT_LO 0x38` / `ACK 0x00, CMD_PTR_LO 0x40,
  WAIT 0x48, REQ_RESOURCE 0x4C, SCOREBOARDS 0x5C, FAULT 0x80, FATAL 0x84,
  FAULT_INFO_LO 0x88, FATAL_INFO_LO 0x90`; user input `INSERT_LO 0x00,
  EXTRACT_INIT_LO 0x08`; user output `EXTRACT_LO 0x00, ACTIVE 0x08`.
  START writes CS_ACK state=1 and `ACTIVE=1`; STOP writes state=0 and
  `ACTIVE=0`; stream counts once per state transition. Empty-queue
  evaluation requires `insert == extract` and `CS_REQ` IDLE_EMPTY bit10; a
  started group whose started streams are all empty raises IDLE (CSG_REQ
  bit29, `STATUS_STATE=1`, JOB slot IRQ) once, and does not re-raise on
  repeated doorbells until the idle condition changes or the host clears it
  via a stop/status update.
- IRQ raise: toggles requested slot bits in `CSG_IRQ_REQ` that are not
  currently pending (`irq ^ ack`), so host ack (`CSG_IRQ_ACK = IRQ_REQ`)
  clears pending and allows a later toggle. JOB raw gets slot bit `1<<g`.
- Fault/fatal injection writes `CS_FAULT`/`CS_FATAL`, `*_INFO_LO/HI`, sets
  `CS_ACK` bit31 (fault) or bit30 (fatal), raises the stream IRQ and JOB
  slot IRQ, records last stream/code and counters.
- CMD triggers require power+boot; validate group `< group_num` and group
  started; sync/progress/idle set CSG_REQ bit28/31/29 and JOB IRQ; fault mask
  bits suppress sync/idle; INJECT_* validate stream `< stream_num` and
  stream started.
- Power OFF and CMD DISABLE call `mali_c5_reset_runtime` (clears
  `c5_enabled`, selectors, started/idle masks, cached ACKs, last group
  state) while preserving C5 counters; CMD CLEAR_STATS zeroes counters;
  CMD RESET_STATE/device reset runs `mali_c5_full_reset`.
- C4 path remains unchanged while `c5_enabled=false`: the five C4 doorbell
  tests still see `GLB_DB_ACK==1` and the C4 counter/fault/containment
  invariants.

## Guest test driver (`c5_test.c`, emulator-only)

- Carries the full C4 driver (350 checks) unchanged in semantics, then C5
  sections A..K and final totals (298 checks):
  - A: C5 control defaults/readback, unknown CMD bits, not-booted triggers,
    fault-mask masking.
  - B: paired power cycle + AS0 active + MCU boot + CMD ENABLE; shared
    interface zeroed (header/descriptor pages preserved).
  - B2: invalid group 8/10, group-not-running sync/inject, not-booted.
  - C: group 0 CSG_NO_ACK injection then clean start; EP_REQ/EP_CURRENT/
    RESOURCE_DEP/STATUS_STATE checks; EP_CFG+STATUS_UPDATE handshake.
  - D: group 1 CSG_WRONG_ACK (ack=2, no start/IRQ), clean start, terminate.
  - E: stream 0 CS_NO_ACK, CS_WRONG_ACK, clean start + idle IRQ/status/
    CSG_REQ idle bit, host IRQ ack, CSG_REQ idle clear, no re-trigger on
    repeated slot doorbell.
  - F: CMD TRIGGER_SYNC/PROGRESS/IDLE + NO_SYNC/NO_IDLE suppression.
  - G: INJECT_FAULT/INJECT_FATAL (CS_ACK bit31/bit30, info regs, JOB IRQ),
    invalid stream and stream-not-running rejections.
  - H: stream stop, NO_IDLE start suppression, then clean idle after mask
    clear.
  - I: terminate group 0 while stream 0 runs; started stream auto-stopped;
    trigger after terminate rejected.
  - J: MCU disable + paired power off resets runtime selectors/state while
    preserving counters.
  - K: clean empty-queue cycle after re-power/boot: group start, stream
    start (idle), stream stop, group terminate; delta counters; MCU
    disable; paired power off; final invariants (slot_ack 19, csg_start 3,
    csg_term 3, cs_start 3, cs_stop 3, cs_db 8, sync 1, idle 4, progress 1,
    fault_inject 1, fatal_inject 1, power 15/15, boot 13, boot_event 11,
    doorbell 24, global_ack 2, faults 3, dma_reject 0, allow 15, guards 7,
    shared page 1 FNV `ff7bf81a038f75cd`, shared GLB header unchanged).
- Total: 648 checks (350 C4 + 298 C5), 648 unique PASS names.

## Verification (2026-12-30, VM; zero phone access/mutation)

- Build: 0 compiler warnings; `c5_test.ko` 681,264 B `283a0a55...`.
- Boot run: exact target `Image`; `C5-TEST: RESULT PASS tests=648
  failures=0`, insmod OK, rmmod OK, clean poweroff; 648 unique PASS names,
  1,296 PASS occurrences, 0 FAIL, no lockup/watchdog/oops. Boot log 97,309 B
  `65976e3daeb4a947e013ef257a98debf5be9bc0e884fb86394863f31c1b6162f`.
- MMIO trace (gzip) 1,744,799 B
  `b9c3b605fcf1cca2cd76858463048e7be277cb9391247428f8658fdcb257ff4f`:
  170,776 entries = 9,035 R + 161,741 W, 98 unique names, 170,776/170,776
  `known=true`, no sequence gaps, `power` ends at 0.
- DMA trace (gzip) 576,928 B
  `a084e0c809a307a8ad16ccd5867c35dc0aa9543826e03b0db067287ac03a1836`:
  39,635 entries — allow 15, as_cmd 15, control 4, walk 32,100 (8,025 per
  level), dma 7,338, power 30 (15 on / 15 off, all ok, final 15/15),
  glb_populate 12 (11 ok + 1 fault), mcu 30, doorbell 24, fault 3,
  canary_check 3 ok (7 guards), reject 0, c5_ctrl 20, c5_csg 22, c5_cs 8,
  c5_cs_db 8, c5_idle 3.
- Doorbell results in order: first five C4 results `ok`, `ok`,
  `no_ack_injected`, `doorbell_disabled`, `ok`; then 19 `ok_c5` rings with
  pending slot bits: 4x group0, 3x group1, 4x group0, 3x group0, 1x group0,
  4x group0 (19 total).
- C5 event evidence: CSG start ok 3, halt ok 3, no-ack 1, wrong-ack 1,
  14 state/update completions; CS start ok 3, stop ok 2, terminate 1,
  no-ack 1, wrong-ack 1; CS doorbells 8; auto-idle 3; CMD counters
  (unknown 2, not-booted 2, enable 2, invalid_group 2, group_not_running 3,
  sync ok 1/suppressed 1, progress ok 1, idle ok 1/suppressed 1,
  inject_fault ok 1, inject_fatal ok 1, invalid_stream 1,
  stream_not_running 1).
- Faults exactly 3 (same C4 containment faults): neg4 translation write
  `va=0x4000000` `fs=0x103c0`; neg9 translation read `va=0x403000`
  `fs=0x102c0`; neg9 guard write `va=0x410000` `fs=0x103c0`.
- Audit script output `audit.txt`: `ALL TRACE ASSERTIONS PASS`.
- C4 regression on the same QEMU binary: `C4-TEST: RESULT PASS tests=350
  failures=0`, rmmod OK, done; boot log 61,997 B `6aa57327...`.
- C3 regression: `C3-TEST: RESULT PASS tests=94 failures=0`, rmmod OK,
  done; boot log 28,868 B `c1538636...`; MMIO trace 801 entries
  `024b8546...`; DMA trace 23,713 B `ca0d14d6...`.
- C2 regression: probe `JOB=18 MMU=19 GPU=20 EVENT=21 PWR=22`, `ngbrd:
  final stage=31 name=probe_done detail=0x0 result=0`, `query_rc=0`,
  gpuprops 723 B raw `1332a7b6...` normalized `93c718a0...` = phone oracle,
  rmmod OK/shim OK; boot log 31,873 B `cf438ebf...`; MMIO trace 27 reads /
  0 writes `1b7f1b32...`.
- Evidence under `build/phase3/emulation/evidence/tmp/opencode/optionc/c5/` (`c5-evidence.tar.gz`,
  `c5-regression.tar.gz`, manifests `c5-src.sha256`, `c5-artifacts.sha256`,
  `c5-remote.sha256`).

C6 parity audit PASSED 2026-12-30 (emulator execution only; primary phone
excluded); M3.2/M3.3 remain emulator-only; the primary phone receives no
DMA-active code and no device mutation was performed for C5.
