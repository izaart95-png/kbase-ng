# Kbase-NG zero-risk framework

Host-only simulation and static verification for the Kbase-NG replacement driver
(Mali-G615 MC2 r1p3 on MT6878, kbase r44p1-01eac0 / UK 1.21).

**Zero device access.** Nothing in this directory opens `/dev/mali*`, maps device
memory, loads modules, runs `adb`, or touches GPU hardware. It is pure Python 3.12
standard library and is safe to run on the phone's proot host or in GitHub Actions.

## Why it exists

The target GPU has no system IOMMU on its DMA path (`13000000.mali` is in no
IOMMU group; `mtk_iommu` covers display/camera/video/APU/VCP/CCU only). Any real
GPU/DMA mistake can therefore reach arbitrary physical memory. The framework
proves every deterministic piece before silicon:

| Module | Role |
|---|---|
| `kbase_ng_sim/firmware.py` | Strict r44p1 CSF firmware image parser (mirrors `mali_kbase_csf_firmware.c` checks) |
| `kbase_ng_sim/mmu.py` | AArch64 ATE/PTE encode/decode, 4-level page-table model, physical-frame arena with allow-list + canaries |
| `kbase_ng_sim/platform.py` | Mock MMIO register space, deterministic clock, event queue, page pool, power state |
| `kbase_ng_sim/csf.py` | Behavioral model of the stock MCU boot / GLB interface sequence with fault injection |
| `kbase_ng_sim/orchestrator.py` | D19 single-device freeze / DMSW / reboot-only orchestration state machine |
| `kbase_ng_sim/safety.py` | Static gates: forbidden DMA/MMU/MCU/doorbell/IRQ primitives in M3.1 C source, import allow-list, repo hygiene/secret scan |

`platform.py` and `csf.py` are behavioral models: they cannot validate Mali-G615
silicon, MCU-internal firmware, bus fabric behavior, or timing. D19 is satisfied for
**emulator execution only** (Option C QEMU bench, C6 parity audit PASS); real-hardware
DMA on the primary phone remains excluded and needs a fresh explicit operator GO plus a
second test unit.

## Run

```bash
bash framework/run_tests.sh
# or a single module:
PYTHONPATH=framework python3 -m unittest discover -s framework/tests -p 'test_firmware.py' -v
```

Firmware validator CLI against the pulled artifact:

```bash
python3 framework/tools/fw_parse_check.py \
  --image artifacts/mali_csffw.bin \
  --golden framework/tests/golden/firmware_golden.json
```

The real `mali_csffw.bin` (ARM firmware, proprietary) is not committed to GitHub;
the golden JSON holds its parsed summary + per-entry SHA-256 values, and CI runs
synthetic-image tests plus the golden-shape checks. Local runs exercise the real
artifact when present.

## Directory layout

```
framework/
  kbase_ng_sim/        # pure-Python host models
  tools/fw_parse_check.py
  tests/
    golden/firmware_golden.json
    test_*.py
  run_tests.sh         # local + CI runner
```

## Safety rules baked into the models

- Every ATE/PTE write must point inside an explicit allow-list; violations raise
  before an entry is written.
- Firmware parsing is fail-closed: truncated entries, unaligned sizes, invalid
  ranges/flags, bad core-dump version, missing shared interface all raise stock
  errno equivalents.
- CSF boot model refuses to enable the MCU without parsed firmware, mapped shared
  interface, loaded MMU tables, and platform power; every abort path powers off.
- D19 orchestrator: gate/backup/rehearsal/quiesce must all pass before any DMA
  substep; DMSW is armed before the first freeze; every persistent filesystem in
  the freeze list is frozen; never thaw; any failure at/after freeze results in a
  reboot-only rollback and no further steps.
- Static gate: M3.1 C source must not reference `request_firmware`, DMA APIs,
  IOMMU, MMU/ATE, MCU/master enables, doorbells, or `request_irq`/
  `request_threaded_irq`/`enable_irq` (record-only `platform_get_irq_byname` is
  allowed), enforced in tests and CI.
