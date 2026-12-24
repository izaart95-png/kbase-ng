# Kbase-NG

Clean-room replacement for the stock Mali kbase kernel driver (`mali_kbase_mt6878_r44.ko`)
on vivo iQOO I2404i (MediaTek MT6878, Mali-G615 MC2 r1p3, GPU ID `0xB8A3`), targeting
kbase r44p1 ABI parity. Vendor substrate modules, GPU userspace DDK, and boot chain stay
untouched; only kbase is replaced.

## Current stage: Phase 3 M3.1 — host-only implementation and static gates

The phone is a single locked-bootloader device with irreplaceable data and the Mali GPU has
no system IOMMU. All current work is therefore **host-only**: pure Python simulation, static
gates, build verification, and GitHub Actions CI. No GPU MMIO, DMA, firmware load, or device
mutation runs on the phone until the DMA safety gate (D18/D19) is satisfied and the operator
approves each device action.

M3.1 (non-DMA kbase core + query ioctls) is implemented in `build/phase3/kbase_ng.c`,
built and verified on the host (`build/phase3/build_ng.sh`), and statically checked in CI.
It has not been run on the device yet; the device drill remains gated on explicit operator
permission (D11) and is independent of the pending DMA gate (D19).

Read `soul.md` for the binding order: device persistence > permission/gate > host-first
proof > evidence > mission. Detailed design records, reverse-engineering notes, device logs,
and ABI specs are kept in the operator's local workspace, not in this public repository.

## Host-only zero-risk framework (`framework/`)

| Module | Role |
|---|---|
| `kbase_ng_sim/firmware.py` | Strict r44p1 CSF firmware image parser/validator (golden against real `mali_csffw.bin`) |
| `kbase_ng_sim/mmu.py` | AArch64 ATE/PTE encode/decode, 4-level page-table model, physical-frame allow-list + canaries |
| `kbase_ng_sim/platform.py` | Mock MMIO register space, deterministic clock, event queue, page pool, power state |
| `kbase_ng_sim/csf.py` | Behavioral model of stock MCU boot / GLB interface sequence with fault injection |
| `kbase_ng_sim/orchestrator.py` | D19 single-device freeze / DMSW / reboot-only state machine |
| `kbase_ng_sim/safety.py` | Static gates: forbidden DMA/MMU/MCU/doorbell/IRQ primitives, import allow-list, repo hygiene |

```bash
bash framework/run_tests.sh
python3 tools/ci_checks.py --module build/phase2/out/kbase_ng_stub.ko
```

The framework cannot validate Mali-G615 silicon, MCU-internal firmware, bus fabric, or
timing; it proves deterministic logic before any silicon contact. Real DMA remains gated.

## Public repository scope

This repository is published as a curated public subset:

- `framework/` — host-only simulation and static verification (see `framework/README.md`).
- `build/phase2/` — accepted driver-handover stub source (`kbase_ng_stub.c`) + pinned build
  recipe and metadata (no prebuilt `.ko`).
- `build/phase3/` — M3.1 non-DMA core/query driver source (`kbase_ng.c`), metadata and
  pinned build recipe (no prebuilt `.ko`; device-untested host build only).
- `tools/gh_sync.py`, `tools/ci_checks.py` — REST sync helper and CI static gates.
- `ci/` — pinned GPL kernel headers archive for the CI cross-build.
- `.github/workflows/ci.yml` — GitHub Actions: framework tests + aarch64 kernel module builds
  for the Phase 2 stub and Phase 3 M3.1 module (cross-compiled with clang-17; no device job,
  no secrets in CI).
- `README.md`, `soul.md`, `.gitignore`.

Device identifiers, logs, reverse-engineering dumps, symbol tables, and specs stay local and
are never pushed. `tools/gh_sync.py` enforces a strict public allowlist plus secret and
confidential-identifier scans before upload.

## Phase roadmap

1. Phase 0–2: recon, symbol/ABI maps, stub load/unbind/rebind handover gate — complete.
2. Phase 3: firmware/MMU/PM/core bring-up, staged M3.0 host proof, M3.1 non-DMA core,
   M3.2/M3.3 DMA-gated boot and CSG queue.
3. Phase 4: UAPI core against stock userspace — first rendered frame.
4. Phase 5: full functional, pixel, security, and benchmark parity.
5. Phase 6: optimization and multi-device support, measured only after parity.
