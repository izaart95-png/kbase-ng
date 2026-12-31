#!/bin/bash
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../../../.." && pwd)"
SEED="${SEED:-$REPO_ROOT/build/phase3/emulation/evidence/tmp/opencode}"
OUT="${OUT_DIR:-$REPO_ROOT/build/phase3/emulation/out/c2}"
QEMU="${QEMU:-$REPO_ROOT/build/phase3/emulation/evidence/bench/qemu-system-aarch64}"
TRACE="${TRACE:-$OUT/c2-mali-trace.jsonl}"
LOG="${LOG:-$OUT/c2-boot.log}"
mkdir -p "$OUT"
rm -f "$TRACE" "$LOG"
MALI_TRACE_FILE="$TRACE" timeout 180 "$QEMU" \
  -machine virt -cpu max -m 1024 -smp 2 -nic none -nographic \
  -kernel "$SEED/diag/target/Image" \
  -initrd "$REPO_ROOT/build/phase3/emulation/evidence/bench/initramfs-c2.cpio.gz" \
  -append "console=ttyAMA0 rdinit=/init loglevel=7 panic=-1" \
  > "$LOG" 2>&1 || true
echo "=== boot key lines ==="
grep -aE "OPTIONC-BOOT|ngbrd: final|probe_done|query_rc|misc dev|gpuprops|rmmod|Unknown symbol|invalid|irqs JOB=" "$LOG" | tail -60 || true
echo "=== trace wc ==="
wc -l "$TRACE" 2>/dev/null || true
echo "=== trace head ==="
head -12 "$TRACE" 2>/dev/null || true
