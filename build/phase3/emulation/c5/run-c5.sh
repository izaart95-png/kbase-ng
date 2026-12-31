#!/bin/bash
# run-c5.sh - boot the QEMU Option C C5 bench (mali-mt6878 MCU/GLB/doorbell)
# Run on the x86_64 VM. Outputs: boot log, MMIO trace, DMA trace.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$HERE/../../../.." && pwd)"
SEED="${SEED:-$REPO_ROOT/build/phase3/emulation/evidence/tmp/opencode}"
OUT="${OUT_DIR:-$REPO_ROOT/build/phase3/emulation/out/c5}"
QEMU="${QEMU:-$REPO_ROOT/build/phase3/emulation/evidence/bench/qemu-system-aarch64}"
TRACE="${TRACE:-$OUT/c5-mali-trace.jsonl}"
DMATRACE="${DMATRACE:-$OUT/c5-mali-dma-trace.jsonl}"
LOG="${LOG:-$OUT/c5-boot.log}"
mkdir -p "$OUT"
rm -f "$TRACE" "$DMATRACE" "$LOG"
MALI_TRACE_FILE="$TRACE" MALI_DMA_TRACE_FILE="$DMATRACE" \
  timeout 240 "$QEMU" \
  -machine virt -cpu max -m 1024 -smp 2 -nic none -nographic \
  -kernel "$SEED/diag/target/Image" \
  -initrd "$REPO_ROOT/build/phase3/emulation/evidence/bench/initramfs-c5.cpio.gz" \
  -append "console=ttyAMA0 rdinit=/init loglevel=7 panic=-1" \
  > "$LOG" 2>&1 || true
echo "=== C5 key lines ==="
grep -aE "C5-BOOT|C5-TEST:|Unknown symbol|invalid|disagrees" "$LOG" | tail -400 || true
echo "=== trace wc ==="
wc -l "$TRACE" "$DMATRACE" 2>/dev/null || true
echo "=== mmio trace unknown ==="
grep -a '"known":false' "$TRACE" | head -10 || true
echo "=== dma trace kinds ==="
grep -aoE '"kind":"[a-z_]+"' "$DMATRACE" | sort | uniq -c || true
