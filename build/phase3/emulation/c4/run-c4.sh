#!/bin/bash
# run-c4.sh - boot the QEMU Option C C4 bench (mali-mt6878 MCU/GLB/doorbell)
# Run on the x86_64 VM. Outputs: boot log, MMIO trace, DMA trace.
set -euo pipefail
SEED=${SEED:-/opt/kbase-ng/seed/tmp/opencode}
QEMU=${QEMU:-/opt/qemu-8.2.2/build/qemu-system-aarch64}
TRACE=${TRACE:-/tmp/c4-mali-trace.jsonl}
DMATRACE=${DMATRACE:-/tmp/c4-mali-dma-trace.jsonl}
LOG=${LOG:-/tmp/c4-boot.log}
rm -f "$TRACE" "$DMATRACE" "$LOG"
MALI_TRACE_FILE="$TRACE" MALI_DMA_TRACE_FILE="$DMATRACE" \
  timeout 240 "$QEMU" \
  -machine virt -cpu max -m 1024 -smp 2 -nic none -nographic \
  -kernel "$SEED/diag/target/Image" \
  -initrd /opt/kbase-ng/initramfs-c4.cpio.gz \
  -append "console=ttyAMA0 rdinit=/init loglevel=7 panic=-1" \
  > "$LOG" 2>&1 || true
echo "=== C4 key lines ==="
grep -aE "C4-BOOT|C4-TEST:|Unknown symbol|invalid|disagrees" "$LOG" | tail -400 || true
echo "=== trace wc ==="
wc -l "$TRACE" "$DMATRACE" 2>/dev/null || true
echo "=== mmio trace unknown ==="
grep -a '"known":false' "$TRACE" | head -10 || true
echo "=== dma trace kinds ==="
grep -aoE '"kind":"[a-z_]+"' "$DMATRACE" | sort | uniq -c || true
