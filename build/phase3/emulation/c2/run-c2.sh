#!/bin/bash
set -euo pipefail
SEED=/opt/kbase-ng/seed/tmp/opencode
QEMU=${QEMU:-/opt/qemu-8.2.2/build/qemu-system-aarch64}
TRACE=${TRACE:-/tmp/mali-trace.jsonl}
LOG=${LOG:-/tmp/c2-boot.log}
rm -f "$TRACE" "$LOG"
MALI_TRACE_FILE="$TRACE" timeout 180 "$QEMU" \
  -machine virt -cpu max -m 1024 -smp 2 -nic none -nographic \
  -kernel "$SEED/diag/target/Image" \
  -initrd /opt/kbase-ng/initramfs-c2.cpio.gz \
  -append "console=ttyAMA0 rdinit=/init loglevel=7 panic=-1" \
  > "$LOG" 2>&1 || true
echo "=== boot key lines ==="
grep -aE "OPTIONC-BOOT|ngbrd: final|probe_done|query_rc|misc dev|gpuprops|rmmod|Unknown symbol|invalid|irqs JOB=" "$LOG" | tail -60 || true
echo "=== trace wc ==="
wc -l "$TRACE" 2>/dev/null || true
echo "=== trace head ==="
head -12 "$TRACE" 2>/dev/null || true
