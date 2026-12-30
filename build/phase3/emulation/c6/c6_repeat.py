#!/usr/bin/env python3
"""
c6_repeat.py - C6 repeat-run determinism check.

Compares the frozen C5 guest run with the C5 second guest run on the same
QEMU binary, c5_test.ko, initramfs and target kernel Image:

  MMIO trace : drop timestamps; guest physical addresses (0x4xxxxxxx) are
               renumbered in first-appearance order (KASLR/allocator noise is
               the only expected difference between boots).
  DMA trace  : drop seq/timestamps; same PA renumbering (covers pa/entry/...).
  boot lines : C5-TEST:/C5-BOOT: lines only; strip kernel log prefix; renumber
               0x4xxxxxxx guest PAs and 0xffffxxxxxxxx kernel VAs (module load
               address).

Exit 0 only when all three streams are identical after normalization.
"""
import gzip
import json
import os
import re
import sys

C5DIR = '/tmp/opencode/optionc/c5'
PA_RE = re.compile(r'0x4[0-9a-f]{7}')
KVA_RE = re.compile(r'0xffff[0-9a-f]{12}')
LOG_RE = re.compile(r'^\[[^\]]*\]\s*(?:\[\s*T\d+\]\s*)?')


def sha256(path):
    import hashlib
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def norm_value(v, pamap):
    if not isinstance(v, str):
        return v

    def sub(m):
        x = m.group(0)
        if x not in pamap:
            pamap[x] = 'PA%d' % len(pamap)
        return pamap[x]
    return PA_RE.sub(sub, v)


def stream_cmp(label, path1, path2, kind):
    """kind: 'mmio' | 'dma'"""
    op1 = gzip.open if path1.endswith('.gz') else open
    op2 = gzip.open if path2.endswith('.gz') else open
    pa1, pa2 = {}, {}
    n1 = n2 = 0
    diffs = 0
    first = None
    with op1(path1, 'rt') as f1, op2(path2, 'rt') as f2:
        while True:
            l1 = f1.readline()
            l2 = f2.readline()
            if not l1 and not l2:
                break
            if not l1 or not l2:
                diffs += 1
                if first is None:
                    first = (n1, 'length mismatch')
                break
            j1 = json.loads(l1)
            j2 = json.loads(l2)
            n1 += 1
            n2 += 1
            if kind == 'mmio':
                for d in ('t',):
                    j1.pop(d, None)
                    j2.pop(d, None)
                # off must match exactly; values may carry guest PAs
                for k in list(j1.keys()):
                    if k == 'val':
                        j1[k] = norm_value(j1[k], pa1)
                        j2[k] = norm_value(j2[k], pa2)
            else:
                for d in ('t', 'seq'):
                    j1.pop(d, None)
                    j2.pop(d, None)
                j1 = {k: norm_value(v, pa1) for k, v in j1.items()}
                j2 = {k: norm_value(v, pa2) for k, v in j2.items()}
            if j1 != j2:
                diffs += 1
                if first is None:
                    first = (n1 - 1, json.dumps(j1, sort_keys=True)[:160] + ' || ' +
                             json.dumps(j2, sort_keys=True)[:160])
            # keep scanning for total diff count only up to a bound
            if diffs > 100 and first is not None:
                # finish lengths only
                pass
    print('%s: lines=%d/%d identical=%s pa_tokens=%d/%d sha1=%s sha2=%s' % (
        label, n1, n2, diffs == 0, len(pa1), len(pa2),
        sha256(path1), sha256(path2)))
    if first is not None:
        print('  first_diff %s' % (first,))
    return diffs == 0


def norm_boot_lines(path):
    out = []
    pa = {}
    kva = {}
    with open(path, 'r', errors='replace') as f:
        for line in f:
            if 'C5-TEST:' not in line and 'C5-BOOT:' not in line:
                continue
            line = LOG_RE.sub('', line.rstrip('\n'))

            def sub_pa(m):
                x = m.group(0)
                if x not in pa:
                    pa[x] = 'PA%d' % len(pa)
                return pa[x]

            def sub_kva(m):
                x = m.group(0)
                if x not in kva:
                    kva[x] = 'KVA%d' % len(kva)
                return kva[x]

            line = PA_RE.sub(sub_pa, line)
            line = KVA_RE.sub(sub_kva, line)
            out.append(line)
    return out


def boot_cmp(path1, path2):
    a = norm_boot_lines(path1)
    b = norm_boot_lines(path2)
    diffs = 0
    first = None
    for i in range(max(len(a), len(b))):
        x = a[i] if i < len(a) else None
        y = b[i] if i < len(b) else None
        if x != y:
            diffs += 1
            if first is None:
                first = (i, x, y)
    print('boot: lines=%d/%d identical=%s' % (len(a), len(b), diffs == 0))
    if first is not None:
        print('  first_diff %s' % (first,))
    return diffs == 0


def main():
    ok = True
    print('== C6 repeat-run determinism (C5 run 1 vs C5 run 2) ==')
    ok &= stream_cmp('REPEAT MMIO', os.path.join(C5DIR, 'c5-mali-trace.jsonl.gz'),
                     os.path.join(C5DIR, 'c5-run2-mali-trace.jsonl'), 'mmio')
    ok &= stream_cmp('REPEAT DMA', os.path.join(C5DIR, 'c5-mali-dma-trace.jsonl.gz'),
                     os.path.join(C5DIR, 'c5-run2-mali-dma-trace.jsonl'), 'dma')
    ok &= boot_cmp(os.path.join(C5DIR, 'c5-boot.log'),
                   os.path.join(C5DIR, 'c5-run2-boot.log'))
    if ok:
        print('REPEAT DETERMINISM PASS')
        return 0
    print('REPEAT DETERMINISM FAIL')
    return 1


if __name__ == '__main__':
    sys.exit(main())
