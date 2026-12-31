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
import argparse
import collections
import contextlib
import gzip
import io
import json
import os
import re
import sys

_REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                     '..', '..', '..', '..'))
_EVIDENCE = os.environ.get(
    'KBASE_EVIDENCE',
    os.path.join(_REPO, 'build/phase3/emulation/evidence/tmp/opencode'))
C5DIR = os.path.join(_EVIDENCE, 'optionc/c5')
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


# ---------------------------------------------------------------- UAPI-4 mode
# Optional mode (`--uapi4 DIR1 DIR2`) for Phase 4 UAPI-4.  The no-argument C5
# path above is intentionally untouched (c6_audit.py P5 compares its stdout
# byte-for-byte with the frozen C6 repeat.txt).  UAPI-4 adds two things the C5
# comparison does not need:
#   - boot marker prefixes UAPI4-TEST:/UAPI4-BOOT: instead of C5-*;
#   - semantic DMA comparison: the blob workload allocates different page
#     roles/VA order per boot, so raw `allow` count and embedded VAs differ.
#     Stable (non walk/allow) events are compared field-by-field after dropping
#     timing/seq and address-bearing fields; blob lengths, kind/action counts,
#     render parameters and stream/job/completion/doorbell counts must match.
UAPI4_BOOT_PREFIXES = ('UAPI4-TEST:', 'UAPI4-BOOT:')
UAPI4_DROP = frozenset(('t', 'seq', 'addr', 'base', 'fbd', 'transtab', 'hex', 'regs'))
UAPI4_RENDER_FIELDS = ('w', 'h', 'rtc', 'ifmt', 'wfmt', 'bfmt', 'stride', 'bytes',
                       'clear', 'red', 'black', 'result')


def uapi4_boot_lines(path):
    out = []
    pa = {}
    kva = {}
    with open(path, 'r', errors='replace') as f:
        for line in f:
            if not any(p in line for p in UAPI4_BOOT_PREFIXES):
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


def uapi4_dma_compare(d1, d2, emit):
    p1 = os.path.join(d1, 'dma-trace.jsonl')
    p2 = os.path.join(d2, 'dma-trace.jsonl')
    ev1 = [json.loads(l) for l in open(p1) if l.strip()]
    ev2 = [json.loads(l) for l in open(p2) if l.strip()]
    s1 = [e for e in ev1 if e.get('kind') not in ('walk', 'allow')]
    s2 = [e for e in ev2 if e.get('kind') not in ('walk', 'allow')]

    diffs = 0
    first = None
    for i in range(max(len(s1), len(s2))):
        a = s1[i] if i < len(s1) else None
        b = s2[i] if i < len(s2) else None
        pa = {k: v for k, v in a.items() if k not in UAPI4_DROP} if a else None
        pb = {k: v for k, v in b.items() if k not in UAPI4_DROP} if b else None
        if pa != pb:
            diffs += 1
            if first is None:
                first = (i, json.dumps(pa, sort_keys=True)[:160] + ' || ' +
                         json.dumps(pb, sort_keys=True)[:160])
    stable_ok = len(s1) == len(s2) and diffs == 0

    blob_len_mismatch = 0
    for a, b in zip(s1, s2):
        for f in ('hex', 'regs'):
            la = len(a.get(f) or '')
            lb = len(b.get(f) or '')
            if la != lb:
                blob_len_mismatch += 1
    blob_ok = blob_len_mismatch == 0

    emit('UAPI4 DMA semantic: events=%d/%d identical=%s dropped=%s blob_len_mismatch=%d' % (
        len(s1), len(s2), stable_ok, ','.join(sorted(UAPI4_DROP)), blob_len_mismatch))
    if first is not None:
        emit('  first_diff %s' % (first,))

    kind_action = lambda evs: collections.Counter(
        (e.get('kind'), e.get('action')) for e in evs)
    ca, cb = kind_action(ev1), kind_action(ev2)
    stable_ca, stable_cb = kind_action(s1), kind_action(s2)
    pairs_ok = stable_ca == stable_cb
    walk_ok = ca.get(('walk', None), 0) == cb.get(('walk', None), 0)
    allow_a, allow_b = ca.get(('allow', 'auto'), 0), cb.get(('allow', 'auto'), 0)
    rebuild_a, rebuild_b = ca.get(('allow', 'auto_rebuild'), 0), cb.get(('allow', 'auto_rebuild'), 0)
    flags_a = sum(1 for e in ev1 if e.get('kind') == 'allow' and e.get('flags') == 2)
    flags_b = sum(1 for e in ev2 if e.get('kind') == 'allow' and e.get('flags') == 2)
    emit('UAPI4 DMA noise: total=%d/%d walk=%d/%d allow_auto=%d/%d allow_auto_rebuild=%d/%d flags2=%d/%d (allocator/VA drift)' % (
        len(ev1), len(ev2), ca.get(('walk', None), 0), cb.get(('walk', None), 0),
        allow_a, allow_b, rebuild_a, rebuild_b, flags_a, flags_b))
    emit('UAPI4 DMA pairs: stable_pairs=%d/%d identical=%s' % (
        len(stable_ca), len(stable_cb), pairs_ok))

    r1 = [{k: e.get(k) for k in UAPI4_RENDER_FIELDS} for e in s1
          if e.get('action') == 'cs64_render']
    r2 = [{k: e.get(k) for k in UAPI4_RENDER_FIELDS} for e in s2
          if e.get('action') == 'cs64_render']
    render_ok = len(r1) == 1 and r1 == r2
    if r1:
        r = r1[0]
        emit('UAPI4 DMA render: identical=%s count=%d/%d %s' % (
            render_ok, len(r1), len(r2),
            ' '.join('%s=%s' % (k, r[k]) for k in UAPI4_RENDER_FIELDS)))
    else:
        emit('UAPI4 DMA render: identical=False count=%d/%d' % (len(r1), len(r2)))

    def sub(evs):
        jobs = [e for e in evs if e.get('action') == 'cs64_job']
        ops = collections.Counter(e.get('opcode') for e in jobs)
        return {
            'job': len(jobs),
            'ops': tuple(sorted(ops.items())),
            'run_idvs': sum(1 for e in evs if e.get('action') == 'cs64_run_idvs'),
            'complete': sum(1 for e in evs if e.get('action') == 'cs64_complete'),
            'complete_streams': tuple(sorted(collections.Counter(
                e.get('stream') for e in evs if e.get('action') == 'cs64_complete').items())),
            'csg': sum(1 for e in evs if e.get('kind') == 'c5_csg'),
            'cs_db': sum(1 for e in evs if e.get('kind') == 'c5_cs_db'),
            'doorbell': sum(1 for e in evs if e.get('kind') == 'doorbell'),
        }
    w1, w2 = sub(s1), sub(s2)
    work_ok = w1 == w2
    fmt_ops = lambda ops: ','.join('op%s=%d' % (k, v) for k, v in ops) or 'none'
    emit('UAPI4 DMA work: identical=%s job=%d/%d opcodes=%s/%s run_idvs=%d/%d complete=%d/%d csg=%d/%d cs_db=%d/%d doorbell=%d/%d' % (
        work_ok, w1['job'], w2['job'], fmt_ops(w1['ops']), fmt_ops(w2['ops']),
        w1['run_idvs'], w2['run_idvs'], w1['complete'], w2['complete'],
        w1['csg'], w2['csg'], w1['cs_db'], w2['cs_db'],
        w1['doorbell'], w2['doorbell']))
    return stable_ok and blob_ok and pairs_ok and walk_ok and render_ok and work_ok


def uapi4_main(argv):
    ap = argparse.ArgumentParser(
        prog='c6_repeat.py',
        description='UAPI-4 repeat-run semantic determinism check (C5 mode is no-arg)')
    ap.add_argument('--uapi4', nargs=2, metavar=('RUN1', 'RUN2'), required=True,
                    help='two UAPI-4 run directories containing boot.log, '
                         'mali-trace.jsonl, dma-trace.jsonl')
    ap.add_argument('--out', default=None, help='write the report text to this path')
    args = ap.parse_args(argv)
    d1, d2 = args.uapi4
    report = []

    def emit(line):
        print(line)
        report.append(line)

    emit('== C6 repeat-run determinism (UAPI-4 run 1 vs UAPI-4 run 2) ==')
    ok = True
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        mmio_ok = stream_cmp('UAPI4 MMIO', os.path.join(d1, 'mali-trace.jsonl'),
                             os.path.join(d2, 'mali-trace.jsonl'), 'mmio')
    for line in buf.getvalue().splitlines():
        emit(line)
    ok &= mmio_ok

    b1 = uapi4_boot_lines(os.path.join(d1, 'boot.log'))
    b2 = uapi4_boot_lines(os.path.join(d2, 'boot.log'))
    bfirst = None
    for i in range(max(len(b1), len(b2))):
        x = b1[i] if i < len(b1) else None
        y = b2[i] if i < len(b2) else None
        if x != y:
            bfirst = (i, x, y)
            break
    boot_ok = b1 == b2
    emit('UAPI4 BOOT: lines=%d/%d identical=%s' % (len(b1), len(b2), boot_ok))
    if bfirst is not None:
        emit('  first_diff %s' % (bfirst,))
    ok &= boot_ok

    ok &= uapi4_dma_compare(d1, d2, emit)

    if ok:
        emit('UAPI4 DETERMINISM PASS')
    else:
        emit('UAPI4 DETERMINISM FAIL')
    if args.out:
        with open(args.out, 'w') as f:
            f.write('\n'.join(report) + '\n')
    return 0 if ok else 1


def main():
    if len(sys.argv) > 1:
        return uapi4_main(sys.argv[1:])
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
