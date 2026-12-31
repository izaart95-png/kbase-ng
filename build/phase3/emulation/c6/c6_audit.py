#!/usr/bin/env python3
"""
c6_audit.py - C6 six-dimension P1-P6 parity audit for the Option C emulation
bench (QEMU mali-mt6878, MT6878 / Mali-G615 MC2 / DDK r44p1).

Dimensions:
  P1 kernel/ABI parity           exact target Image + uname/vermagic + module
  P2 register-map coverage        generated DDK r44p1 map covers 100% of trace
  P3 static value parity          model static table == oracle reg dump +
                                  attempt-9 gpuprops/ioctl/DDK-string oracles
  P4 behavioural anchors          model behaviours tied to DDK r44p1 lines
  P5 differential parity          repeat-run determinism + stock-vs-ours oracle
                                  + stock module non-loadability facts
  P6 DMA containment              allow-list, canary, reject, fault, canary
                                  guard and static-oracle-write assertions

Exit 0 only when every assertion passes; prints a plain-text report.
"""
import gzip
import hashlib
import json
import os
import re
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..', '..'))
EVIDENCE = os.environ.get('KBASE_EVIDENCE', os.path.join(ROOT, 'build/phase3/emulation/evidence/tmp/opencode'))
OPT = os.path.join(EVIDENCE, 'optionc')
C6 = os.path.join(OPT, 'c6')
C5 = os.path.join(OPT, 'c5')
REFSRC = os.path.join(EVIDENCE, 'phase3/refsrc')
ATT9 = os.path.join(EVIDENCE, 'phase3/drill/post/retry-9/device-phase3m31')
IMG = os.path.join(EVIDENCE, 'diag/target/Image')
HDRS = os.path.join(EVIDENCE, 'phase2/agent-source/src')
C5_AUDIT = os.path.join(EVIDENCE, 'c5_audit.py')
KBASE_NG = os.path.join(OPT, 'rootfs/kbase_ng.ko')
MODEL = os.path.join(ROOT, 'build/phase3/emulation/c5/mali_mt6878.c')

EXPECT = {
    'image_sha': '878c9a09fa87dd9c88cd175cc8217a092bcdbd6ea94db494f6ba3146ea0b44eb',
    'image_size': 35564032,
    'kbase_ng_sha': 'e404b855df152eab55b85f59af5d914a4e20d307f206db31f68edffe4cf673a5',
    'c5_test_ko': '283a0a55091a12538e451484c5212a533b5e0ffc3a2c987c3cab54f84840541f',
    'qemu_bin': '37e0057fdfdda2722508d9d5ae2de555e773954950f31616806d1d5a7b0e243e',
    'initramfs_c5': 'be8b21d5e5ee3fba2b87ec27710811350a5e5aaad73decc93a90c57cd7ad9627',
    'gpuprops_norm': '93c718a03bad9081b27fbe8c0c7fa182299d2112c0b1618d058d6545b15f4655',
    'ioctl_norm': '79e2f4fb0f17b59eef3b355d89ca65f1ac90394b27c45eb1e528086e05c3220e',
    'regs_bin': '9602efdb9debcedf1dcac2150b098d878c47342c77d5806a42d1f198adfe2539',
    'kernel_release': '6.1.145-android14-11-g9b69cc399ae1-ab14819715',
    'ddk_string': 'K:r44p1-01eac0(GPL)',
}

FAILS = []


def check(cond, label, detail=''):
    if cond:
        print('  PASS %s%s' % (label, (' — ' + detail) if detail else ''))
    else:
        print('  FAIL %s%s' % (label, (' — ' + detail) if detail else ''))
        FAILS.append(label)
    return cond


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def open_maybe_gz(path):
    return gzip.open(path, 'rt') if path.endswith('.gz') else open(path, 'rt')


def load_trace(path):
    with open_maybe_gz(path) as f:
        return [json.loads(l) for l in f if l.strip()]


# ---------------------------------------------------------------- P1
def p1():
    print('P1 kernel/ABI parity')
    check(os.path.exists(IMG) and os.path.getsize(IMG) == EXPECT['image_size'] and
          sha256(IMG) == EXPECT['image_sha'],
          'target Image sha256/size', '35,564,032 B ' + EXPECT['image_sha'])
    check(sha256(KBASE_NG) == EXPECT['kbase_ng_sha'], 'kbase_ng.ko sha256 (phone module ELF)',
          EXPECT['kbase_ng_sha'])
    out = subprocess.check_output(['readelf', '-p', '.modinfo', KBASE_NG],
                                  text=True, stderr=subprocess.DEVNULL)
    verm = 'vermagic=%s SMP preempt mod_unload modversions aarch64' % EXPECT['kernel_release']
    check(verm in out, 'kbase_ng.ko vermagic == target kernel', verm)
    for name, path in [('C5 run1', os.path.join(C5, 'c5-boot.log')),
                       ('C5 run2', os.path.join(C5, 'c5-run2-boot.log')),
                       ('C2 regression', os.path.join(C5, 'c5-c2-boot.log'))]:
        log = open(path, errors='replace').read()
        check(EXPECT['kernel_release'] in log, '%s booted exact target kernel' % name,
              'Linux version ' + EXPECT['kernel_release'])
        if name.startswith('C5 run'):
            check('C5-BOOT: c5_test insmod OK' in log and 'C5-BOOT: rmmod OK' in log,
                  '%s c5_test insmod/rmmod OK' % name)
        else:
            check('OPTIONC-BOOT: kbase_ng insmod OK' in log,
                  '%s kbase_ng insmod OK' % name)
    log = open(os.path.join(C5, 'c5-boot.log'), errors='replace').read()
    log2 = open(os.path.join(C5, 'c5-run2-boot.log'), errors='replace').read()
    check('C5-TEST: RESULT PASS tests=648 failures=0' in log and
          'C5-TEST: RESULT PASS tests=648 failures=0' in log2,
          'C5 guest test result run1+run2', '648/648 PASS')
    check(sha256(os.path.join(C5, 'c5_test.ko')) == EXPECT['c5_test_ko'],
          'c5_test.ko sha256', EXPECT['c5_test_ko'])
    tails = log.count('C5-TEST: PASS ')
    uniq = len(set(re.findall(r'C5-TEST: PASS (\S+)', log)))
    check(tails == 1296 and uniq == 648 and 'C5-TEST: FAIL' not in log,
          'C5 PASS occurrences/unique names', '%d/%d, 0 FAIL' % (tails, uniq))


# ---------------------------------------------------------------- P2
def p2():
    print('P2 register-map coverage (generated DDK r44p1 map)')
    regmap_path = os.path.join(C6, 'c6-regmap.json')
    regmap = json.load(open(regmap_path))
    for h, meta in sorted(regmap['headers'].items()):
        src = os.path.join(HDRS, h)
        ok = os.path.exists(src) and sha256(src) == meta['sha256']
        check(ok, 'header ' + h, meta['sha256'][:16] + '…')
    out = subprocess.check_output(
        ['python3', os.path.join(ROOT, 'build/phase3/emulation/c6/c6_coverage.py'),
         '--regmap', regmap_path], text=True)
    saved = open(os.path.join(C6, 'coverage.txt')).read()
    check(out == saved, 'coverage output reproducible == coverage.txt')
    check('ALL COVERAGE ASSERTIONS PASS' in out, 'coverage audit verdict')
    cov = [l for l in out.splitlines() if ' [OK]' in l]
    check(len(cov) == 7, 'traces checked', '%d (C2/C3/C4/C5 + 3 regressions)' % len(cov))
    for line in cov:
        name = line.split()[0] + ' ' + line.split()[1]
        ok = all(tok in line for tok in ('known_false=0', 'seq_gaps=0', 'unmapped=0',
                                         'name_mismatch=0'))
        check(ok, 'trace ' + name, line.split('[')[0].strip()[:110])
    check('abs map entries: 252' in out, 'absolute register map entries', '252')
    check('ALL TRACE ASSERTIONS PASS' in subprocess.check_output(
        ['python3', C5_AUDIT], text=True),
        'C5 trace audit (from frozen c5 evidence)')


# ---------------------------------------------------------------- P3
def p3():
    print('P3 static value parity vs real hardware oracle')
    model = open(MODEL).read()
    static = {}
    for m in re.finditer(r'\{\s*(0x[0-9a-fA-F]+),\s*(0x[0-9a-fA-F]+)u?,\s*"([A-Z0-9_]+)"\s*\}',
                         model):
        static[int(m.group(1), 16)] = (int(m.group(2), 16), m.group(3))
    check(len(static) == 27, 'model static table entries', str(len(static)))
    regs = os.path.join(OPT, 'mali_regs.bin')
    check(sha256(regs) == EXPECT['regs_bin'] and os.path.getsize(regs) == 0x480000,
          'oracle register dump mali_regs.bin', '4,718,592 B')
    blob = open(regs, 'rb').read()
    bad = []
    for off, (val, name) in sorted(static.items()):
        got = int.from_bytes(blob[off:off + 4], 'little')
        if got != val:
            bad.append((hex(off), name, hex(val), hex(got)))
    check(not bad, 'all 27 static regs == oracle dump', '; '.join(map(str, bad[:3])) or '27/27')

    gp_guest = os.path.join(OPT, 'c2/guest-c2.gpuprops')
    gp_gnorm = gp_guest + '.norm'
    gp_oracle = os.path.join(ATT9, 'oracle-stock.gpuprops')
    gp_onorm = gp_oracle + '.norm'
    check(sha256(gp_gnorm) == EXPECT['gpuprops_norm'] == sha256(gp_onorm),
          'gpuprops normalized == attempt-9 oracle', EXPECT['gpuprops_norm'])
    a = open(gp_guest, 'rb').read()
    b = open(gp_oracle, 'rb').read()
    doffs = [i for i in range(min(len(a), len(b))) if a[i] != b[i]]
    check(len(a) == len(b) == 723 and set(doffs) <= set(range(78, 86)),
          'raw gpuprops diff confined to GPU_AVAILABLE_MEMORY_SIZE [78..85]',
          'diff offsets ' + str(doffs))
    check(sha256(os.path.join(ATT9, 'oracle-stock.norm')) == EXPECT['ioctl_norm'] ==
          sha256(os.path.join(ATT9, 'ours-ioctl.norm')),
          'attempt-9 stock vs ours ioctl normalized', EXPECT['ioctl_norm'])
    dmesg = open(os.path.join(ATT9, 'ng-probe-dmesg.txt'), errors='replace').read()
    check('gpu_id=0xb8a31030' in dmesg and 'shader_present=0x5' in dmesg,
          'attempt-9 oracle dmesg GPU_ID/SHADER_PRESENT', '0xb8a31030 / 0x5')
    oracle_txt = open(os.path.join(ATT9, 'oracle-stock.txt'), errors='replace').read()
    ddk_hex = '4b3a72343470312d3031656163302847504c2900'
    check(ddk_hex in oracle_txt and
          bytes.fromhex(ddk_hex).decode().rstrip('\x00') == EXPECT['ddk_string'],
          'attempt-9 DDK version oracle', EXPECT['ddk_string'])
    tr = load_trace(os.path.join(OPT, 'c2/mali-trace.jsonl'))
    seen = 0
    bad = 0
    for j in tr:
        off = int(j['off'], 16)
        if off in static:
            seen += 1
            if int(j['val'], 16) != static[off][0]:
                bad += 1
    check(seen == 27 and bad == 0, 'C2 guest trace static reads == model == oracle',
          '%d/%d reads' % (seen - bad, seen))


# ---------------------------------------------------------------- P4
ANCHORS = [
    ('mali_kbase_csf.c', 828, 'kbase_csf_ring_csg_slots_doorbell',
     'host GLB doorbell batch: GLB_DB_ACK^bitmap -> GLB_DB_REQ + doorbell'),
    ('mali_kbase_csf.c', 851, 'value = kbase_csf_firmware_global_output(global_iface, GLB_DB_ACK);',
     'reads GLB_DB_ACK before toggle'),
    ('mali_kbase_csf.c', 852, 'value ^= slot_bitmap;', 'toggle semantics'),
    ('mali_kbase_csf.c', 853, 'kbase_csf_firmware_global_input_mask(global_iface, GLB_DB_REQ, value,',
     'masked GLB_DB_REQ write'),
    ('mali_kbase_csf.c', 856, 'kbase_csf_ring_doorbell(kbdev, CSF_KERNEL_DOORBELL_NR);',
     'kernel doorbell ring after GLB update'),
    ('mali_kbase_csf.c', 870, 'void kbase_csf_ring_cs_kernel_doorbell(',
     'CS kernel doorbell with csg_nr/csi_index'),
    ('mali_kbase_csf.c', 2886, 'if ((req == ack) && (irqreq == irqack))',
     'process_csg_interrupts early return when no change'),
    ('mali_kbase_csf.c', 2895, 'kbase_csf_firmware_csg_input(ginfo, CSG_IRQ_ACK, irqreq);',
     'CSG_IRQ_ACK written before CSG_REQ/ACK handling'),
    ('mali_kbase_csf.c', 2915, 'kbase_csf_handle_csg_sync_update(kbdev, ginfo, group, req, ack);',
     'SYNC_UPDATE ack masking'),
    ('mali_kbase_csf.c', 3233, 'void kbase_csf_interrupt(struct kbase_device *kbdev, u32 val)',
     'CSF IRQ dispatch (GLOBAL_IF / CSG / CS)'),
    ('mali_kbase_csf.c', 3417, 'void kbase_csf_handle_csg_sync_update(',
     'SYNC_UPDATE state word delta handling'),
    ('mali_kbase_csf.c', 929, 'if (list_empty(&queue->pending_kick_link)) {',
     'pending-kick queue bookkeeping'),
    ('mali_kbase_csf_firmware.c', 1591, 'void kbase_csf_ring_doorbell(struct kbase_device *kbdev, int doorbell_nr)',
     'doorbell register write entry'),
    ('mali_kbase_csf_firmware.c', 1593,
     'kbase_reg_write(kbdev, csf_doorbell_offset(doorbell_nr), (u32)1);',
     'doorbell page stride 0x10000 write of 1'),
    ('mali_kbase_csf_firmware.c', 1963, 'kbdev->csf.glb_init_request_pending = true;',
     'GLB init request after firmware boot'),
    ('mali_kbase_csf_firmware.c', 2401, 'int kbase_csf_firmware_early_init(struct kbase_device *kbdev)',
     'firmware load early init'),
    ('mali_kbase_csf_firmware.c', 2500, 'int kbase_csf_firmware_load_init(struct kbase_device *kbdev)',
     'firmware parse/load + GLB interface init'),
    ('mali_kbase_csf_scheduler.c', 1813, 'static void program_cs(struct kbase_device *kbdev,',
     'CS ring programming (base/size/user pages)'),
    ('mali_kbase_csf_scheduler.c', 2112, 'static void halt_csg_slot(struct kbase_queue_group *group, bool suspend)',
     'group halt/terminate'),
    ('mali_kbase_csf_scheduler.c', 2906,
     'kbase_csf_handle_csg_sync_update(kbdev, ginfo, group, csg_req, csg_ack);',
     'scheduler-side sync update'),
    ('mali_kbase_csf_scheduler.c', 2993, 'static void program_csg_slot(struct kbase_queue_group *group, s8 slot,',
     'CSG slot programming (req/ep_cfg/state)'),
    ('mali_kbase_csf_scheduler.c', 4951, 'set_bit(i, scheduler->csg_slots_idle_mask);',
     'idle slot tracking'),
    ('mali_kbase_csf_scheduler.c', 5911, 'static void schedule_on_tick(struct kbase_device *kbdev)',
     'scheduler tick work'),
    ('mali_kbase_mmu_mode_aarch64.c', 34, '#define ENTRY_IS_ATE_L02',
     'AArch64 ATE type bits (L0-2 = 1, L3 = 3)'),
    ('mali_kbase_mmu_mode_aarch64.c', 93, 'static int ate_is_valid(u64 ate, int const level)',
     'ATE validity by level'),
    ('mali_kbase_mmu_mode_aarch64.c', 101, 'static int pte_is_valid(u64 pte, int const level)',
     'PTE validity; no PTEs at bottom level'),
]

MODEL_FUNCS = [
    'mali_c4_populate_shared', 'mali_c4_mcu_control_write', 'mali_c4_power_reset_state',
    'mali_c4_power_cmd', 'mali_c4_doorbell_write', 'mali_c5_process_group',
    'mali_c5_process_stream', 'mali_c5_doorbell', 'mali_c5_cmd', 'mali_addr_known',
    'mali_trace', 'mali_dma_log',
]


def p4():
    print('P4 behavioural parity anchors (DDK r44p1 sources)')
    manifest = {}
    for line in open(os.path.join(REFSRC, 'MANIFEST.sha256')):
        line = line.strip()
        if line:
            h, name = line.split(None, 1)
            manifest[name.split('/')[-1]] = h
    files = {}
    for fn in sorted({a[0] for a in ANCHORS}):
        p = os.path.join(REFSRC, fn)
        files[fn] = open(p, errors='replace').read().splitlines()
        ok = os.path.exists(p) and sha256(p) == manifest.get(fn)
        check(ok, 'refsrc ' + fn + ' matches MANIFEST', (manifest.get(fn) or '')[:16] + '…')
    bad = 0
    for fn, ln, token, why in ANCHORS:
        line = files[fn][ln - 1].strip() if ln - 1 < len(files[fn]) else ''
        if token.strip() not in line:
            bad += 1
            print('  MISS %s:%d %s (expected %r, got %r)' % (fn, ln, why, token, line))
    check(bad == 0, 'all %d DDK line anchors resolve' % len(ANCHORS),
          'token found at each cited line')
    model = open(MODEL).read()
    missing = [f for f in MODEL_FUNCS if f not in model]
    check(not missing, 'model implements the anchored mechanism functions',
          ', '.join(MODEL_FUNCS))


# ---------------------------------------------------------------- P5
def p5():
    print('P5 differential parity')
    rep = subprocess.check_output(
        ['python3', os.path.join(ROOT, 'build/phase3/emulation/c6/c6_repeat.py')], text=True)
    saved = open(os.path.join(C6, 'repeat.txt')).read()
    check(rep == saved and 'REPEAT DETERMINISM PASS' in rep,
          'C5 run1 vs run2 normalized determinism (MMIO/DMA/boot lines)')
    for l in rep.splitlines():
        if l.startswith(('REPEAT MMIO', 'REPEAT DMA', 'boot:')):
            print('    ' + l)
    stock = os.path.join(ROOT, 'artifacts/mali_kbase_mt6878_r44.ko')
    s = subprocess.check_output(['strings', '-a', stock], text=True, errors='replace')
    m = re.search(r'vermagic=(\S+)', s)
    shape = m.group(1) if m else ''
    check(shape and EXPECT['kernel_release'] not in shape and
          shape.startswith('6.1.145-android14-11-g36f2cb2dec9e'),
          'stock vendor module vermagic differs from target kernel', shape)
    m = re.search(r'depends=(\S+)', s)
    deps = m.group(1).split(',') if m else []
    check(len(deps) == 11 and 'mtk_gpu_hal' in deps and 'ged' in deps and
          'mtk_gpufreq_wrapper' in deps,
          'stock vendor module depends on 11 MTK vendor modules', ','.join(deps))
    und = subprocess.check_output(['readelf', '-sW', stock], text=True)
    nund = sum(1 for l in und.splitlines() if ' UND ' in l)
    check(nund == 476, 'stock vendor module undefined symbol count', str(nund))
    print('    note: stock mali_kbase_mt6878_r44.ko cannot be loaded in the QEMU guest')
    print('          (vermagic g36f2cb2dec9e != target g9b69cc399ae1, 11 MTK vendor')
    print('          module dependencies, 476 undefined symbols, no MTK vendor stack).')
    print('    differential basis: attempt-9 on-device stock-vs-ours oracle captures +')
    print('          DDK r44p1 source anchors; gpuprops/ioctl oracles checked in P3.')
    check(sha256(os.path.join(ATT9, 'oracle-stock.gpuprops.norm')) == EXPECT['gpuprops_norm'],
          'oracle gpuprops source frozen in attempt-9 evidence')
    log2 = open(os.path.join(C5, 'c5-run2-boot.log'), errors='replace').read()
    check('C5-TEST: RESULT PASS tests=648 failures=0' in log2 and
          'C5-TEST: FAIL' not in log2,
          'repeat run 2 guest verdict', '648/648 PASS, 0 FAIL')


# ---------------------------------------------------------------- P6
FAULTS_C4C5 = [
    ('translation', '0x4000000', '0x103c0', 'write', False),
    ('translation', '0x403000', '0x102c0', 'read', False),
    ('guard', '0x410000', '0x103c0', 'write', False),
]
FAULTS_C3 = [
    ('permission', '0x10001000', '0x10308', 'write', False),
    ('translation', '0x10003000', '0x102c0', 'read', False),
    ('translation', '0x10009000', '0x102c0', 'read', False),
    ('translation', '0x1000a000', '0x102c0', 'read', False),
    ('guard', '0x10004000', '0x103c0', 'write', False),
    ('ate_kind', '0x10005000', '0x103c0', 'write', False),
    ('ate_unlisted', '0x10006000', '0x103c0', 'write', False),
    ('access_flag', '0x10007000', '0x10218', 'read', False),
    ('permission', '0x10008000', '0x10208', 'read', False),
    ('huge_align', '0x20200000', '0x102c0', 'read', False),
    ('address_size', '0x1000000000000', '0x10220', 'read', False),
    ('translation', '0x8000000000', '0x102c0', 'read', False),
    ('table_unlisted', '0x8000000000', '0x10210', 'read', False),
    ('table_kind', '0x8000000000', '0x10210', 'read', False),
    ('guard', '0x8000000000', '0x102c0', 'read', False),
    ('unsup_level', '0x8000000000', '0x102c0', 'read', False),
    ('as_unmapped', '0x10000000', '0x102c0', 'read', False),
    ('transtab', '0x10000000', '0x10210', 'read', False),
    ('translation', '0x10003000', '0x102c0', 'read', True),
]


def ftuple(j):
    return (j.get('name'), j.get('va'), j.get('faultstatus'), j.get('access'), j.get('irq'))


def p6():
    print('P6 DMA containment proof')
    # static oracle writes: zero across every run
    static_offs = {0x000, 0x004, 0x008, 0x00c, 0x010, 0x014, 0x018, 0x060, 0x064, 0x0a0,
                   0x0a4, 0x0a8, 0x0ac, 0x0b0, 0x0b4, 0x0b8, 0x0bc, 0x100, 0x104, 0x110,
                   0x114, 0x120, 0x124, 0x300, 0x310, 0xe00, 0xe04}
    mmio_paths = {
        'C2': os.path.join(OPT, 'c2/mali-trace.jsonl'),
        'C3': os.path.join(OPT, 'c3/c3-mali-trace.jsonl'),
        'C4': os.path.join(OPT, 'c4/c4-mali-trace.jsonl.gz'),
        'C5': os.path.join(C5, 'c5-mali-trace.jsonl.gz'),
        'C5 run2': os.path.join(C5, 'c5-run2-mali-trace.jsonl'),
        'C5 C3 regress': os.path.join(C5, 'c5-c3-mali-trace.jsonl'),
        'C5 C4 regress': os.path.join(C5, 'c5-c4-mali-trace.jsonl'),
    }
    for label, p in mmio_paths.items():
        n = sw = 0
        with open_maybe_gz(p) as f:
            for line in f:
                j = json.loads(line)
                n += 1
                if j['op'] == 'W' and int(j['off'], 16) in static_offs:
                    sw += 1
        check(sw == 0, 'static-oracle writes == 0 (%s)' % label, '%d lines scanned' % n)

    dma_cases = [
        ('C3', os.path.join(OPT, 'c3/c3-mali-dma-trace.jsonl'), 17, 1, 'c3'),
        ('C4', os.path.join(OPT, 'c4/c4-mali-dma-trace.jsonl.gz'), 15, 0, 'c4'),
        ('C5', os.path.join(C5, 'c5-mali-dma-trace.jsonl.gz'), 15, 0, 'c4'),
        ('C5 run2', os.path.join(C5, 'c5-run2-mali-dma-trace.jsonl'), 15, 0, 'c4'),
        ('C5 C3 regress', os.path.join(C5, 'c5-c3-mali-dma-trace.jsonl'), 17, 1, 'c3'),
        ('C5 C4 regress', os.path.join(C5, 'c5-c4-mali-dma-trace.jsonl'), 15, 0, 'c4'),
    ]
    for label, p, nallow, nrej, flavor in dma_cases:
        with open_maybe_gz(p) as f:
            js = [json.loads(l) for l in f if l.strip()]
        allow = [j for j in js if j.get('kind') == 'allow']
        rej = [j for j in js if j.get('kind') == 'reject']
        faults = [j for j in js if j.get('kind') == 'fault']
        can = [j for j in js if j.get('kind') == 'canary_check']
        dmas = [j for j in js if j.get('kind') == 'dma']
        kinds = {}
        for j in js:
            kinds[j.get('kind')] = kinds.get(j.get('kind'), 0) + 1
        ok = (len(allow) == nallow and all(j.get('action') == 'add' and
                                           j.get('result') == 'ok' for j in allow))
        check(ok, '%s allow-list adds' % label, '%d/15 ok' % len(allow) if nallow == 15 else
              '%d adds ok' % len(allow))
        ranges = [(int(j['pa'], 16), int(j['pa'], 16) + j['pages'] * 4096) for j in allow]
        dok = [j for j in dmas if j.get('result') == 'ok']
        doutside = sum(1 for j in dok if not any(a <= int(j['pa'], 16) < b for a, b in ranges))
        check(doutside == 0, '%s DMA accesses inside allow-listed frames' % label,
              '%d ok DMA, 0 outside' % len(dok))
        if flavor == 'c4':
            check(len(rej) == 0, '%s stray-write rejects == 0' % label, 'positive tests only')
            check(len(can) >= 2 and all(c.get('result') == 'ok' and c.get('guards') == 7
                                        for c in can),
                  '%s canary guards intact' % label, '%d checks / 7 guards' % len(can))
            check([ftuple(j) for j in faults] == FAULTS_C4C5,
                  '%s injected containment faults exact' % label,
                  '%d expected faults' % len(faults))
            check(len(dmas) == 7338 and len(dok) == 7338,
                  '%s DMA entries all ok' % label, '%d ok' % len(dok))
        else:
            check(len(rej) == 1 and rej[0].get('action') == 'stray_write' and
                  rej[0].get('reason') == 'guard_frame' and rej[0].get('result') == 'blocked',
                  '%s stray-write guard block' % label, '1 blocked')
            check([c.get('result') for c in can] == ['ok', 'corrupt', 'ok'] and
                  can[0].get('guards') == 1 and can[2].get('guards') == 1 and
                  can[1].get('value') == '0x5a' and
                  any(j.get('kind') == 'inject' and j.get('action') == 'canary_corrupt'
                      for j in js),
                  '%s canary corruption detected/restored' % label, 'ok/corrupt/ok')
            check([ftuple(j) for j in faults] == FAULTS_C3,
                  '%s 19 negative-path MMU faults exact' % label, '%d expected' % len(faults))
    # C5-specific containment (control probes + fault/fatal injections)
    js = []
    with gzip.open(os.path.join(C5, 'c5-mali-dma-trace.jsonl.gz'), 'rt') as f:
        for l in f:
            js.append(json.loads(l))
    ctrl = [j for j in js if j.get('kind') == 'c5_ctrl']
    csg = [j for j in js if j.get('kind') == 'c5_csg']
    check(len(ctrl) == 20 and len(csg) == 22, 'C5 control/CSG probe entries',
          '20 ctrl / 22 csg')
    check(any(j.get('cmd') == 'inject_fault' and j.get('result') == 'ok' for j in ctrl) and
          any(j.get('cmd') == 'inject_fatal' and j.get('result') == 'ok' for j in ctrl),
          'C5 fault/fatal injection probes acknowledged')


def main():
    print('== C6 parity audit: Option C QEMU mali-mt6878 (P1-P6) ==')
    p1()
    p2()
    p3()
    p4()
    p5()
    p6()
    print()
    if FAILS:
        print('C6 AUDIT: FAIL (%d): %s' % (len(FAILS), '; '.join(FAILS)))
        return 1
    print('C6 AUDIT: ALL P1-P6 ASSERTIONS PASS')
    return 0


if __name__ == '__main__':
    sys.exit(main())
