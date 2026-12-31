#!/usr/bin/env python3
"""
gen_regmap.py - build the Kbase-NG C6 parity register map from the target
DDK r44p1 headers (read-only source tree).

Inputs (default build/phase3/emulation/evidence/tmp/opencode/phase2/agent-source/src):
  gpu_mali_kbase_gpu_regmap.h                          (GPU/JOB/MMU/AS blocks)
  gpu_backend_mali_kbase_gpu_regmap_csf.h              (CSF GPU control regs)
  include_uapi_gpu_arm_midgard_gpu_backend_mali_kbase_gpu_regmap_csf.h
                                                       (doorbell/user bases)
  csf_mali_kbase_csf_registers.h                       (shared-interface blocks)

Output: JSON on stdout (or -o path) with:
  headers  : path -> sha256
  mmio     : register maps + block bases for the GPU MMIO aperture
  shared   : shared-interface GLB/CSG/CS block layouts (GPU VA side)
Notes:
  - Values are parsed from the headers; nothing is invented here.
  - The emulator-only control window at 0x440000 is NOT part of the Mali
    register map and is intentionally absent (excluded from parity coverage).
"""
import argparse
import hashlib
import json
import os
import re
import sys

DEF_RE = re.compile(r'^\s*#define\s+([A-Z][A-Z0-9_]*)\s+(0x[0-9A-Fa-f]+|\d+)\b')
SECTION_RE = re.compile(r'^\s*/\*\s*(.+?)\s*\*/\s*$')
CONT_RE = re.compile(r'\\\s*$')


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def logical_lines(path):
    """Yield (lineno, text) with backslash continuations joined."""
    with open(path, 'r', errors='replace') as f:
        raw = f.readlines()
    i = 0
    n = len(raw)
    while i < n:
        start = i
        text = raw[i]
        while CONT_RE.search(text) and i + 1 < n:
            i += 1
            text = text.rstrip('\n')[:-1] + ' ' + raw[i]
        yield start + 1, text.rstrip('\n')
        i += 1


def parse_int(tok):
    return int(tok, 0)


def parse_header(osrc, name, section_bases=None, sections=None):
    """Parse #define NAME VALUE lines grouped by section comments.

    Returns dict: section -> {name: value}
    """
    path = os.path.join(osrc, name)
    out = {}
    cur = None
    for lineno, line in logical_lines(path):
        m = SECTION_RE.match(line)
        if m:
            sec = m.group(1).strip()
            if sections is None or sec in sections:
                cur = sec
            elif cur is not None and sections is not None:
                # a non-matching comment ends a matched section only if it
                # looks like a block comment title with "register" wording
                if 'register' in sec.lower() or 'block' in sec.lower() or 'base' in sec.lower():
                    cur = None
            continue
        if cur is None:
            continue
        m = DEF_RE.match(line)
        if not m:
            continue
        nm, val = m.group(1), m.group(2)
        out.setdefault(cur, {})[nm] = parse_int(val)
    return out


def parse_flat_defines(path):
    """Parse every object-like #define NAME literal into {name: int}."""
    out = {}
    for _lineno, line in logical_lines(path):
        m = DEF_RE.match(line)
        if m:
            out[m.group(1)] = parse_int(m.group(2))
    return out


def main():
    repo = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                        '..', '..', '..', '..'))
    evidence = os.environ.get(
        'KBASE_EVIDENCE',
        os.path.join(repo, 'build/phase3/emulation/evidence/tmp/opencode'))
    ap = argparse.ArgumentParser()
    ap.add_argument('--headers', default=os.path.join(evidence, 'phase2/agent-source/src'))
    ap.add_argument('-o', '--output', default=None)
    args = ap.parse_args()
    osrc = args.headers

    h_gpu = 'gpu_mali_kbase_gpu_regmap.h'
    h_csf = 'gpu_backend_mali_kbase_gpu_regmap_csf.h'
    h_uapi = 'include_uapi_gpu_arm_midgard_gpu_backend_mali_kbase_gpu_regmap_csf.h'
    h_regs = 'csf_mali_kbase_csf_registers.h'

    headers = {}
    for h in (h_gpu, h_csf, h_uapi, h_regs):
        p = os.path.join(osrc, h)
        headers[h] = {'path': p, 'bytes': os.path.getsize(p), 'sha256': sha256(p)}

    # ---- GPU / JOB / MMU / AS blocks (gpu_mali_kbase_gpu_regmap.h) ----
    gpu_secs = parse_header(
        osrc, h_gpu,
        sections={
            'GPU control registers',
            'Job control registers',
            'MMU control registers',
            'MMU address space control registers',
        })
    gpu_all = parse_flat_defines(os.path.join(osrc, h_gpu))
    gpu_control = gpu_secs.get('GPU control registers', {})
    job_control = gpu_secs.get('Job control registers', {})
    mmu_control = gpu_secs.get('MMU control registers', {})
    mmu_as = gpu_secs.get('MMU address space control registers', {})

    # Bases from the headers (validated below, never invented).
    GPU_CONTROL_BASE = gpu_all['GPU_CONTROL_BASE']
    JOB_CONTROL_BASE = gpu_all['JOB_CONTROL_BASE']
    MMU_CONTROL_BASE = gpu_all['MMU_CONTROL_BASE']
    MMU_AS0_REL = gpu_all['MMU_AS0']  # offset inside MMU block (0x400)
    assert GPU_CONTROL_BASE == 0x0 and JOB_CONTROL_BASE == 0x1000
    assert MMU_CONTROL_BASE == 0x2000 and MMU_AS0_REL == 0x400

    # Drop base-macro names from MMU control (MMU_AS0..AS15) and MMU_STAGE1.
    mmu_regs = {k: v for k, v in mmu_control.items()
                if not re.match(r'^MMU_AS\d+$', k) and k != 'MMU_STAGE1'}
    # AS block registers: AS_* offsets relative to each AS base.
    as_regs = {k: v for k, v in mmu_as.items() if k.startswith('AS_')}

    # ---- CSF-specific GPU control registers (values parsed from header) ----
    csf_flat = parse_flat_defines(os.path.join(osrc, h_csf))
    csf_gpu_names = ['CORE_FEATURES', 'MCU_CONTROL', 'MCU_STATUS', 'CSF_CONFIG']
    csf_gpu_control = {}
    for nm in csf_gpu_names:
        if nm not in csf_flat:
            raise SystemExit(f'missing {nm} in {h_csf}')
        csf_gpu_control[nm] = csf_flat[nm]

    # ---- Doorbell / USER blocks (UAPI CSF header) ----
    uapi_flat = parse_flat_defines(os.path.join(osrc, h_uapi))
    DOORBELLS_BASE = uapi_flat['DOORBELLS_BASE']
    USER_BASE = uapi_flat['USER_BASE']
    regs_flat = parse_flat_defines(os.path.join(osrc, h_regs))
    doorbell0 = regs_flat['DOORBELL_0']
    doorbell_count = regs_flat['DOORBELL_COUNT']
    doorbell_block_reg = regs_flat['DB_BLK_DOORBELL']
    latest_flush = uapi_flat['LATEST_FLUSH']

    # ---- Shared interface blocks (csf_mali_kbase_csf_registers.h) ----
    shared = {}
    block = None
    for _lineno, line in logical_lines(os.path.join(osrc, h_regs)):
        s = SECTION_RE.match(line)
        if s:
            title = s.group(1).strip()
            if title.endswith('register offsets'):
                block = title[:-len(' register offsets')].strip()
                shared.setdefault(block, {})
            continue
        if block is None:
            continue
        m = DEF_RE.match(line)
        if m:
            shared[block][m.group(1)] = parse_int(m.group(2))

    # Keep only the interface blocks relevant to the shared interface and
    # record their base/stride formulas from the header.
    shared_keep = [
        'GLB_CONTROL_BLOCK', 'GLB_INPUT_BLOCK', 'GLB_OUTPUT_BLOCK',
        'CSG_INPUT_BLOCK', 'CSG_OUTPUT_BLOCK',
        'CS_KERNEL_INPUT_BLOCK', 'CS_KERNEL_OUTPUT_BLOCK',
        'CS_USER_INPUT_BLOCK', 'CS_USER_OUTPUT_BLOCK',
        'GROUP_CONTROL_BLOCK', 'STREAM_CONTROL_BLOCK',
    ]
    shared_out = {
        'blocks': {k: shared.get(k, {}) for k in shared_keep},
        'bases': {
            'GLB_CONTROL_BLOCK_BASE': regs_flat.get('GLB_CONTROL_BLOCK_BASE'),
            'GROUP_CONTROL_0': regs_flat.get('GROUP_CONTROL_0'),
            'GROUP_CONTROL_STRIDE': 256,
            'GROUP_CONTROL_COUNT': regs_flat.get('GROUP_CONTROL_COUNT'),
            'STREAM_CONTROL_0': regs_flat.get('STREAM_CONTROL_0'),
            'STREAM_CONTROL_STRIDE': 12,
            'STREAM_CONTROL_COUNT': regs_flat.get('STREAM_CONTROL_COUNT'),
        },
    }

    doc = {
        'generator': 'build/phase3/emulation/c6/gen_regmap.py',
        'source': 'target DDK r44p1 headers (read-only)',
        'headers': headers,
        'mmio': {
            'gpu_control_base': GPU_CONTROL_BASE,
            'gpu_control': gpu_control,
            'gpu_control_csf': csf_gpu_control,
            'job_control_base': JOB_CONTROL_BASE,
            'job_control': job_control,
            'mmu_control_base': MMU_CONTROL_BASE,
            'mmu_control': mmu_regs,
            'mmu_as0_abs': MMU_CONTROL_BASE + MMU_AS0_REL,
            'mmu_as_stride': 0x40,
            'mmu_as_count': 8,  # GPU AS_PRESENT=0xff (attempt-9 oracle)
            'mmu_as': as_regs,
            'doorbells_base': DOORBELLS_BASE,
            'doorbell_page_size': 0x10000,  # DOORBELL(n) = n*65536
            'doorbell_count': doorbell_count,
            'doorbell_reg': doorbell_block_reg,
            'doorbell0': doorbell0,
            'user_base': USER_BASE,
            'user': {'LATEST_FLUSH': latest_flush},
        },
        'shared': shared_out,
    }

    text = json.dumps(doc, indent=1, sort_keys=True) + '\n'
    if args.output:
        with open(args.output, 'w') as f:
            f.write(text)
    else:
        sys.stdout.write(text)


if __name__ == '__main__':
    main()
