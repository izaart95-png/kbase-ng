#!/usr/bin/env python3
"""ci_checks.py - CI static gates for Kbase-NG (host-only, no device access).

Runs the checks that GitHub Actions invokes after the unit tests:

  1. Static gate on the accepted Phase 2 stub source (`build/phase2/kbase_ng_stub.c`)
     via framework/kbase_ng_sim/safety.py: no DMA/firmware/MMU/MCU-enable/doorbell/
     request_irq primitives in M3.1 C source.
  2. Repository hygiene + secret scan over the exact sync scope of tools/gh_sync.py
     (no .env, no token patterns, no binaries/artifacts, no caches).
  3. Optional (`--module PATH`): verify an aarch64 relocatable kernel module ELF and
     that its undefined imports are a subset of the frozen Phase 2 allowlist.

Exit code 0 = all checks passed, 1 = violations found, 2 = usage/IO error.
Pure Python 3.12 stdlib; never touches the phone.
"""

from __future__ import annotations

import argparse
import re
import struct
import sys
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TOOLS_DIR.parent
FRAMEWORK_DIR = REPO_ROOT / "framework"
sys.path.insert(0, str(TOOLS_DIR))
sys.path.insert(0, str(FRAMEWORK_DIR))

import gh_sync  # noqa: E402

STUB_SOURCE = REPO_ROOT / "build" / "phase2" / "kbase_ng_stub.c"

# Frozen undefined-import allowlist for the accepted Phase 2 stub module
# (build/phase2/kbase_ng_stub.mod.c + nm -u of the accepted .ko). M3.1 keeps only
# non-DMA MMIO-read/power/platform primitives. Adding an import requires updating
# this allowlist together with DECISIONS.md / analysis/phase2/stub-static-check.md.
ALLOWED_IMPORTS = frozenset(
    {
        "module_layout",
        "_printk",
        "__platform_driver_register",
        "platform_driver_unregister",
        "platform_get_resource",
        "platform_get_irq_byname",
        "ioremap_prot",
        "iounmap",
        "arm64_use_ng_mappings",
        "log_read_mmio",
        "log_post_read_mmio",
        "gpufreq_bringup",
        "gpufreq_power_ctrl_enable",
        "gpufreq_power_control",
        "gpufreq_get_shader_present",
        "gpufreq_get_cur_freq",
        "gpufreq_get_cur_volt",
        "gpufreq_get_cur_oppidx",
        "mtk_notify_gpu_power_change",
        "ged_dvfs_gpu_clock_switch_notify",
    }
)

# Secret patterns that must never appear in synced repository files.
SECRET_PATTERNS = (
    (re.compile(rb"ghp_[A-Za-z0-9]{20,}"), "GitHub classic PAT (ghp_)"),
    (re.compile(rb"github_pat_[A-Za-z0-9_]{20,}"), "GitHub fine-grained PAT"),
    (re.compile(rb"gho_[A-Za-z0-9]{20,}"), "GitHub OAuth token"),
    (re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"), "private key"),
    (re.compile(rb"AKIA[0-9A-Z]{16}"), "AWS access key id"),
)

ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
ELFDATA2LSB = 1
ET_REL = 1
EM_AARCH64 = 183
SHT_SYMTAB = 2
SHN_UNDEF = 0


def _fmt_violation(v) -> str:
    """Format a safety.py violation (str, tuple, or object) for display."""
    if isinstance(v, str):
        return v
    if isinstance(v, (tuple, list)):
        return " ".join(str(x) for x in v)
    for attr in ("format", "message", "reason"):
        meth = getattr(v, attr, None)
        if callable(meth):
            try:
                return str(meth())
            except TypeError:
                pass
        elif isinstance(meth, str):
            return meth
    return str(v)


class ElfError(Exception):
    pass


def parse_elf64(data: bytes) -> dict:
    """Minimal ELF64 little-endian parser: header fields + undefined symbols."""
    if len(data) < 64 or data[:4] != ELF_MAGIC:
        raise ElfError("not an ELF file")
    ei_class, ei_data = data[4], data[5]
    if ei_class != ELFCLASS64:
        raise ElfError(f"not ELF64 (EI_CLASS={ei_class})")
    if ei_data != ELFDATA2LSB:
        raise ElfError(f"not little-endian (EI_DATA={ei_data})")
    e_type, e_machine = struct.unpack_from("<HH", data, 16)
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum = struct.unpack_from("<HH", data, 58)
    if e_shoff == 0 or e_shnum == 0 or e_shentsize < 64:
        raise ElfError("no section headers")
    if e_shoff + e_shentsize * e_shnum > len(data):
        raise ElfError("section header table out of bounds")

    sections = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        (
            sh_name,
            sh_type,
            sh_flags,
            sh_addr,
            sh_offset,
            sh_size,
            sh_link,
            sh_info,
            sh_addralign,
            sh_entsize,
        ) = struct.unpack_from("<IIQQQQIIQQ", data, off)
        sections.append(
            {
                "name_off": sh_name,
                "type": sh_type,
                "offset": sh_offset,
                "size": sh_size,
                "link": sh_link,
                "entsize": sh_entsize,
            }
        )

    undef: set[str] = set()
    for sec in sections:
        if sec["type"] != SHT_SYMTAB:
            continue
        if sec["entsize"] < 24 or sec["size"] % 24:
            raise ElfError("malformed .symtab")
        link = sec["link"]
        if link >= len(sections):
            raise ElfError(".symtab sh_link out of range")
        strtab = sections[link]
        s_off, s_size = strtab["offset"], strtab["size"]
        if s_off + s_size > len(data):
            raise ElfError("string table out of bounds")
        strings = data[s_off : s_off + s_size]
        count = sec["size"] // 24
        base = sec["offset"]
        if base + sec["size"] > len(data):
            raise ElfError(".symtab out of bounds")
        for n in range(count):
            st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from(
                "<IBBHQQ", data, base + n * 24
            )
            if st_shndx != SHN_UNDEF or st_name == 0:
                continue
            end = strings.find(b"\0", st_name)
            if end < 0:
                raise ElfError("unterminated symbol name")
            name = strings[st_name:end].decode("utf-8", errors="replace")
            if name:
                undef.add(name)

    return {
        "e_type": e_type,
        "e_machine": e_machine,
        "undef": undef,
        "sections": [
            {
                "name_off": s["name_off"],
                "type": s["type"],
                "size": s["size"],
                "offset": s["offset"],
            }
            for s in sections
        ],
    }


def check_module(path: Path) -> list[str]:
    """Check ELF machine/type and undefined-symbol allowlist for a .ko."""
    problems: list[str] = []
    data = path.read_bytes()
    try:
        elf = parse_elf64(data)
    except ElfError as exc:
        return [f"module {path}: ELF parse error: {exc}"]
    if elf["e_type"] != ET_REL:
        problems.append(f"module {path}: e_type={elf['e_type']} (expected ET_REL=1)")
    if elf["e_machine"] != EM_AARCH64:
        problems.append(
            f"module {path}: e_machine={elf['e_machine']} (expected EM_AARCH64=183)"
        )
    extra = sorted(elf["undef"] - ALLOWED_IMPORTS)
    if extra:
        problems.append(
            f"module {path}: undefined imports not in allowlist: {', '.join(extra)}"
        )
    # module_layout is referenced through the __versions CRC table (modversions),
    # not as a normal undefined symbol; require its name in the module image.
    if b"module_layout\0" not in data:
        problems.append(f"module {path}: missing module_layout version reference")
    return problems


def check_stub_source() -> list[str]:
    """Run the M3.1 static gate over the accepted stub source."""
    problems: list[str] = []
    if not STUB_SOURCE.exists():
        return [f"static gate: missing source {STUB_SOURCE}"]
    source = STUB_SOURCE.read_text(encoding="utf-8")
    from kbase_ng_sim import safety  # local import so --module-only works without it

    violations = safety.scan_dma_primitives(source, stage="m3.1")
    for v in violations:
        problems.append(f"static gate {STUB_SOURCE.relative_to(REPO_ROOT)}: {_fmt_violation(v)}")
    # Stub source also must stay free of IRQ handler registration; included in
    # safety.py, but assert here too as a belt-and-braces check.
    stripped = safety.strip_c_comments_and_strings(source)
    if re.search(r"\brequest_(?:threaded_)?irq\s*\(", stripped):
        problems.append("static gate: request_irq present in stub source")
    return problems


def check_hygiene() -> list[str]:
    """Name + content hygiene over the curated public sync scope."""
    problems: list[str] = []
    files = gh_sync.collect_public_files(REPO_ROOT)
    rels = [rel for rel, _ in files]

    # sanity: the sync scope must itself exclude secrets/artifacts
    for rel in rels:
        p = Path(rel)
        if p.name == ".env" or p.name.startswith(".env."):
            problems.append(f"hygiene: secret file in sync scope: {rel}")
        if "__pycache__" in p.parts or p.suffix in {".pyc", ".pyo", ".ko", ".o"}:
            problems.append(f"hygiene: build artifact in sync scope: {rel}")
        if p.parts and p.parts[0] in {"artifacts", ".git"}:
            problems.append(f"hygiene: excluded directory in sync scope: {rel}")

    from kbase_ng_sim import safety  # type: ignore

    try:
        hv = safety.check_repo_hygiene(rels)
    except TypeError:
        hv = safety.check_repo_hygiene([REPO_ROOT / r for r in rels])
    for v in hv:
        problems.append(f"hygiene(safety.py): {_fmt_violation(v)}")

    for rel, path in files:
        data = path.read_bytes()
        for rx, label in SECRET_PATTERNS:
            if rx.search(data):
                problems.append(f"secret scan: {label} pattern found in {rel}")
        for rx, label in gh_sync.CONFIDENTIAL_PATTERNS:
            if rx.search(data):
                problems.append(f"confidentiality scan: {label} found in {rel}")
        if len(data) > 25 * 1024 * 1024:
            problems.append(f"hygiene: file exceeds 25 MB sync cap: {rel}")
    return problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--module", type=Path, help="verify an aarch64 .ko ELF + imports")
    ap.add_argument("--skip-static", action="store_true", help="skip C source static gate")
    ap.add_argument("--skip-hygiene", action="store_true", help="skip repo hygiene")
    args = ap.parse_args(argv)

    problems: list[str] = []
    if not args.skip_static:
        problems.extend(check_stub_source())
    if not args.skip_hygiene:
        problems.extend(check_hygiene())
    if args.module is not None:
        if not args.module.exists():
            print(f"ci_checks: module not found: {args.module}", file=sys.stderr)
            return 2
        problems.extend(check_module(args.module))

    if problems:
        print(f"ci_checks: FAIL ({len(problems)} problem(s))")
        for p in problems:
            print(f"  - {p}")
        return 1
    print("ci_checks: PASS")
    if not args.skip_static:
        print("  static gate: build/phase2/kbase_ng_stub.c clean (no forbidden primitives)")
    if not args.skip_hygiene:
        files = gh_sync.collect_public_files(REPO_ROOT)
        print(f"  hygiene: {len(files)} public files in sync scope, no secrets/artifacts/confidential ids")
    if args.module is not None:
        elf = parse_elf64(args.module.read_bytes())
        print(
            f"  module: {args.module} ELF64-LE ET_REL EM_AARCH64, "
            f"{len(elf['undef'])} undefined imports, allowlist OK"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
