#!/usr/bin/env python3
"""ci_checks.py - CI static gates for Kbase-NG (host-only, no device access).

Runs the checks that GitHub Actions invokes after the unit tests:

  1. Static gate on the accepted Phase 2 stub source (`build/phase2/kbase_ng_stub.c`)
     and the Phase 3 M3.1 source (`build/phase3/kbase_ng.c`) via
     framework/kbase_ng_sim/safety.py: no DMA/firmware/MMU/MCU-enable/doorbell/
     request_irq primitives, no MMIO writes, no stock-internal substrate calls.
  2. Phase 3 modversion metadata gate: `build/phase3/kbase_ng.mod.c` CRC table must
     match the frozen 50-entry table in this file.
  3. Repository hygiene + secret scan over the exact sync scope of tools/gh_sync.py
     (no .env, no token patterns, no binaries/artifacts, no caches).
  4. Optional (`--module PATH`): verify an aarch64 relocatable Phase 2 stub module
     ELF and that its undefined imports are a subset of the frozen Phase 2 allowlist.
  5. Optional (`--ng-module PATH`): verify the Phase 3 kbase_ng.ko ELF, exact
     undefined-import allowlist (49 symbols), exact 50-entry __versions CRC table,
     and module metadata (name/vermagic/license).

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
NG_SOURCE = REPO_ROOT / "build" / "phase3" / "kbase_ng.c"
NG_MOD_SOURCE = REPO_ROOT / "build" / "phase3" / "kbase_ng.mod.c"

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

# Frozen undefined-import allowlist for the Phase 3 M3.1 module (nm -u of the
# verified build). M3.1 adds only standard kernel APIs needed by the non-DMA
# core/query driver; no stock-kbase-internal symbol is imported.
NG_ALLOWED_IMPORTS = frozenset(
    {
        "__arch_copy_from_user",
        "__arch_copy_to_user",
        "__check_object_size",
        "__list_add_valid",
        "__list_del_entry_valid",
        "__mutex_init",
        "__platform_driver_register",
        "__stack_chk_fail",
        "_dev_err",
        "_dev_info",
        "_dev_warn",
        "_printk",
        "_totalram_pages",
        "alt_cb_patch_nops",
        "arm64_use_ng_mappings",
        "cpu_hwcaps",
        "ged_dvfs_gpu_clock_switch_notify",
        "get_device",
        "gic_nonsecure_priorities",
        "gpufreq_bringup",
        "gpufreq_get_shader_present",
        "gpufreq_get_working_table",
        "gpufreq_power_control",
        "gpufreq_power_ctrl_enable",
        "ioremap_prot",
        "iounmap",
        "kfree",
        "kmalloc_caches",
        "kmalloc_trace",
        "kthread_create_on_node",
        "kthread_should_stop",
        "kthread_stop",
        "ktime_get_raw_ts64",
        "log_post_read_mmio",
        "log_read_mmio",
        "misc_deregister",
        "misc_register",
        "msleep",
        "mtk_notify_gpu_power_change",
        "mutex_lock",
        "mutex_unlock",
        "platform_driver_unregister",
        "platform_get_irq_byname",
        "platform_get_resource",
        "put_device",
        "scnprintf",
        "sysfs_create_group",
        "sysfs_remove_group",
        "wake_up_process",
    }
)

# Frozen __versions table for kbase_ng.ko (49 imports + module_layout); CRCs
# reconciled against the target kernel/stock module versions. Mirrors
# build/phase3/kbase_ng.mod.c and is checked against both the source and the
# built ELF in CI.
NG_VERSION_CRCS = {
    "module_layout": 0xEA759D7F,
    "_printk": 0x92997ED8,
    "kthread_create_on_node": 0xB0F4AB9F,
    "wake_up_process": 0x73E2BCF1,
    "kthread_stop": 0x4FA9AE5C,
    "kthread_should_stop": 0xB3F7646E,
    "msleep": 0xF9A482F9,
    "__platform_driver_register": 0x894C433A,
    "platform_driver_unregister": 0xE1B15563,
    "platform_get_resource": 0xDF05713C,
    "platform_get_irq_byname": 0x7923336F,
    "ioremap_prot": 0x40863BA1,
    "iounmap": 0xEDC03953,
    "arm64_use_ng_mappings": 0xAF56600A,
    "log_read_mmio": 0x6B722180,
    "log_post_read_mmio": 0x0C1A5EE3,
    "gpufreq_bringup": 0xFB01B4E5,
    "gpufreq_power_ctrl_enable": 0xEA926B14,
    "gpufreq_power_control": 0xF43C8E9E,
    "gpufreq_get_shader_present": 0x82667F4D,
    "gpufreq_get_working_table": 0xD11990B4,
    "mtk_notify_gpu_power_change": 0x06A043BA,
    "ged_dvfs_gpu_clock_switch_notify": 0xCCA965AD,
    "misc_register": 0x06987AEB,
    "misc_deregister": 0x94A9D12B,
    "sysfs_create_group": 0xF43D4BFE,
    "sysfs_remove_group": 0xF1D806DB,
    "get_device": 0xF181D237,
    "put_device": 0xC0052169,
    "_dev_info": 0xEF3CB484,
    "_dev_warn": 0x0F55BD9B,
    "_dev_err": 0xF27ED00B,
    "scnprintf": 0x96848186,
    "kmalloc_trace": 0xB78E7543,
    "kmalloc_caches": 0x0F15B38A,
    "kfree": 0x037A0CBA,
    "__check_object_size": 0x88DB9F48,
    "__arch_copy_from_user": 0x2BE0C009,
    "__arch_copy_to_user": 0x9A85EEBB,
    "__mutex_init": 0xA571F6B0,
    "mutex_lock": 0xD5977BFB,
    "mutex_unlock": 0xED55CABD,
    "ktime_get_raw_ts64": 0x1EDB69D6,
    "_totalram_pages": 0x944375DB,
    "__stack_chk_fail": 0xC2C193D2,
    "__list_add_valid": 0x68F31CBD,
    "__list_del_entry_valid": 0xE1537255,
    "alt_cb_patch_nops": 0x1348649E,
    "cpu_hwcaps": 0x79E4C52B,
    "gic_nonsecure_priorities": 0x4B0A3F52,
}

NG_VERMAGIC = (
    "6.1.145-android14-11-g9b69cc399ae1-ab14819715 "
    "SMP preempt mod_unload modversions aarch64"
)

# Extra Phase 3 source-gate patterns (after stripping comments/strings).
NG_FORBIDDEN_PATTERNS = (
    (
        re.compile(
            r"\b(?:writel|writew|writeb|writeq|__raw_write[lwbq]|"
            r"iowrite(?:8|16|32|64)?)\s*\("
        ),
        "MMIO write primitive",
    ),
    (
        re.compile(r"\b(?:request|request_threaded|enable|disable)_irq\s*\("),
        "IRQ request/enable primitive",
    ),
    (
        re.compile(
            r"\b(?:mtk_common_[A-Za-z0-9_]+|mtk_mfg_counter_init|mtk_dvfs_init|"
            r"ged_dvfs_write_sysram_[A-Za-z0-9_]+)\s*\("
        ),
        "stock-internal substrate call",
    ),
    (
        re.compile(r"\b(?:request_mem_region|release_mem_region)\s*\("),
        "memory-region claim",
    ),
)

MOD_VERSION_ENTRY_RE = re.compile(
    r'\{\s*0x([0-9A-Fa-f]+)UL\s*,\s*"([^"]+)"\s*\}'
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
    e_shstrndx = struct.unpack_from("<H", data, 62)[0]
    if e_shoff == 0 or e_shnum == 0 or e_shentsize < 64:
        raise ElfError("no section headers")
    if e_shoff + e_shentsize * e_shnum > len(data):
        raise ElfError("section header table out of bounds")
    if e_shstrndx >= e_shnum:
        raise ElfError("section name string table index out of range")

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
                "flags": sh_flags,
                "offset": sh_offset,
                "size": sh_size,
                "link": sh_link,
                "entsize": sh_entsize,
            }
        )

    shstr = sections[e_shstrndx]
    s_off, s_size = shstr["offset"], shstr["size"]
    if s_off + s_size > len(data):
        raise ElfError("section name string table out of bounds")
    shstrtab = data[s_off : s_off + s_size]
    for sec in sections:
        end = shstrtab.find(b"\0", sec["name_off"])
        if sec["name_off"] == 0 or end < 0:
            sec["name"] = ""
        else:
            sec["name"] = shstrtab[sec["name_off"] : end].decode(
                "utf-8", errors="replace"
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
                "name": s["name"],
                "name_off": s["name_off"],
                "type": s["type"],
                "flags": s["flags"],
                "size": s["size"],
                "offset": s["offset"],
                "entsize": s["entsize"],
            }
            for s in sections
        ],
    }


def parse_versions(data: bytes) -> dict[str, int]:
    """Parse the ELF __versions (struct modversion_info[]) table."""
    elf = parse_elf64(data)
    sec = next((s for s in elf["sections"] if s["name"] == "__versions"), None)
    if sec is None:
        raise ElfError("missing __versions section")
    if sec["size"] % 64:
        raise ElfError("malformed __versions section size")
    if sec["offset"] + sec["size"] > len(data):
        raise ElfError("__versions section out of bounds")
    versions: dict[str, int] = {}
    base = sec["offset"]
    for idx in range(sec["size"] // 64):
        off = base + idx * 64
        crc = struct.unpack_from("<Q", data, off)[0]
        raw = data[off + 8 : off + 64].split(b"\0", 1)[0]
        if not raw:
            raise ElfError("empty version symbol name")
        try:
            name = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ElfError(f"version symbol name is not utf-8: {exc}") from None
        if name in versions:
            raise ElfError(f"duplicate __versions entry: {name}")
        versions[name] = crc
    return versions


def _version_diff(actual: dict[str, int], expected: dict[str, int]) -> str:
    parts = []
    missing = sorted(set(expected) - set(actual))
    extra = sorted(set(actual) - set(expected))
    bad = sorted(
        n for n in set(actual) & set(expected) if actual[n] != expected[n]
    )
    if missing:
        parts.append(f"missing: {', '.join(missing)}")
    if extra:
        parts.append(f"unexpected: {', '.join(extra)}")
    if bad:
        parts.append(
            "CRC mismatch: "
            + ", ".join(
                f"{n} (0x{actual[n]:08x} != 0x{expected[n]:08x})" for n in bad
            )
        )
    return "; ".join(parts)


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


def check_ng_module(path: Path) -> list[str]:
    """Check ELF identity, exact imports, exact __versions CRCs and metadata."""
    problems: list[str] = []
    data = path.read_bytes()
    try:
        elf = parse_elf64(data)
        versions = parse_versions(data)
    except ElfError as exc:
        return [f"ng module {path}: ELF parse error: {exc}"]
    if elf["e_type"] != ET_REL:
        problems.append(f"ng module {path}: e_type={elf['e_type']} (expected ET_REL=1)")
    if elf["e_machine"] != EM_AARCH64:
        problems.append(
            f"ng module {path}: e_machine={elf['e_machine']} (expected EM_AARCH64=183)"
        )
    undef = set(elf["undef"])
    extra = sorted(undef - NG_ALLOWED_IMPORTS)
    if extra:
        problems.append(
            f"ng module {path}: undefined imports not in allowlist: {', '.join(extra)}"
        )
    missing = sorted(NG_ALLOWED_IMPORTS - undef)
    if missing:
        problems.append(
            f"ng module {path}: expected imports missing: {', '.join(missing)}"
        )
    if versions != NG_VERSION_CRCS:
        problems.append(
            f"ng module {path}: __versions table mismatch: "
            + _version_diff(versions, NG_VERSION_CRCS)
        )
    for needle, label in (
        (b"name=kbase_ng\0", "name=kbase_ng"),
        (b"license=GPL\0", "license=GPL"),
        (("vermagic=" + NG_VERMAGIC).encode() + b"\0", "expected vermagic"),
    ):
        if needle not in data:
            problems.append(f"ng module {path}: missing {label} metadata")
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


def scan_ng_source(source: str) -> list[str]:
    """Static gate over Phase 3 M3.1 source text (DMA/MMIO-write/stock-call free)."""
    from kbase_ng_sim import safety

    problems = [
        _fmt_violation(v) for v in safety.scan_dma_primitives(source, stage="m3.1")
    ]
    stripped = safety.strip_c_comments_and_strings(source)
    for rx, label in NG_FORBIDDEN_PATTERNS:
        m = rx.search(stripped)
        if m:
            problems.append(f"{label}: {m.group(0)}")
    return problems


def check_ng_source() -> list[str]:
    """Run the static gate over the Phase 3 M3.1 source."""
    if not NG_SOURCE.exists():
        return [f"static gate: missing source {NG_SOURCE}"]
    source = NG_SOURCE.read_text(encoding="utf-8")
    rel = NG_SOURCE.relative_to(REPO_ROOT)
    return [f"static gate {rel}: {p}" for p in scan_ng_source(source)]


def parse_mod_source_versions(source: str) -> dict[str, int]:
    """Parse the ____versions[] initializer from kbase_ng.mod.c."""
    out: dict[str, int] = {}
    for m in MOD_VERSION_ENTRY_RE.finditer(source):
        crc = int(m.group(1), 16)
        name = m.group(2)
        if name in out:
            raise ValueError(f"duplicate __versions entry: {name}")
        out[name] = crc
    return out


def check_ng_mod_source() -> list[str]:
    """Verify kbase_ng.mod.c matches the frozen 50-entry CRC table."""
    if not NG_MOD_SOURCE.exists():
        return [f"static gate: missing source {NG_MOD_SOURCE}"]
    try:
        table = parse_mod_source_versions(
            NG_MOD_SOURCE.read_text(encoding="utf-8")
        )
    except ValueError as exc:
        return [f"modversion gate {NG_MOD_SOURCE.relative_to(REPO_ROOT)}: {exc}"]
    if table != NG_VERSION_CRCS:
        return [
            f"modversion gate {NG_MOD_SOURCE.relative_to(REPO_ROOT)}: "
            + _version_diff(table, NG_VERSION_CRCS)
        ]
    return []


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
    ap.add_argument("--module", type=Path, help="verify a Phase 2 aarch64 .ko ELF + imports")
    ap.add_argument(
        "--ng-module",
        type=Path,
        help="verify a Phase 3 kbase_ng.ko ELF + imports/__versions/metadata",
    )
    ap.add_argument("--skip-static", action="store_true", help="skip C source static gate")
    ap.add_argument("--skip-hygiene", action="store_true", help="skip repo hygiene")
    args = ap.parse_args(argv)

    problems: list[str] = []
    if not args.skip_static:
        problems.extend(check_stub_source())
        problems.extend(check_ng_source())
        problems.extend(check_ng_mod_source())
    if not args.skip_hygiene:
        problems.extend(check_hygiene())
    if args.module is not None:
        if not args.module.exists():
            print(f"ci_checks: module not found: {args.module}", file=sys.stderr)
            return 2
        problems.extend(check_module(args.module))
    if args.ng_module is not None:
        if not args.ng_module.exists():
            print(f"ci_checks: ng module not found: {args.ng_module}", file=sys.stderr)
            return 2
        problems.extend(check_ng_module(args.ng_module))

    if problems:
        print(f"ci_checks: FAIL ({len(problems)} problem(s))")
        for p in problems:
            print(f"  - {p}")
        return 1
    print("ci_checks: PASS")
    if not args.skip_static:
        print("  static gate: build/phase2/kbase_ng_stub.c clean (no forbidden primitives)")
        print(
            "  static gate: build/phase3/kbase_ng.c clean; "
            "build/phase3/kbase_ng.mod.c matches frozen 50-entry __versions table"
        )
    if not args.skip_hygiene:
        files = gh_sync.collect_public_files(REPO_ROOT)
        print(f"  hygiene: {len(files)} public files in sync scope, no secrets/artifacts/confidential ids")
    if args.module is not None:
        elf = parse_elf64(args.module.read_bytes())
        print(
            f"  module: {args.module} ELF64-LE ET_REL EM_AARCH64, "
            f"{len(elf['undef'])} undefined imports, allowlist OK"
        )
    if args.ng_module is not None:
        elf = parse_elf64(args.ng_module.read_bytes())
        print(
            f"  ng module: {args.ng_module} ELF64-LE ET_REL EM_AARCH64, "
            f"{len(elf['undef'])} undefined imports exact-match, "
            f"{len(NG_VERSION_CRCS)} __versions CRCs OK"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
