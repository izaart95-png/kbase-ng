"""Host-only static source/repo gates (pure functions, zero device access).

Gates:
  * strip_c_comments_and_strings + scan_dma_primitives
      D17 / analysis/phase3/plan.md M3.1 hard exclusions: no request_firmware,
      no DMA API, no IOMMU/SMMU, no kbase MMU / MMU_* / ATE / page-table writes,
      no MCU control / master-enable writes, no doorbells, no IRQ request/enable,
      no of_dma_*, no sg_alloc/sg_map. Must PASS on build/phase2/kbase_ng_stub.c.
  * check_repo_hygiene
      no .env / .env.*, no secrets, no artifacts/ contents, no *.ko,
      no __pycache__, no .git internals.
  * check_allowed_imports
      sorted unexpected-symbol list for the future `nm -u` gate.
  * check_freeze_list
      exact D19 single-device rw persistent filesystem list.

Nothing here reads or writes device state; all functions are deterministic.
"""

from __future__ import annotations

from dataclasses import dataclass
import bisect
from pathlib import Path
import re
from typing import Iterable, List, Optional, Sequence, Tuple

# ---------------------------------------------------------------------------
# D19 freeze list (analysis/phase3/dma-gate-single-device.md Layer 2 item 2)
# ---------------------------------------------------------------------------
D19_FREEZE_MOUNTS: Tuple[str, ...] = (
    "/data",
    "/metadata",
    "/logdata",
    "/mnt/vendor/persist",
    "/mnt/vendor/nvdata",
    "/mnt/vendor/nvcfg",
    "/mnt/vendor/protect_f",
    "/mnt/vendor/protect_s",
)


@dataclass(frozen=True)
class Violation:
    """One static-gate finding. `line` is 1-based for source/content scans."""

    rule: str
    category: str
    reason: str
    line: Optional[int] = None
    column: Optional[int] = None
    match: str = ""
    path: Optional[str] = None
    stage: Optional[str] = None

    def as_dict(self) -> dict:
        return {
            "rule": self.rule,
            "category": self.category,
            "reason": self.reason,
            "line": self.line,
            "column": self.column,
            "match": self.match,
            "path": self.path,
            "stage": self.stage,
        }


# ---------------------------------------------------------------------------
# C comment / string stripping (line numbers preserved)
# ---------------------------------------------------------------------------
def strip_c_comments_and_strings(text: str) -> str:
    """Blank C comments and string/char literals, preserving every newline.

    Handles // line comments (including backslash-newline splicing), /* */
    block comments, and "..." / '...' literals with backslash escapes.
    Output has the same length and the same newline positions as `text`, so
    character offsets and line numbers in the result equal the original.
    """
    if not isinstance(text, str):
        raise TypeError("text must be str")
    out: List[str] = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            out.append("  ")
            i += 2
            while i < n:
                c2 = text[i]
                if c2 == "\n":
                    out.append("\n")
                    i += 1
                    break
                if c2 == "\\" and i + 1 < n and text[i + 1] == "\n":
                    out.append(" ")
                    out.append("\n")
                    i += 2
                    continue
                if (
                    c2 == "\\"
                    and i + 2 < n
                    and text[i + 1] == "\r"
                    and text[i + 2] == "\n"
                ):
                    out.append("  ")
                    out.append("\n")
                    i += 3
                    continue
                out.append(" ")
                i += 1
            continue
        if c == "/" and nxt == "*":
            out.append("  ")
            i += 2
            while i < n:
                if text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append("\n" if text[i] == "\n" else " ")
                i += 1
            continue
        if c in ('"', "'"):
            quote = c
            out.append(" ")
            i += 1
            while i < n:
                c2 = text[i]
                if c2 == "\\" and i + 1 < n:
                    if text[i + 1] == "\n":
                        out.append(" ")
                        out.append("\n")
                        i += 2
                        continue
                    if (
                        text[i + 1] == "\r"
                        and i + 2 < n
                        and text[i + 2] == "\n"
                    ):
                        out.append("  ")
                        out.append("\n")
                        i += 3
                        continue
                    out.append("  ")
                    i += 2
                    continue
                if c2 == quote:
                    out.append(" ")
                    i += 1
                    break
                if c2 == "\n":  # unterminated literal: stop at end of line
                    out.append("\n")
                    i += 1
                    break
                out.append(" ")
                i += 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


# ---------------------------------------------------------------------------
# M3.1 forbidden primitive table
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class ForbiddenRule:
    """One forbidden identifier pattern with its reason.

    `DMA_PRIMITIVE_RULES` is the public table; `scan_dma_primitives()` scans
    stripped source with these rules and reports every match with line number.
    """

    rule: str
    category: str
    pattern: str
    reason: str
    ignore_case: bool = False


DMA_PRIMITIVE_RULES: Tuple[ForbiddenRule, ...] = (
    ForbiddenRule(
        "firmware-request",
        "firmware",
        r"\b(?:request_firmware(?:_direct|_nowait)?|request_firmware_nowarn|"
        r"firmware_request_\w+|release_firmware|firmware_loading_\w+|fw_load\w*)\b",
        "request_firmware / release_firmware is a D17 M3.1 hard exclusion; "
        "firmware loading starts at M3.2 behind the D19 gate.",
    ),
    ForbiddenRule(
        "mcu-control-master-enable",
        "mcu_master",
        r"\b(?:MCU_CONTROL\w*|MCU_CNTRL\w*|mcu_control\w*|mcu_cntrl\w*|"
        r"\w*mcu_enable\w*|\w*enable_mcu\w*|\w*mcu_disable\w*|"
        r"\w*master_enable\w*|MASTER_ENABLE\w*|kbase_csf_firmware_\w*mcu\w*|"
        r"kbase_pm_\w*mcu\w*)\b",
        "MCU_CONTROL/MCU_CNTRL/MCU/master-enable writes are excluded from "
        "M3.1 source per D17.",
    ),
    ForbiddenRule(
        "firmware-identifier",
        "firmware",
        r"\b\w*firmware\w*\b",
        "firmware-loading/parsing identifiers are excluded from M3.1 source "
        "per D17/analysis phase3 plan.",
        ignore_case=True,
    ),
    ForbiddenRule(
        "dma-api",
        "dma_api",
        r"\b(?:dma_[A-Za-z0-9_]+|DMA_[A-Za-z0-9_]+)\b",
        "DMA API, DMA mask, dma_buf and dma_fence identifiers are excluded "
        "from M3.1 source per D17 (no dma_*).",
    ),
    ForbiddenRule(
        "iommu-smmu",
        "iommu_smmu",
        r"\b\w*(?:iommu|smmu)\w*\b",
        "IOMMU/SMMU identifiers are excluded from M3.1 source per D17.",
        ignore_case=True,
    ),
    ForbiddenRule(
        "mmu-register",
        "mmu",
        r"\b(?:kbase_mmu\w*|MMU_[A-Za-z0-9_]+|mmu_[a-z0-9_]+)\b",
        "kbase MMU / MMU_* register / mmu_* page-table identifiers are "
        "excluded from M3.1 source per D17.",
    ),
    ForbiddenRule(
        "ate-pagetable-write",
        "ate_pagetable",
        r"\b(?:ATE_[A-Za-z0-9_]+|kbase_ate\w*|ate_write\w*|write_ate\w*|"
        r"ate_entry\w*|write_pte\w*|pte_write\w*|page_table_write\w*|"
        r"mmu_insert_pages\w*|kbase_mmu_update_pages\w*)\b",
        "ATE / page-table write identifiers are excluded from M3.1 source "
        "per D17; ATE code only ships behind D19 with PA allow-list.",
    ),
    ForbiddenRule(
        "doorbell",
        "doorbell",
        r"\b\w*doorbell\w*\b",
        "CSG doorbell identifiers are excluded from M3.1 source per D17.",
        ignore_case=True,
    ),
    ForbiddenRule(
        "irq-request-enable",
        "irq",
        r"\b(?:\w+_)?request_(?:threaded_|any_context_|percpu_)?irq\b|"
        r"\benable_irq(?:_wake)?\b",
        "request_irq/request_threaded_irq/enable_irq are excluded from M3.1 "
        "source per D17; only record-only platform_get_irq_byname is allowed.",
    ),
    ForbiddenRule(
        "of-dma",
        "of_dma",
        r"\bof_dma_\w+\b",
        "of_dma_* DMA configuration is excluded from M3.1 source per D17.",
    ),
    ForbiddenRule(
        "sg-alloc-map",
        "scatterlist",
        r"\bsg_(?:alloc\w*|map\w*|free\w*)\b",
        "scatterlist DMA mapping (sg_alloc/sg_map) is excluded from M3.1 "
        "source per D17.",
    ),
)

FORBIDDEN_PATTERNS = DMA_PRIMITIVE_RULES  # explicit alias for callers

_COMPILED_DMA_RULES = tuple(
    (
        rule,
        re.compile(
            rule.pattern,
            re.IGNORECASE if rule.ignore_case else 0,
        ),
    )
    for rule in DMA_PRIMITIVE_RULES
)


def scan_dma_primitives(
    source: str,
    stage: str = "m3.1",
    allowlist: Optional[Iterable[str]] = None,
) -> List[Violation]:
    """Scan C source against the DMA-active primitive exclusion table.

    Comments and string/char literals are stripped first, so mentions in
    prose do not trigger; line numbers refer to the original source.

    `allowlist` is an optional iterable of exact matched identifiers (tokens)
    that are explicitly permitted (future-rule escape hatch; keep empty for
    the M3.1 gate).
    """
    if stage != "m3.1":
        raise ValueError(f"unsupported stage for DMA primitive scan: {stage!r}")
    stripped = strip_c_comments_and_strings(source)
    allowed = set(allowlist or ())
    line_starts = [0]
    for idx, ch in enumerate(stripped):
        if ch == "\n":
            line_starts.append(idx + 1)

    seen_spans: set = set()
    violations: List[Violation] = []
    matches = []
    for rule, regex in _COMPILED_DMA_RULES:
        for m in regex.finditer(stripped):
            token = m.group(0)
            span = (m.start(), m.end())
            if token in allowed or span in seen_spans:
                continue
            seen_spans.add(span)
            line = bisect.bisect_right(line_starts, m.start())
            column = m.start() - line_starts[line - 1] + 1
            matches.append(
                (
                    m.start(),
                    rule.rule,
                    Violation(
                        rule=rule.rule,
                        category=rule.category,
                        reason=rule.reason,
                        line=line,
                        column=column,
                        match=token,
                        path=None,
                        stage=stage,
                    ),
                )
            )
    matches.sort(key=lambda item: (item[0], item[1]))
    violations = [item[2] for item in matches]
    return violations


# ---------------------------------------------------------------------------
# Repository hygiene
# ---------------------------------------------------------------------------
SECRET_PATTERNS: Tuple[Tuple[str, "re.Pattern[str]", str], ...] = (
    (
        "github-classic-token",
        re.compile(r"ghp_[A-Za-z0-9]{20,}"),
        "GitHub classic personal access token (ghp_ + >=20 alnum) found in "
        "file content; secrets must never be committed.",
    ),
    (
        "github-fine-grained-token",
        re.compile(r"github_pat_[A-Za-z0-9_]+"),
        "GitHub fine-grained token prefix (github_pat_) found in file "
        "content; secrets must never be committed.",
    ),
)

_MAX_SECRET_SCAN_BYTES = 2 * 1024 * 1024


def _mask_secret(token: str) -> str:
    prefix = token.split("_", 1)[0] + "_***" if "_" in token else "***"
    return prefix


def _path_parts(raw_path: str) -> List[str]:
    normalized = str(raw_path).replace("\\", "/")
    return [part for part in normalized.split("/") if part not in ("", ".")]


def check_repo_hygiene(file_paths: Iterable[str]) -> List[Violation]:
    """Reject secrets and non-committable artifacts in a repo path list.

    Path rules are evaluated without opening files. `.env` / `.env.*` files
    are rejected by name and are NEVER opened or read. Other regular text
    files (<= 2 MiB, no NUL byte in the first 4 KiB) are scanned for the
    GitHub token patterns above.
    """
    violations: List[Violation] = []
    for raw in file_paths:
        path_str = str(raw)
        parts = _path_parts(path_str)
        if not parts:
            continue
        lower_parts = [p.lower() for p in parts]
        name = parts[-1]
        lower_name = name.lower()

        # .env / .env.* — reject by path only; never read the file.
        if any(p == ".env" or p.startswith(".env.") for p in lower_parts):
            violations.append(
                Violation(
                    rule="dotenv-file",
                    category="dotenv",
                    reason=".env / .env.* files are forbidden in the repo; "
                    "secrets must stay out of committed paths.",
                    path=path_str,
                    match=path_str,
                )
            )
            continue

        # artifacts/ contents
        if "artifacts" in lower_parts[:-1]:
            violations.append(
                Violation(
                    rule="artifacts-content",
                    category="artifacts",
                    reason="files under artifacts/ are device pulls and are "
                    "not committed; keep artifacts content-addressed outside "
                    "the repo tree.",
                    path=path_str,
                    match=path_str,
                )
            )

        # *.ko binaries
        if lower_name.endswith(".ko"):
            violations.append(
                Violation(
                    rule="ko-binary",
                    category="ko_binary",
                    reason="compiled kernel modules (*.ko) must not be "
                    "committed to the repo.",
                    path=path_str,
                    match=path_str,
                )
            )

        # __pycache__ / .pyc / .pyo
        if "__pycache__" in lower_parts or lower_name.endswith((".pyc", ".pyo")):
            violations.append(
                Violation(
                    rule="pycache",
                    category="pycache",
                    reason="Python bytecode cache (__pycache__/*.pyc) must "
                    "not be committed.",
                    path=path_str,
                    match=path_str,
                )
            )

        # .git internals
        if ".git" in lower_parts[:-1]:
            violations.append(
                Violation(
                    rule="git-internal",
                    category="git_internal",
                    reason=".git internals (objects, refs, config) must not "
                    "be shipped or committed as content.",
                    path=path_str,
                    match=path_str,
                )
            )

        # Content secret scan (never for dotenv; already continued above).
        try:
            p = Path(path_str)
            if not p.is_file():
                continue
            size = p.stat().st_size
            if size > _MAX_SECRET_SCAN_BYTES:
                continue
            data = p.read_bytes()
            if b"\x00" in data[:4096]:
                continue  # binary; skip text secret scan
            text = data.decode("utf-8", errors="replace")
        except OSError:
            continue
        for rule_name, regex, reason in SECRET_PATTERNS:
            for m in regex.finditer(text):
                line = text.count("\n", 0, m.start()) + 1
                violations.append(
                    Violation(
                        rule=rule_name,
                        category="secret",
                        reason=reason,
                        line=line,
                        column=m.start() - text.rfind("\n", 0, m.start()),
                        match=_mask_secret(m.group(0)),
                        path=path_str,
                    )
                )
    return violations


# ---------------------------------------------------------------------------
# Future nm -u allowlist gate
# ---------------------------------------------------------------------------
def check_allowed_imports(
    symbols: Iterable[str], allowed: Iterable[str]
) -> List[str]:
    """Return sorted undefined symbols not in the allowed import set."""
    unexpected = set(symbols) - set(allowed)
    return sorted(unexpected)


# ---------------------------------------------------------------------------
# D19 freeze list check
# ---------------------------------------------------------------------------
def check_freeze_list(mounts: Optional[Sequence[str]]) -> List[str]:
    """Return errors for a D19 freeze list; empty list means exact match.

    The list is order-insensitive, must contain no duplicates, and must equal
    D19_FREEZE_MOUNTS (no missing mount, no extra mount).
    """
    if mounts is None or isinstance(mounts, (str, bytes)):
        return [
            "freeze list must be a sequence of mount paths, got "
            f"{type(mounts).__name__}"
        ]
    try:
        items = list(mounts)
    except TypeError:
        return [f"freeze list must be iterable, got {type(mounts).__name__}"]
    errors: List[str] = []
    for item in items:
        if not isinstance(item, str) or not item.startswith("/"):
            errors.append(f"invalid mount path: {item!r}")
    strings = [item for item in items if isinstance(item, str)]
    seen: set = set()
    duplicates = sorted({m for m in strings if m in seen or seen.add(m)})
    if duplicates:
        errors.append(f"duplicate mounts: {duplicates}")
    present = set(strings)
    required = set(D19_FREEZE_MOUNTS)
    missing = sorted(required - present)
    if missing:
        errors.append(f"missing D19 mounts: {missing}")
    extra = sorted(present - required)
    if extra:
        errors.append(f"unexpected mounts not in D19 list: {extra}")
    return errors
