#!/usr/bin/env python3
"""fw_parse_check.py - host-only r44p1 CSF firmware validator / golden tool.

Exit codes:
  0  image parsed and all target-image checks passed (and golden matched)
  1  parse failure or expectation/golden mismatch
  2  usage / IO error

No device access, no hardware I/O.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO_ROOT / "framework"))

from kbase_ng_sim.firmware import (  # noqa: E402
    FirmwareError,
    parse_firmware,
    validate_target_image,
)


def default_image() -> Path:
    local = REPO_ROOT / "artifacts" / "mali_csffw.bin"
    if local.exists():
        return local
    return Path("/vendor/firmware/mali_csffw.bin")


def compare_golden(summary: dict, golden: dict) -> list[str]:
    """Compare summary against golden JSON; return human-readable diffs."""
    diffs: list[str] = []

    def check(path: str, got, exp) -> None:
        if got != exp:
            diffs.append(f"{path}: got={got!r} expected={exp!r}")

    check("file_size", summary.get("file_size"), golden.get("file_size"))
    check("sha256", summary.get("sha256"), golden.get("sha256"))
    check("header", summary.get("header"), golden.get("header"))
    check("entry_count", summary.get("entry_count"), golden.get("entry_count"))

    for key, id_key in (
        ("entries", None),
        ("interfaces", None),
        ("configs", None),
        ("trace_buffers", None),
        ("timeline_metadata", None),
        ("func_call_lists", None),
        ("core_dumps", None),
        ("unknown_optional_types", None),
    ):
        got_list = summary.get(key)
        exp_list = golden.get(key)
        if got_list != exp_list:
            if isinstance(got_list, list) and isinstance(exp_list, list):
                if len(got_list) != len(exp_list):
                    diffs.append(
                        f"{key}: length got={len(got_list)} expected={len(exp_list)}"
                    )
                for idx, (g, e) in enumerate(zip(got_list, exp_list)):
                    if g != e:
                        diffs.append(f"{key}[{idx}]: got={g!r} expected={e!r}")
            else:
                diffs.append(f"{key}: got={got_list!r} expected={exp_list!r}")
    for key in ("build_info", "shared_interface"):
        check(key, summary.get(key), golden.get(key))
    return diffs


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--image", type=Path, default=None, help="firmware image path")
    ap.add_argument(
        "--emit-golden",
        type=Path,
        default=None,
        help="write parsed summary JSON to this path (no expectation check)",
    )
    ap.add_argument(
        "--golden",
        type=Path,
        default=None,
        help="compare parsed summary with this golden JSON",
    )
    ap.add_argument("--quiet", action="store_true", help="do not print summary")
    args = ap.parse_args(argv)

    image_path = args.image or default_image()
    try:
        data = image_path.read_bytes()
    except OSError as exc:
        print(f"fw_parse_check: cannot read {image_path}: {exc}", file=sys.stderr)
        return 2

    try:
        image = parse_firmware(data)
    except FirmwareError as exc:
        print(
            f"fw_parse_check: parse failed ({exc.code}): {exc}",
            file=sys.stderr,
        )
        return 1

    summary = image.summary()

    if args.emit_golden is not None:
        args.emit_golden.parent.mkdir(parents=True, exist_ok=True)
        args.emit_golden.write_text(
            json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        print(f"wrote golden: {args.emit_golden}")
        return 0

    errors = validate_target_image(image)
    if errors:
        print("fw_parse_check: target image checks failed:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    if args.golden is not None:
        try:
            golden = json.loads(args.golden.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            print(f"fw_parse_check: cannot load golden: {exc}", file=sys.stderr)
            return 2
        diffs = compare_golden(summary, golden)
        if diffs:
            print("fw_parse_check: golden mismatch:", file=sys.stderr)
            for diff in diffs[:20]:
                print(f"  - {diff}", file=sys.stderr)
            if len(diffs) > 20:
                print(f"  ... {len(diffs) - 20} more", file=sys.stderr)
            return 1

    if not args.quiet:
        print(json.dumps(summary, indent=2, sort_keys=True))
    print(
        f"fw_parse_check: PASS entries={len(image.entries)} "
        f"interfaces={len(image.interfaces)} configs={len(image.configs)} "
        f"trace={len(image.trace_buffers)} build_sha={image.build_info.git_sha if image.build_info else None!r}",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
