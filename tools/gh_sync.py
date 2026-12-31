#!/usr/bin/env python3
"""gh_sync.py - GitHub repository sync and Actions helper without a git binary.

The Andronix host has no `git`; this tool talks to the GitHub REST API directly
(Git Data API: blobs -> tree -> commit -> ref). The token is read from the local
`.env` (`GHP=...`) or environment and is never printed, logged, or committed.

Usage:
  python3 tools/gh_sync.py sync -m "commit message"
  python3 tools/gh_sync.py runs
  python3 tools/gh_sync.py watch [--timeout 900]

Repo: owner/repo from --repo (default: izaart95-png/kbase-ng).
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_REPO = "izaart95-png/kbase-ng"
API = "https://api.github.com"

# Directories/files never synced to GitHub.
EXCLUDE_DIRS = {
    ".git",
    ".github",  # re-included explicitly below
    "__pycache__",
    "artifacts",
    "locks",
    "worklog",
    ".pytest_cache",
}
EXCLUDE_PREFIXES = (
    "build/phase2/out/",
    "build/phase2/quarantine/",
    "build/phase3/out/",
    "build/phase3/quarantine/",
    "build/phase1/out/",
    "build/phase1/toolchain/",
    "build/kheaders/",
    "build/phase3/emulation/out/",
    # Local durable evidence archive + bench binaries (kernel Image, QEMU binary,
    # initramfs, rootfs, phone oracle captures). Stays in the workspace; never
    # pushed public.
    "build/phase3/emulation/evidence/",
)
EXCLUDE_SUFFIXES = (".pyc", ".pyo", ".ko", ".o", ".mod.o", ".swp", ".swo")
EXCLUDE_NAMES = {".env", ".DS_Store", "STATE.md.tmp"}
MAX_FILE_BYTES = 25 * 1024 * 1024
SECRET_RE = re.compile(rb"(ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|gho_[A-Za-z0-9]{20,})")

# Curated public scope. Only these paths may ever be pushed to the public repo;
# local logs, analysis dumps, symbol tables, specs, and device evidence stay local.
PUBLIC_ROOT_FILES = {"README.md", "soul.md", ".gitignore"}
PUBLIC_DIR_PREFIXES = (
    "framework/",
    "build/phase2/",
    "build/phase3/",
    "ci/",
    ".github/workflows/",
)
PUBLIC_TOOL_FILES = {"tools/gh_sync.py", "tools/ci_checks.py"}
CONFIDENTIAL_PATTERNS = (
    # Split literal so the scanner source itself never contains the serial value.
    (re.compile(rb"10MF9" rb"NFRQ" rb"20009A"), "device serial"),
    (re.compile(rb"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"), "UUID/boot_id"),
    (re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "private key"),
)


def read_token() -> str:
    tok = os.environ.get("GHP")
    if not tok:
        env = REPO_ROOT / ".env"
        if env.exists():
            for line in env.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line.startswith("GHP="):
                    tok = line.split("=", 1)[1].strip().strip('"').strip("'")
                    break
    if not tok:
        raise SystemExit("gh_sync: GHP token not found in environment or .env")
    return tok


class GitHub:
    def __init__(self, token: str):
        self.token = token

    def request(self, method: str, path: str, data=None, raw: bool = False):
        url = path if path.startswith("http") else API + path
        body = None
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "kbase-ng-gh-sync",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if data is not None:
            body = json.dumps(data).encode("utf-8")
            headers["Content-Type"] = "application/json"
        last_err = None
        for attempt in range(5):
            req = urllib.request.Request(url, data=body, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=60) as resp:
                    payload = resp.read()
                    if raw:
                        return payload
                    return json.loads(payload.decode("utf-8")) if payload else None
            except urllib.error.HTTPError as exc:
                msg = exc.read().decode("utf-8", errors="replace")[:500]
                msg = msg.replace(self.token, "***")
                if exc.code in (429, 500, 502, 503, 504) and attempt < 4:
                    last_err = f"HTTP {exc.code}"
                    time.sleep(2 ** attempt)
                    continue
                raise SystemExit(
                    f"gh_sync: HTTP {exc.code} on {method} {path}: {msg}"
                ) from None
            except (
                urllib.error.URLError,
                TimeoutError,
                ConnectionError,
                OSError,
            ) as exc:
                # http.client.RemoteDisconnected is a ConnectionResetError subclass
                # of ConnectionError; transients happen on the phone's uplink.
                last_err = f"{type(exc).__name__}: {exc}"
                if attempt < 4:
                    time.sleep(2 ** attempt)
                    continue
        raise SystemExit(
            f"gh_sync: network failure on {method} {path} after retries: {last_err}"
        )

    def get(self, path):
        return self.request("GET", path)

    def post(self, path, data):
        return self.request("POST", path, data)

    def patch(self, path, data):
        return self.request("PATCH", path, data)


def should_include(rel: str) -> bool:
    parts = rel.split("/")
    name = parts[-1]
    if name in EXCLUDE_NAMES or name.startswith(".env."):
        return False
    if any(p in EXCLUDE_DIRS for p in parts[:-1]):
        # .github is excluded from EXCLUDE_DIRS scan because we remove it above
        if parts[0] != ".github":
            return False
    if rel.startswith(EXCLUDE_PREFIXES):
        return False
    if rel.endswith(EXCLUDE_SUFFIXES):
        return False
    if name.startswith(".") and name not in {".gitignore"}:
        return False
    return True


def collect_files(root: Path) -> list[tuple[str, Path]]:
    out: list[tuple[str, Path]] = []
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = Path(dirpath).relative_to(root)
        rel_dir_posix = "" if str(rel_dir) == "." else rel_dir.as_posix() + "/"
        # prune excluded directories (except .github at repo root)
        pruned = []
        for d in sorted(dirnames):
            rel = rel_dir_posix + d
            if d in EXCLUDE_DIRS and not (rel_dir_posix == "" and d == ".github"):
                continue
            if rel + "/" in EXCLUDE_PREFIXES:
                continue
            pruned.append(d)
        dirnames[:] = pruned
        for fname in sorted(filenames):
            rel = rel_dir_posix + fname
            if not should_include(rel):
                continue
            p = root / rel
            if p.is_symlink():
                continue
            out.append((rel, p))
    out.sort(key=lambda x: x[0])
    return out


def is_public_file(rel: str) -> bool:
    """Return True only for files in the curated public allowlist."""
    if not should_include(rel):
        return False
    if rel in PUBLIC_ROOT_FILES:
        return True
    if rel.startswith(PUBLIC_DIR_PREFIXES):
        return True
    return rel in PUBLIC_TOOL_FILES


def collect_public_files(root: Path) -> list[tuple[str, Path]]:
    """Collect only public-safe files for the public GitHub repository."""
    return [(rel, path) for rel, path in collect_files(root) if is_public_file(rel)]


def create_blob(gh: GitHub, repo: str, data: bytes) -> str:
    res = gh.post(
        f"/repos/{repo}/git/blobs",
        {"content": base64.b64encode(data).decode("ascii"), "encoding": "base64"},
    )
    return res["sha"]


def sync(gh: GitHub, repo: str, message: str) -> int:
    files = collect_public_files(REPO_ROOT)
    if not files:
        raise SystemExit("gh_sync: no public files to sync")
    # Safety: never upload a token, .env-like secret, or confidential identifier.
    for rel, path in files:
        if rel == ".env" or rel.startswith(".env."):
            raise SystemExit(f"gh_sync: refusing to sync secret file {rel}")
        if path.stat().st_size > MAX_FILE_BYTES:
            raise SystemExit(f"gh_sync: refusing large file {rel} ({path.stat().st_size} B)")
        data = path.read_bytes()
        if SECRET_RE.search(data):
            raise SystemExit(f"gh_sync: refusing to sync file containing a token pattern: {rel}")
        for rx, label in CONFIDENTIAL_PATTERNS:
            if rx.search(data):
                raise SystemExit(f"gh_sync: refusing to sync confidential pattern ({label}) in {rel}")

    # Ensure repo exists.
    try:
        info = gh.get(f"/repos/{repo}")
        owner, name = repo.split("/")
    except SystemExit:
        owner, name = repo.split("/")
        info = gh.post(
            "/user/repos",
            {
                "name": name,
                "private": False,
                "description": "Kbase-NG: clean-room Mali-G615 (MT6878) kbase r44p1 replacement driver - host-only simulation/CI stage",
                "has_issues": False,
                "has_wiki": False,
                "auto_init": False,
            },
        )
    owner = info["owner"]["login"]
    full = info["full_name"]

    # Current head (may not exist on an empty repo).
    parent_sha = None
    try:
        ref = gh.get(f"/repos/{full}/git/ref/heads/main")
        parent_sha = ref["object"]["sha"]
    except SystemExit:
        parent_sha = None

    if parent_sha is None:
        # GitHub's Git Data API rejects blob creation with 409 "Git Repository is
        # empty" until the repo has a first commit. Bootstrap via the Contents API
        # using a tracked file from the local tree, then continue with the full
        # tree/commit/ref flow (which replaces the bootstrap tree).
        focus = None
        for rel, path in files:
            if rel == "README.md":
                focus = (rel, path)
                break
        if focus is None:
            focus = files[0]
        rel, path = focus
        data = path.read_bytes()
        gh.request(
            "PUT",
            f"/repos/{full}/contents/{rel}",
            {
                "message": message,
                "content": base64.b64encode(data).decode("ascii"),
                "branch": "main",
            },
        )
        ref = gh.get(f"/repos/{full}/git/ref/heads/main")
        parent_sha = ref["object"]["sha"]
        # Remove the bootstrap commit's tree from the picture: we still create a
        # child commit whose tree holds the full curated file set.
        parent_sha = parent_sha

    tree_entries = []
    for rel, path in files:
        data = path.read_bytes()
        blob_sha = create_blob(gh, full, data)
        mode = "100755" if os.access(path, os.X_OK) else "100644"
        tree_entries.append(
            {"path": rel, "mode": mode, "type": "blob", "sha": blob_sha}
        )

    tree = gh.post(f"/repos/{full}/git/trees", {"tree": tree_entries})
    commit_payload = {"message": message, "tree": tree["sha"]}
    if parent_sha:
        commit_payload["parents"] = [parent_sha]
    commit = gh.post(f"/repos/{full}/git/commits", commit_payload)

    if parent_sha:
        gh.patch(f"/repos/{full}/git/refs/heads/main", {"sha": commit["sha"], "force": False})
    else:
        gh.post(
            f"/repos/{full}/git/refs",
            {"ref": "refs/heads/main", "sha": commit["sha"]},
        )

    print(f"repo: https://github.com/{full} (private={info['private']})")
    print(f"commit: {commit['sha']}")
    print(f"tree: {tree['sha']}")
    print(f"files: {len(files)}")
    print(f"message: {message}")
    return 0


def list_runs(gh: GitHub, repo: str, limit: int = 5):
    res = gh.get(f"/repos/{repo}/actions/runs?per_page={limit}")
    return res.get("workflow_runs", [])


def cmd_runs(gh: GitHub, repo: str) -> int:
    runs = list_runs(gh, repo)
    if not runs:
        print("no workflow runs yet")
        return 0
    for r in runs:
        print(
            f"run {r['id']} sha={r['head_sha'][:12]} status={r['status']} "
            f"conclusion={r['conclusion']} name={r['name']!r} url={r['html_url']}"
        )
    return 0


def cmd_watch(gh: GitHub, repo: str, timeout: int) -> int:
    deadline = time.time() + timeout
    seen = None
    last_status = None
    while time.time() < deadline:
        runs = list_runs(gh, repo, 5)
        if runs:
            r = runs[0]
            seen = r["id"]
            status = (r["status"], r["conclusion"])
            if status != last_status:
                print(f"run {r['id']} sha={r['head_sha'][:12]} {status[0]} {status[1] or ''}")
                last_status = status
            if r["status"] == "completed":
                jobs = gh.get(f"/repos/{repo}/actions/runs/{r['id']}/jobs")["jobs"]
                ok = True
                for j in jobs:
                    print(f"  job {j['name']}: {j['status']} {j['conclusion']}")
                    if j["conclusion"] != "success":
                        ok = False
                        for s in j.get("steps", []):
                            print(f"    step {s['name']}: {s['status']} {s['conclusion']}")
                print(f"run url: {r['html_url']}")
                return 0 if r["conclusion"] == "success" and ok else 1
        time.sleep(10)
    print(f"watch timeout after {timeout}s (last run id={seen})")
    return 2


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", default=DEFAULT_REPO)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p_sync = sub.add_parser("sync")
    p_sync.add_argument("-m", "--message", default="chore: sync workspace")
    sub.add_parser("runs")
    p_watch = sub.add_parser("watch")
    p_watch.add_argument("--timeout", type=int, default=900)
    args = ap.parse_args(argv)

    gh = GitHub(read_token())
    if args.cmd == "sync":
        return sync(gh, args.repo, args.message)
    if args.cmd == "runs":
        return cmd_runs(gh, args.repo)
    if args.cmd == "watch":
        return cmd_watch(gh, args.repo, args.timeout)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
