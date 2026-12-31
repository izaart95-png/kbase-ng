"""Tests for repository tooling: gh_sync.py scope/hygiene and ci_checks.py."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
FRAMEWORK_DIR = TESTS_DIR.parent
REPO_ROOT = FRAMEWORK_DIR.parent
TOOLS_DIR = REPO_ROOT / "tools"
sys.path.insert(0, str(TOOLS_DIR))
sys.path.insert(0, str(FRAMEWORK_DIR))

import ci_checks  # noqa: E402
import gh_sync  # noqa: E402

STUB_SOURCE = REPO_ROOT / "build" / "phase2" / "kbase_ng_stub.c"
ACCEPTED_KO = REPO_ROOT / "build" / "phase2" / "out" / "kbase_ng_stub.ko"
NG_SOURCE = REPO_ROOT / "build" / "phase3" / "kbase_ng.c"
NG_KO_CANDIDATES = (
    REPO_ROOT / "build" / "phase3" / "out" / "kbase_ng.ko",
    REPO_ROOT / "build" / "phase3" / "emulation" / "evidence" / "tmp" / "opencode"
    / "optionc" / "rootfs" / "kbase_ng.ko",
)
NG_KO = next((p for p in NG_KO_CANDIDATES if p.exists()), None)


class GhSyncScopeTests(unittest.TestCase):
    def test_excludes_secrets_artifacts_and_binaries(self):
        excluded = [
            ".env",
            ".env.local",
            "artifacts/mali_csffw.bin",
            "framework/kbase_ng_sim/__pycache__/x.pyc",
            "build/phase2/out/kbase_ng_stub.ko",
            "build/phase2/quarantine/x.ko",
            "build/phase3/out/kbase_ng.ko",
            "build/phase3/out/kbase_ng.o",
            "build/phase3/quarantine/x.ko",
            "build/phase3/emulation/evidence/README.md",
            "build/phase3/emulation/evidence/tmp/opencode/diag/target/Image",
            "locks/adb.lock",
            "worklog/agents/a.md",
            "foo/bar.o",
            "tools/__pycache__/x.pyc",
            "scripts/x.swp",
            ".git/config",
        ]
        for rel in excluded:
            with self.subTest(rel=rel):
                self.assertFalse(gh_sync.should_include(rel))

    def test_includes_sources_docs_and_workflow(self):
        included = [
            "PLAN.md",
            "soul.md",
            "STATE.md",
            "framework/kbase_ng_sim/firmware.py",
            "framework/tests/test_tools.py",
            "tools/gh_sync.py",
            "build/phase2/kbase_ng_stub.c",
            "build/phase2/build_stub.sh",
            "build/phase3/kbase_ng.c",
            "build/phase3/kbase_ng.mod.c",
            "build/phase3/build_ng.sh",
            "build/phase3/module.lds",
            ".github/workflows/ci.yml",
            ".gitignore",
            "ci/kheaders.tar.gz",
            "ci/README.md",
            "specs/uapi-v0.md",
            "analysis/phase3/plan.md",
            "symbols/mali-kbase-funcs.tsv",
        ]
        for rel in included:
            with self.subTest(rel=rel):
                self.assertTrue(gh_sync.should_include(rel))

    def test_collect_scope_has_no_secrets(self):
        files = gh_sync.collect_files(REPO_ROOT)
        rels = [rel for rel, _ in files]
        self.assertTrue(rels)
        self.assertNotIn(".env", rels)
        for rel in rels:
            self.assertFalse(rel.startswith("artifacts/"), rel)
            self.assertNotIn("__pycache__", rel, rel)
            self.assertFalse(rel.endswith((".ko", ".o", ".pyc")), rel)

    def test_public_scope_excludes_confidential_material(self):
        rels = [rel for rel, _ in gh_sync.collect_public_files(REPO_ROOT)]
        self.assertTrue(rels)
        for rel in (
            "WORKLOG.md",
            "EVIDENCE.md",
            "STATE.md",
            "PLAN.md",
            "DECISIONS.md",
            "analysis/phase3/plan.md",
            "symbols/mali-kbase-funcs.tsv",
            "specs/uapi-v0.md",
            "specs/phase3-pm.md",
            "tools/stage-c-ondevice.sh",
            ".env",
            "artifacts/mali_csffw.bin",
        ):
            with self.subTest(rel=rel):
                self.assertNotIn(rel, rels)
        for rel in rels:
            data = (REPO_ROOT / rel).read_bytes()
            for rx, label in gh_sync.CONFIDENTIAL_PATTERNS:
                with self.subTest(rel=rel, label=label):
                    self.assertIsNone(rx.search(data))

    def test_public_scope_includes_ci_and_framework(self):
        rels = {rel for rel, _ in gh_sync.collect_public_files(REPO_ROOT)}
        for rel in (
            "README.md",
            "soul.md",
            ".github/workflows/ci.yml",
            "ci/kheaders.tar.gz",
            "framework/kbase_ng_sim/mmu.py",
            "framework/tests/test_mmu.py",
            "build/phase2/kbase_ng_stub.c",
            "build/phase3/kbase_ng.c",
            "build/phase3/kbase_ng.mod.c",
            "build/phase3/build_ng.sh",
            "build/phase3/module.lds",
            "tools/ci_checks.py",
            "tools/gh_sync.py",
        ):
            with self.subTest(rel=rel):
                self.assertIn(rel, rels)

    def test_secret_regex_matches_tokens(self):
        self.assertIsNotNone(gh_sync.SECRET_RE.search(b"GHP=ghp_" + b"A" * 36))
        self.assertIsNotNone(gh_sync.SECRET_RE.search(b"github_pat_" + b"B" * 40))
        self.assertIsNone(gh_sync.SECRET_RE.search(b"ghp_short"))


class CiChecksTests(unittest.TestCase):
    def test_secret_scanner_patterns(self):
        for blob in (
            b"ghp_" + b"A" * 36,
            b"github_pat_" + b"B" * 30,
            b"gho_" + b"C" * 30,
            b"-----BEGIN " + b"RSA PRIVATE KEY-----",
            b"AKIA" + b"ABCDEFGHIJKLMNOP",
        ):
            hits = [label for rx, label in ci_checks.SECRET_PATTERNS if rx.search(blob)]
            self.assertTrue(hits, blob)

    def test_stub_source_static_gate_passes(self):
        self.assertEqual(ci_checks.check_stub_source(), [])

    def test_ng_source_static_gate_passes(self):
        self.assertEqual(ci_checks.check_ng_source(), [])

    def test_ng_mod_source_crc_table_matches(self):
        self.assertEqual(ci_checks.check_ng_mod_source(), [])
        self.assertEqual(len(ci_checks.NG_VERSION_CRCS), 50)
        self.assertEqual(len(ci_checks.NG_ALLOWED_IMPORTS), 49)
        self.assertEqual(
            set(ci_checks.NG_VERSION_CRCS) - {"module_layout"},
            set(ci_checks.NG_ALLOWED_IMPORTS),
        )

    def test_ng_source_rejects_forbidden_snippets(self):
        snippets = [
            "static void f(void *b) { writel(1, b + 0x100); }",
            "static int g(void) { return request_irq(1, h, 0, \"x\", NULL); }",
            "static void i(void) { mtk_dvfs_init(NULL); }",
            "static void j(void) { request_mem_region(0, 0x100, \"x\"); }",
            "static void k(void) { iowrite32(1, base); }",
        ]
        for src in snippets:
            with self.subTest(src=src):
                self.assertTrue(ci_checks.scan_ng_source(src), src)

    def test_hygiene_scope_clean(self):
        self.assertEqual(ci_checks.check_hygiene(), [])

    @unittest.skipUnless(ACCEPTED_KO.exists(), "accepted stub module not present (CI)")
    def test_accepted_stub_module_check(self):
        self.assertEqual(ci_checks.check_module(ACCEPTED_KO), [])

    @unittest.skipUnless(NG_KO is not None, "built kbase_ng.ko not present (CI)")
    def test_ng_module_check(self):
        self.assertEqual(ci_checks.check_ng_module(NG_KO), [])
        versions = ci_checks.parse_versions(NG_KO.read_bytes())
        self.assertEqual(versions, ci_checks.NG_VERSION_CRCS)

    @unittest.skipUnless(STUB_SOURCE.exists(), "stub source not present")
    def test_forbidden_source_fails_static_gate(self):
        from kbase_ng_sim import safety

        snippets = [
            "static int f(void) { return request_firmware(&fw, \"x\", dev); }",
            "static void *p = dma_alloc_coherent(dev, 4096, &d, GFP_KERNEL);",
            "static void g(void) { writel(1, base + MCU_CONTROL); }",
            "static void h(void) { enable_irq(irq); }",
            "static void i(void) { iommu_map(dom, iova, pa, 4096, 0); }",
            "static void j(void) { writel(1, base + DOORBELL); }",
        ]
        for src in snippets:
            with self.subTest(src=src):
                self.assertTrue(safety.scan_dma_primitives(src, stage="m3.1"), src)

    def test_elf_parser_rejects_non_elf(self):
        with self.assertRaises(ci_checks.ElfError):
            ci_checks.parse_elf64(b"not an elf" * 10)


if __name__ == "__main__":
    unittest.main()
