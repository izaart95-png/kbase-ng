"""Unit tests for host-only static source/repo gates (safety.py)."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
FRAMEWORK_DIR = TESTS_DIR.parent
REPO_ROOT = FRAMEWORK_DIR.parent
sys.path.insert(0, str(FRAMEWORK_DIR))

from kbase_ng_sim import safety  # noqa: E402

STUB = REPO_ROOT / "build" / "phase2" / "kbase_ng_stub.c"


class TestStripCCommentsAndStrings(unittest.TestCase):
    def test_line_and_block_comments_removed_line_numbers_kept(self):
        src = (
            "int a; // request_firmware\n"
            "/* dma_alloc_coherent\n"
            "   still comment */\n"
            "int b;\n"
        )
        out = safety.strip_c_comments_and_strings(src)
        self.assertEqual(len(out), len(src))
        self.assertEqual(out.count("\n"), src.count("\n"))
        self.assertNotIn("request_firmware", out)
        self.assertNotIn("dma_alloc_coherent", out)
        self.assertNotIn("still comment", out)
        self.assertIn("int a;", out)
        self.assertIn("int b;", out)
        self.assertEqual(out.splitlines()[3], "int b;")

    def test_strings_and_chars_removed_with_escapes(self):
        src = (
            'const char *s = "request_firmware \\" dma_alloc_coherent";\n'
            "char c = '\"'; int x = 1;\n"
            "const char *t = \"/* not a comment */\";\n"
            "int y = 2; // tail\n"
        )
        out = safety.strip_c_comments_and_strings(src)
        self.assertEqual(len(out), len(src))
        self.assertEqual(out.count("\n"), src.count("\n"))
        self.assertNotIn("request_firmware", out)
        self.assertNotIn("dma_alloc_coherent", out)
        self.assertNotIn("not a comment", out)
        self.assertIn("int x = 1;", out)
        self.assertIn("int y = 2;", out)

    def test_comment_markers_inside_strings_do_not_start_comments(self):
        src = 'const char *s = "// not comment"; int keep_me = 1;\n'
        out = safety.strip_c_comments_and_strings(src)
        self.assertIn("int keep_me = 1;", out)

    def test_line_splice_continues_line_comment(self):
        src = "int a; // comment \\\nrequest_firmware\nint b;\n"
        out = safety.strip_c_comments_and_strings(src)
        self.assertNotIn("request_firmware", out)
        self.assertIn("int b;", out)
        self.assertEqual(out.count("\n"), src.count("\n"))

    def test_unterminated_block_comment_consumes_to_eof(self):
        src = "int a;\n/* request_firmware\n"
        out = safety.strip_c_comments_and_strings(src)
        self.assertNotIn("request_firmware", out)
        self.assertEqual(out.count("\n"), src.count("\n"))

    def test_non_string_rejected(self):
        with self.assertRaises(TypeError):
            safety.strip_c_comments_and_strings(b"int a;")


class TestScanDmaPrimitives(unittest.TestCase):
    def test_accepted_stub_passes(self):
        if not STUB.is_file():
            self.skipTest(f"accepted stub missing: {STUB}")
        source = STUB.read_text(encoding="utf-8")
        stripped = safety.strip_c_comments_and_strings(source)
        self.assertIn("platform_get_irq_byname", stripped)
        self.assertIn("gpufreq_power_control", stripped)
        violations = safety.scan_dma_primitives(source)
        self.assertEqual(
            violations,
            [],
            msg=[(v.rule, v.line, v.match) for v in violations],
        )

    def test_forbidden_table_exposed_with_reasons(self):
        rules = safety.DMA_PRIMITIVE_RULES
        self.assertIs(safety.FORBIDDEN_PATTERNS, rules)
        self.assertGreaterEqual(len(rules), 10)
        for rule in rules:
            self.assertTrue(rule.rule)
            self.assertTrue(rule.category)
            self.assertTrue(rule.pattern)
            self.assertTrue(rule.reason)
        categories = {r.category for r in rules}
        for expected in (
            "firmware",
            "dma_api",
            "iommu_smmu",
            "mmu",
            "ate_pagetable",
            "mcu_master",
            "doorbell",
            "irq",
            "of_dma",
            "scatterlist",
        ):
            self.assertIn(expected, categories)

    def test_each_forbidden_category_fails(self):
        cases = {
            "firmware": [
                'request_firmware("mali_csffw.bin");',
                'request_firmware_direct("mali_csffw.bin");',
                "int firmware_load_blob(void);",
            ],
            "dma_api": [
                "dma_alloc_coherent(dev, 4096, &pa, GFP_KERNEL);",
                "dma_map_single(dev, ptr, len, DMA_TO_DEVICE);",
                "dma_unmap_single(dev, addr, len, DMA_TO_DEVICE);",
                "dma_sync_single_for_device(dev, addr, len, DMA_TO_DEVICE);",
                "dma_set_mask(dev, mask);",
                "dma_buf_attach(dmabuf, dev);",
                "dma_fence_put(fence);",
            ],
            "iommu_smmu": [
                "iommu_map(domain, iova, pa, size, prot);",
                "arm_smmu_device_probe(pdev);",
            ],
            "mmu": [
                "kbase_mmu_init(kbdev, &mmu);",
                "writel(val, base + MMU_AS_OFFSET);",
                "mmu_insert_pages_no_flush(kbdev, as, va, pages);",
            ],
            "ate_pagetable": [
                "ATE_WRITE(entry, pa);",
                "write_ate_entry(entry, pa);",
                "kbase_ate_encode(entry, pa);",
            ],
            "mcu_master": [
                "writel(1, base + MCU_CONTROL);",
                "writel(1, base + MCU_CNTRL);",
                "kbase_csf_firmware_enable_mcu(kbdev);",
                "mcu_enable_write(1);",
                "master_enable_set(1);",
            ],
            "doorbell": [
                "kbase_csf_ring_csg_doorbell(kbdev);",
                "DOORBELL_0 = 1;",
            ],
            "irq": [
                'request_irq(irq, handler, 0, "mali", dev);',
                "request_threaded_irq(irq, h, t, 0, name, dev);",
                "enable_irq(irq);",
                "devm_request_irq(dev, irq, h, 0, name, data);",
            ],
            "of_dma": [
                "of_dma_configure(dev, np, true);",
            ],
            "scatterlist": [
                "sg_alloc_table(&tbl, n, GFP_KERNEL);",
                "sg_map(&sgl, 0, 1);",
            ],
        }
        for category, snippets in cases.items():
            for snippet in snippets:
                with self.subTest(category=category, snippet=snippet):
                    violations = safety.scan_dma_primitives(snippet + "\n")
                    self.assertTrue(violations, msg=f"no violation for {snippet!r}")
                    self.assertIn(category, {v.category for v in violations})
                    self.assertTrue(all(v.line == 1 for v in violations))
                    self.assertTrue(all(v.reason for v in violations))

    def test_comments_and_strings_do_not_trigger(self):
        src = (
            "/* request_firmware dma_alloc_coherent kbase_mmu_init */\n"
            '// request_irq enable_irq doorbell\n'
            'const char *s = "request_firmware dma_map_single MMU_AS";\n'
            "int ok = 1;\n"
        )
        self.assertEqual(safety.scan_dma_primitives(src), [])

    def test_line_number_reported_after_comments(self):
        src = "/* header\n   comment */\nint x;\nrequest_irq(1, 2, 3, 4, 5);\n"
        violations = safety.scan_dma_primitives(src)
        self.assertTrue(violations)
        self.assertEqual(violations[0].line, 4)
        self.assertEqual(violations[0].match, "request_irq")

    def test_allowlist_permits_explicit_token(self):
        src = "request_irq(irq, h, 0, name, dev);\n"
        self.assertTrue(safety.scan_dma_primitives(src))
        self.assertEqual(
            safety.scan_dma_primitives(src, allowlist={"request_irq"}), []
        )
        self.assertTrue(
            safety.scan_dma_primitives(src, allowlist={"something_else"})
        )

    def test_allowed_record_only_irq_lookup_not_flagged(self):
        src = (
            "int irq = platform_get_irq_byname(pdev, \"JOB\");\n"
            "int ret = gpufreq_power_control(1);\n"
        )
        self.assertEqual(safety.scan_dma_primitives(src), [])

    def test_unsupported_stage_rejected(self):
        with self.assertRaises(ValueError):
            safety.scan_dma_primitives("int x;", stage="m3.2")


class TestRepoHygiene(unittest.TestCase):
    def test_dotenv_paths_rejected(self):
        for path in (
            ".env",
            "config/.env",
            ".env.local",
            "deploy/.env.production",
            "sub/.ENV",
        ):
            with self.subTest(path=path):
                violations = safety.check_repo_hygiene([path])
                self.assertTrue(violations)
                self.assertIn("dotenv", {v.category for v in violations})

    def test_dotenv_file_is_not_read(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / ".env"
            p.write_text("TOKEN=ghp_" + "A" * 30 + "\n", encoding="utf-8")
            violations = safety.check_repo_hygiene([str(p)])
            self.assertEqual(len(violations), 1)
            self.assertEqual(violations[0].category, "dotenv")

    def test_artifacts_contents_rejected(self):
        violations = safety.check_repo_hygiene(["artifacts/mali_csffw.bin"])
        self.assertIn("artifacts", {v.category for v in violations})
        self.assertEqual(safety.check_repo_hygiene(["artifacts"]), [])

    def test_ko_binary_rejected(self):
        violations = safety.check_repo_hygiene(["build/phase3/kbase_ng.ko"])
        self.assertIn("ko_binary", {v.category for v in violations})

    def test_pycache_rejected(self):
        for path in (
            "framework/kbase_ng_sim/__pycache__/firmware.cpython-312.pyc",
            "framework/tests/__pycache__",
            "stray.pyc",
        ):
            with self.subTest(path=path):
                violations = safety.check_repo_hygiene([path])
                self.assertIn("pycache", {v.category for v in violations})

    def test_git_internals_rejected(self):
        for path in (".git/config", ".git/objects/ab/cdef", "repo/.git/HEAD"):
            with self.subTest(path=path):
                violations = safety.check_repo_hygiene([path])
                self.assertIn("git_internal", {v.category for v in violations})

    def test_secret_patterns_rejected_in_content(self):
        with tempfile.TemporaryDirectory() as td:
            classic = Path(td) / "notes.txt"
            classic.write_text(
                "line one\n" + "token=ghp_" + "A1b2C3d4E5" * 3 + "\n",
                encoding="utf-8",
            )
            violations = safety.check_repo_hygiene([str(classic)])
            self.assertTrue(violations)
            self.assertEqual(violations[0].category, "secret")
            self.assertEqual(violations[0].line, 2)
            self.assertTrue(violations[0].match.startswith("ghp_"))

            fine = Path(td) / "notes2.txt"
            fine.write_text(
                "x " + "github_pat_" + "11ABCDEFG_exampletoken y\n", encoding="utf-8"
            )
            violations = safety.check_repo_hygiene([str(fine)])
            self.assertTrue(violations)
            self.assertEqual(violations[0].category, "secret")

    def test_clean_files_and_missing_paths_pass(self):
        with tempfile.TemporaryDirectory() as td:
            clean = Path(td) / "clean.py"
            clean.write_text("print('hello')\n", encoding="utf-8")
            self.assertEqual(
                safety.check_repo_hygiene(
                    [str(clean), "README.md", "framework/kbase_ng_sim/safety.py"]
                ),
                [],
            )
            short = Path(td) / "short.txt"
            short.write_text("ghp_short\n", encoding="utf-8")
            self.assertEqual(safety.check_repo_hygiene([str(short)]), [])


class TestAllowedImports(unittest.TestCase):
    def test_unexpected_sorted(self):
        symbols = {"z_import", "a_import", "allowed_one", "m_import"}
        allowed = {"allowed_one", "allowed_two"}
        self.assertEqual(
            safety.check_allowed_imports(symbols, allowed),
            ["a_import", "m_import", "z_import"],
        )

    def test_all_allowed_returns_empty(self):
        self.assertEqual(
            safety.check_allowed_imports({"a", "b"}, {"a", "b", "c"}), []
        )

    def test_empty_symbols(self):
        self.assertEqual(safety.check_allowed_imports(set(), {"a"}), [])


class TestFreezeList(unittest.TestCase):
    def test_exact_d19_list_passes(self):
        self.assertEqual(len(safety.D19_FREEZE_MOUNTS), 8)
        self.assertEqual(
            set(safety.D19_FREEZE_MOUNTS),
            {
                "/data",
                "/metadata",
                "/logdata",
                "/mnt/vendor/persist",
                "/mnt/vendor/nvdata",
                "/mnt/vendor/nvcfg",
                "/mnt/vendor/protect_f",
                "/mnt/vendor/protect_s",
            },
        )
        self.assertEqual(safety.check_freeze_list(safety.D19_FREEZE_MOUNTS), [])
        self.assertEqual(
            safety.check_freeze_list(tuple(reversed(safety.D19_FREEZE_MOUNTS))), []
        )

    def test_missing_mount_rejected(self):
        errors = safety.check_freeze_list(safety.D19_FREEZE_MOUNTS[:-1])
        self.assertTrue(errors)
        self.assertTrue(any("/mnt/vendor/protect_s" in e for e in errors))

    def test_extra_mount_rejected(self):
        errors = safety.check_freeze_list(
            list(safety.D19_FREEZE_MOUNTS) + ["/system"]
        )
        self.assertTrue(errors)
        self.assertTrue(any("/system" in e for e in errors))

    def test_duplicate_rejected(self):
        errors = safety.check_freeze_list(
            list(safety.D19_FREEZE_MOUNTS) + ["/data"]
        )
        self.assertTrue(errors)
        self.assertTrue(any("duplicate" in e for e in errors))

    def test_bad_input_rejected(self):
        self.assertTrue(safety.check_freeze_list(None))
        self.assertTrue(safety.check_freeze_list("/data"))
        self.assertTrue(safety.check_freeze_list(["/data", 3]))


if __name__ == "__main__":
    unittest.main()
