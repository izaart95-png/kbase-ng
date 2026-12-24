"""Unit tests for the D19 single-device containment orchestrator model."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
FRAMEWORK_DIR = TESTS_DIR.parent
sys.path.insert(0, str(FRAMEWORK_DIR))

from kbase_ng_sim.orchestrator import (  # noqa: E402
    DMA_SUBSTEPS,
    D19Orchestrator,
    D19Plan,
    MockHost,
    OUTCOME_ABORTED,
    OUTCOME_FAIL_REQUIRES_OPERATOR,
    OUTCOME_PASS,
    OUTCOME_REBOOT_ONLY,
    OUTCOMES,
    POST_BOOT_REQUIRED_CHECKS,
)
from kbase_ng_sim.safety import D19_FREEZE_MOUNTS  # noqa: E402


def run_default(host=None, plan=None):
    host = MockHost() if host is None else host
    report = D19Orchestrator(host).run(plan)
    return host, report


def event_seqs(report, name, **detail_match):
    seqs = []
    for entry in report["events"]:
        if entry["event"] != name:
            continue
        detail = entry["detail"]
        if all(detail.get(k) == v for k, v in detail_match.items()):
            seqs.append(entry["seq"])
    return seqs


class BaseD19Test(unittest.TestCase):
    def assertClean(self, host, report):
        # report must be JSON-serializable as-is
        encoded = json.dumps(report)
        decoded = json.loads(encoded)
        self.assertEqual(decoded["outcome"], report["outcome"])
        self.assertIn(report["outcome"], OUTCOMES)
        # never thaw, never rmmod stock
        self.assertEqual(report["thaw_calls"], 0)
        self.assertEqual(report["orchestrator_thaw_calls"], 0)
        self.assertEqual(host.thaw_calls, 0)
        self.assertEqual(report["rmmod_stock_calls"], 0)
        self.assertEqual(host.rmmod_stock_calls, 0)
        # invariants audited clean
        self.assertEqual(report["invariant_violations"], [])
        self.assertTrue(report["invariants_ok"])
        self.assertIsInstance(report["events"], list)
        seqs = [e["seq"] for e in report["events"]]
        self.assertEqual(seqs, sorted(seqs))
        self.assertEqual(len(seqs), len(set(seqs)))


class TestHappyPath(BaseD19Test):
    def test_happy_path_reboot_only_pass_after_post_boot_verify(self):
        host, report = run_default()
        self.assertEqual(report["outcome"], OUTCOME_PASS)
        self.assertEqual(report["state"], "DONE_PASS")
        self.assertTrue(report["reboot"])
        self.assertTrue(report["reboot_required"])
        self.assertTrue(report["reboot_action_issued"])
        self.assertEqual(report["reboot_calls"], 1)
        self.assertEqual(host.reboots, 1)
        self.assertEqual(report["dmsw_auto_reboots"], 0)
        self.assertEqual(report["arm_count"], 1)
        self.assertEqual(host.armed_timeouts, [300])
        self.assertGreaterEqual(report["pet_count"], 6)
        self.assertEqual(report["pet_count"], host.pet_calls)
        self.assertEqual(report["disarm_count"], 0)
        self.assertEqual(host.disarm_calls, 0)
        self.assertEqual(report["freeze_mounts"], list(D19_FREEZE_MOUNTS))
        self.assertEqual(report["frozen_mounts"], list(D19_FREEZE_MOUNTS))
        self.assertEqual(report["verified_frozen"], list(D19_FREEZE_MOUNTS))
        self.assertEqual(report["dma_steps_attempted"], list(DMA_SUBSTEPS))
        self.assertEqual(report["dma_steps_completed"], list(DMA_SUBSTEPS))
        self.assertEqual(host.dma_done, list(DMA_SUBSTEPS))
        self.assertTrue(report["post_boot_ok"])
        self.assertTrue(report["post_boot_verify"]["ok"])
        for key in POST_BOOT_REQUIRED_CHECKS:
            self.assertTrue(report["post_boot_verify"][key])
        self.assertEqual(all(report["preflight"].values()), True)
        self.assertTrue(report["quiesce"]["ok"])
        self.assertEqual(report["quiesce"]["refcnt"], 1)
        self.assertLessEqual(report["max_pet_gap_s"], 60)
        self.assertTrue(all(g <= 60 for g in report["pet_gaps_s"]))
        self.assertClean(host, report)

    def test_event_ordering_arm_before_freeze_before_dma_reboot_verify(self):
        host, report = run_default()
        arm = event_seqs(report, "dmsw_arm")[0]
        freeze = event_seqs(report, "fsfreeze")[0]
        verify = event_seqs(report, "check_frozen")[0]
        dma = event_seqs(report, "dma_step")[0]
        reboot = event_seqs(report, "reboot")[0]
        post = event_seqs(report, "post_boot_verify")[0]
        self.assertLess(arm, freeze)
        self.assertLess(freeze, verify)
        self.assertLess(verify, dma)
        self.assertLess(dma, reboot)
        self.assertLess(reboot, post)
        # Host-level ordering and exact mount order.
        host_names = [e["event"] for e in host.events]
        self.assertLess(
            host_names.index("dmsw_armed"), host_names.index("fsfreeze")
        )
        frozen_order = [
            e["mount"] for e in host.events if e["event"] == "fsfreeze"
        ]
        self.assertEqual(frozen_order, list(D19_FREEZE_MOUNTS))
        # DMSW pet cadence from host timeline (armed -> pets while armed).
        last = None
        for entry in host.events:
            if entry["event"] == "dmsw_armed":
                last = entry["t"]
            elif entry["event"] == "dmsw_pet" and last is not None:
                self.assertLessEqual(entry["t"] - last, 60)
                last = entry["t"]

    def test_plan_sequence_form_accepted(self):
        host, report = run_default(plan=["a", "b", "c"])
        self.assertEqual(report["outcome"], OUTCOME_PASS)
        self.assertEqual(report["dma_steps_completed"], ["a", "b", "c"])
        self.assertClean(host, report)


class TestPreflightAndPreFreeze(BaseD19Test):
    def test_each_p0_precondition_missing_aborts_with_zero_actions(self):
        cases = (
            ("gate_approved", "gate", "P0_PREFLIGHT"),
            ("backup_verified", "backup", "P0_PREFLIGHT"),
            ("pendrive_verified", "pendrive", "P0_PREFLIGHT"),
            ("rehearsal_passed", "rehearsal", "P0_PREFLIGHT"),
        )
        for attr, step, phase in cases:
            with self.subTest(precondition=step):
                host = MockHost()
                setattr(host, attr, False)
                report = D19Orchestrator(host).run()
                self.assertEqual(report["outcome"], OUTCOME_ABORTED)
                self.assertEqual(report["state"], "DONE_ABORTED_PRE_FREEZE")
                self.assertEqual(report["failed_phase"], phase)
                self.assertEqual(report["failed_step"], step)
                self.assertFalse(report["reboot"])
                self.assertFalse(report["preflight"][step])
                self.assertEqual(host.stop_calls, 0)
                self.assertEqual(host.arm_calls, 0)
                self.assertEqual(host.freeze_calls, 0)
                self.assertEqual(report["freeze_attempts"], [])
                self.assertEqual(report["dma_steps_attempted"], [])
                self.assertEqual(host.reboots, 0)
                self.assertEqual(report["disarm_count"], 0)
                self.assertFalse(host.armed)
                self.assertEqual(host.thaw_calls, 0)
                self.assertClean(host, report)

    def test_ram_staging_failure_aborts_before_any_mutation(self):
        host = MockHost()
        host.ram_staged = False
        report = D19Orchestrator(host).run()
        self.assertEqual(report["outcome"], OUTCOME_ABORTED)
        self.assertEqual(report["failed_phase"], "P1_RAM_STAGING")
        self.assertEqual(report["failed_step"], "ram_staging")
        self.assertEqual(host.stop_calls, 0)
        self.assertEqual(host.arm_calls, 0)
        self.assertEqual(host.freeze_calls, 0)
        self.assertFalse(report["reboot"])
        self.assertClean(host, report)

    def test_quiesce_failures_abort_without_stop_or_freeze(self):
        cases = (
            ("fds", {"fds_zero": False}),
            ("refcnt_gt_1", {"refcnt": 2}),
            ("refcnt_zero", {"refcnt": 0}),
        )
        for label, attrs in cases:
            with self.subTest(case=label):
                host = MockHost()
                for key, value in attrs.items():
                    setattr(host, key, value)
                report = D19Orchestrator(host).run()
                self.assertEqual(report["outcome"], OUTCOME_ABORTED)
                self.assertEqual(report["failed_phase"], "P2_QUIESCE")
                self.assertFalse(report["quiesce"]["ok"])
                self.assertEqual(host.stop_calls, 0)
                self.assertEqual(host.arm_calls, 0)
                self.assertEqual(host.freeze_calls, 0)
                self.assertEqual(report["dma_steps_attempted"], [])
                self.assertFalse(report["reboot"])
                self.assertFalse(host.armed)
                self.assertClean(host, report)

    def test_arm_failure_disarms_and_aborts(self):
        host = MockHost()
        host.inject_failure("arm_dmsw")
        report = D19Orchestrator(host).run()
        self.assertEqual(report["outcome"], OUTCOME_ABORTED)
        self.assertEqual(report["failed_phase"], "P3_STOP_AND_ARM")
        self.assertEqual(report["failed_step"], "arm_dmsw")
        self.assertTrue(report["arm_attempted"])
        self.assertEqual(report["arm_count"], 0)
        self.assertEqual(host.stop_calls, 0)
        self.assertEqual(host.freeze_calls, 0)
        self.assertEqual(report["disarm_count"], 1)
        self.assertEqual(host.disarm_calls, 1)
        self.assertFalse(host.armed)
        self.assertFalse(report["reboot"])
        self.assertClean(host, report)

    def test_stop_services_failure_disarms_and_aborts(self):
        host = MockHost()
        host.inject_failure("stop_services")
        report = D19Orchestrator(host).run()
        self.assertEqual(report["outcome"], OUTCOME_ABORTED)
        self.assertEqual(report["failed_phase"], "P3_STOP_AND_ARM")
        self.assertEqual(report["failed_step"], "stop_services")
        self.assertEqual(report["arm_count"], 1)
        self.assertEqual(host.counts.get("stop_services"), 1)
        self.assertEqual(report["disarm_count"], 1)
        self.assertEqual(host.disarm_calls, 1)
        self.assertFalse(host.armed)
        self.assertEqual(host.freeze_calls, 0)
        self.assertEqual(report["freeze_attempts"], [])
        self.assertFalse(report["reboot"])
        self.assertClean(host, report)

    def test_pet_failure_before_freeze_disarms_and_aborts(self):
        host = MockHost()
        host.inject_failure("pet_dmsw")
        report = D19Orchestrator(host).run()
        self.assertEqual(report["outcome"], OUTCOME_ABORTED)
        self.assertEqual(report["failed_step"], "pet_dmsw")
        self.assertEqual(report["arm_count"], 1)
        self.assertEqual(host.counts.get("stop_services", 0), 0)
        self.assertEqual(host.freeze_calls, 0)
        self.assertEqual(report["disarm_count"], 1)
        self.assertFalse(host.armed)
        self.assertFalse(report["reboot"])
        self.assertClean(host, report)

    def test_sync_failure_aborts_without_freeze(self):
        host = MockHost()
        host.inject_failure("sync")
        report = D19Orchestrator(host).run()
        self.assertEqual(report["outcome"], OUTCOME_ABORTED)
        self.assertEqual(report["failed_phase"], "P4_SYNC_AND_FREEZE")
        self.assertEqual(report["failed_step"], "sync")
        self.assertEqual(report["freeze_attempts"], [])
        self.assertEqual(host.freeze_calls, 0)
        self.assertEqual(report["disarm_count"], 1)
        self.assertEqual(host.disarm_calls, 1)
        self.assertFalse(host.armed)
        self.assertFalse(report["reboot"])
        self.assertEqual(host.reboots, 0)
        self.assertClean(host, report)


class TestFreezeWindow(BaseD19Test):
    def test_fsfreeze_failure_on_each_mount_reboot_only_no_dma_no_thaw(self):
        for index, mount in enumerate(D19_FREEZE_MOUNTS):
            with self.subTest(mount=mount):
                host = MockHost()
                host.inject_failure("fsfreeze", mount)
                report = D19Orchestrator(host).run()
                self.assertEqual(report["outcome"], OUTCOME_REBOOT_ONLY)
                self.assertEqual(report["state"], "DONE_REBOOT_ONLY")
                self.assertTrue(report["reboot"])
                self.assertEqual(report["reboot_calls"], 1)
                self.assertEqual(host.reboots, 1)
                self.assertEqual(report["dmsw_auto_reboots"], 0)
                self.assertEqual(
                    report["freeze_attempts"], list(D19_FREEZE_MOUNTS[: index + 1])
                )
                self.assertEqual(
                    report["frozen_mounts"], list(D19_FREEZE_MOUNTS[:index])
                )
                self.assertEqual(report["failed_step"], f"fsfreeze:{mount}")
                self.assertEqual(report["dma_steps_attempted"], [])
                self.assertEqual(report["dma_steps_completed"], [])
                self.assertEqual(report["post_boot_verify"], None)
                self.assertEqual(host.counts.get("post_boot_verify", 0), 0)
                self.assertEqual(report["disarm_count"], 0)
                self.assertEqual(host.disarm_calls, 0)
                self.assertEqual(report["thaw_calls"], 0)
                self.assertFalse(host.armed)
                self.assertClean(host, report)

    def test_check_frozen_failure_reboot_only_no_dma(self):
        host = MockHost()
        host.inject_failure("check_frozen", "/logdata")
        report = D19Orchestrator(host).run()
        self.assertEqual(report["outcome"], OUTCOME_REBOOT_ONLY)
        self.assertTrue(report["reboot"])
        self.assertEqual(host.reboots, 1)
        self.assertEqual(report["failed_step"], "check_frozen:/logdata")
        self.assertEqual(report["verified_frozen"], list(D19_FREEZE_MOUNTS[:2]))
        self.assertEqual(report["dma_steps_attempted"], [])
        self.assertEqual(report["disarm_count"], 0)
        self.assertClean(host, report)

    def test_unfrozen_mount_never_reaches_dma(self):
        host = MockHost()
        host.force_unfrozen.add("/metadata")
        report = D19Orchestrator(host).run()
        self.assertEqual(report["outcome"], OUTCOME_REBOOT_ONLY)
        self.assertEqual(report["failed_step"], "check_frozen:/metadata")
        self.assertEqual(report["dma_steps_attempted"], [])
        self.assertTrue(report["reboot"])
        self.assertClean(host, report)

    def test_missing_mount_in_freeze_list_rejected(self):
        plan = D19Plan(freeze_mounts=D19_FREEZE_MOUNTS[:-1])
        host = MockHost()
        report = D19Orchestrator(host).run(plan)
        self.assertEqual(report["outcome"], OUTCOME_ABORTED)
        self.assertEqual(report["failed_phase"], "PLAN")
        self.assertEqual(report["failed_step"], "plan_validation")
        self.assertIn("/mnt/vendor/protect_s", report["reason"])
        self.assertEqual(host.call_keys, [])
        self.assertEqual(host.freeze_calls, 0)
        self.assertEqual(host.reboots, 0)
        self.assertFalse(report["reboot"])
        self.assertEqual(event_seqs(report, "plan_rejected") != [], True)
        self.assertClean(host, report)

    def test_extra_or_duplicate_mount_and_bad_substeps_rejected(self):
        bad_plans = [
            D19Plan(freeze_mounts=tuple(D19_FREEZE_MOUNTS) + ("/system",)),
            D19Plan(freeze_mounts=tuple(D19_FREEZE_MOUNTS) + ("/data",)),
            D19Plan(dma_substeps=("a", "b")),
            D19Plan(dma_substeps=("a", "b", "c", "d")),
        ]
        for plan in bad_plans:
            with self.subTest(plan=plan):
                host = MockHost()
                report = D19Orchestrator(host).run(plan)
                self.assertEqual(report["outcome"], OUTCOME_ABORTED)
                self.assertEqual(report["failed_step"], "plan_validation")
                self.assertEqual(host.call_keys, [])
                self.assertEqual(report["dma_steps_attempted"], [])
                self.assertFalse(report["reboot"])
                self.assertClean(host, report)


class TestDmaAndReboot(BaseD19Test):
    def test_dma_substep_failure_reboot_only(self):
        for index, step in enumerate(DMA_SUBSTEPS):
            with self.subTest(step=step):
                host = MockHost()
                host.inject_failure("dma_step", step)
                report = D19Orchestrator(host).run()
                self.assertEqual(report["outcome"], OUTCOME_REBOOT_ONLY)
                self.assertTrue(report["reboot"])
                self.assertEqual(report["reboot_calls"], 1)
                self.assertEqual(host.reboots, 1)
                self.assertEqual(report["failed_phase"], "P6_DMA")
                self.assertEqual(report["failed_step"], f"dma_step:{step}")
                self.assertEqual(
                    report["dma_steps_attempted"],
                    list(DMA_SUBSTEPS[: index + 1]),
                )
                self.assertEqual(
                    report["dma_steps_completed"], list(DMA_SUBSTEPS[:index])
                )
                self.assertEqual(report["disarm_count"], 0)
                self.assertEqual(host.disarm_calls, 0)
                self.assertEqual(report["post_boot_verify"], None)
                self.assertEqual(host.counts.get("post_boot_verify", 0), 0)
                self.assertEqual(report["thaw_calls"], 0)
                self.assertFalse(host.armed)
                self.assertClean(host, report)

    def test_missed_pet_auto_reboot_recorded(self):
        host = MockHost()
        host.inject_delay("dma_step", 400, arg="b")
        report = D19Orchestrator(host).run()
        self.assertEqual(report["outcome"], OUTCOME_REBOOT_ONLY)
        self.assertTrue(report["missed_pet"])
        self.assertTrue(report["reboot"])
        self.assertEqual(report["dmsw_auto_reboots"], 1)
        self.assertEqual(host.auto_reboots, 1)
        self.assertEqual(report["reboot_calls"], 1)
        self.assertEqual(host.reboots, 1)
        self.assertEqual(report["dma_steps_completed"], ["a"])
        self.assertEqual(report["dma_steps_attempted"], ["a", "b"])
        self.assertEqual(report["failed_phase"], "P6_DMA")
        self.assertEqual(report["failed_step"], "dma_step:b")
        self.assertEqual(host.counts.get("post_boot_verify", 0), 0)
        self.assertEqual(report["disarm_count"], 0)
        self.assertFalse(host.armed)
        self.assertTrue(
            any(e["event"] == "dmsw_auto_reboot" for e in report["events"])
        )
        self.assertTrue(
            any(e["event"] == "dmsw_auto_reboot" for e in host.events)
        )
        self.assertClean(host, report)

    def test_post_boot_verify_failure_fail_requires_operator_not_pass(self):
        for key in POST_BOOT_REQUIRED_CHECKS:
            with self.subTest(check=key):
                host = MockHost()
                host.post_boot_state[key] = False
                report = D19Orchestrator(host).run()
                self.assertEqual(report["outcome"], OUTCOME_FAIL_REQUIRES_OPERATOR)
                self.assertNotEqual(report["outcome"], OUTCOME_PASS)
                self.assertEqual(report["state"], "DONE_FAIL_REQUIRES_OPERATOR")
                self.assertTrue(report["reboot"])
                self.assertEqual(host.reboots, 1)
                self.assertEqual(report["dma_steps_completed"], list(DMA_SUBSTEPS))
                self.assertFalse(report["post_boot_ok"])
                self.assertFalse(report["post_boot_verify"][key])
                self.assertFalse(report["post_boot_verify"]["ok"])
                self.assertEqual(report["failed_phase"], "P8_POST_BOOT")
                self.assertEqual(report["failed_step"], "post_boot_verify")
                self.assertClean(host, report)

    def test_post_boot_verify_exception_fail_requires_operator(self):
        host = MockHost()
        host.inject_failure("post_boot_verify")
        report = D19Orchestrator(host).run()
        self.assertEqual(report["outcome"], OUTCOME_FAIL_REQUIRES_OPERATOR)
        self.assertFalse(report["post_boot_ok"])
        self.assertIsNone(report["post_boot_verify"])
        self.assertTrue(report["reboot"])
        self.assertClean(host, report)

    def test_explicit_reboot_failure_keeps_dmsw_armed_reboot_only(self):
        host = MockHost()
        host.inject_failure("reboot")
        report = D19Orchestrator(host).run()
        self.assertEqual(report["outcome"], OUTCOME_REBOOT_ONLY)
        self.assertTrue(report["reboot"])
        self.assertEqual(report["reboot_calls"], 0)
        self.assertEqual(host.reboots, 0)
        self.assertEqual(report["dma_steps_completed"], list(DMA_SUBSTEPS))
        self.assertEqual(report["disarm_count"], 0)
        self.assertTrue(host.armed)
        self.assertEqual(host.counts.get("post_boot_verify", 0), 0)
        self.assertClean(host, report)


class TestReportShape(BaseD19Test):
    def test_report_json_serializable_and_complete(self):
        host, report = run_default()
        encoded = json.dumps(report, sort_keys=True)
        decoded = json.loads(encoded)
        for key in (
            "outcome",
            "state",
            "reboot",
            "thaw_calls",
            "arm_count",
            "pet_count",
            "events",
            "host_events",
            "invariant_violations",
            "freeze_mounts",
            "dma_steps_completed",
            "post_boot_verify",
        ):
            self.assertIn(key, decoded)
        self.assertEqual(decoded["thaw_calls"], 0)
        self.assertTrue(decoded["reboot"])
        self.assertEqual(decoded["arm_count"], 1)
        self.assertEqual(decoded["pet_count"], report["pet_count"])
        self.assertEqual(decoded["outcome"], OUTCOME_PASS)
        for entry in decoded["events"]:
            self.assertIn("seq", entry)
            self.assertIn("t", entry)
            self.assertIn("phase", entry)
            self.assertIn("event", entry)
            self.assertIsInstance(entry["detail"], dict)
        for entry in decoded["host_events"]:
            self.assertIn("t", entry)
            self.assertIn("event", entry)
        self.assertClean(host, report)


if __name__ == "__main__":
    unittest.main()
