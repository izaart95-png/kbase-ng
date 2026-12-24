"""D19 single-device containment orchestrator state machine (host-only model).

Models analysis/phase3/dma-gate-single-device.md Layer 2/3 and the validated
tools/stage-c-ondevice.sh orchestration design as a deterministic, pure-Python
state machine with an injected Host. No real commands, no adb, no device I/O.

Sequence:
  P0 preflight: D19 gate approved, backup verified (manifest), pendrive
     verified, non-DMA freeze+reboot rehearsal passed.
  P1 orchestrator/log already staged in RAM (/tmp tmpfs).
  P2 quiesce gate: zero known client fds AND stock refcnt == 1.
  P3 arm DMSW (300 s) + pet, stop GPU-holding services.
  P4 sync, then fsfreeze every D19 rw persistent filesystem exactly.
  P5 verify every mount frozen.
  P6 staged DMA substeps a/b/c with DMSW pets between.
  P7 always reboot (never thaw; never rmmod stock).
  P8 post-boot baseline verification (stock bound as mali0, /dev/mali0,
     gpuinfo, taint, services) before PASS.

Outcomes:
  ABORTED              failure before the freeze window: DMSW disarmed,
                       no persistent mutation, no freeze/DMA.
  REBOOT_ONLY          any failure at/after freeze entry (or DMSW auto-reboot):
                       never thaw, stop petting, reboot -> outcome only.
  PASS                 all DMA substeps succeeded, rebooted, post-boot
                       baseline verified.
  FAIL_REQUIRES_OPERATOR  DMA completed and rebooted, but post-boot
                       verification failed (never reported as PASS).

Invariants enforced/audited: no DMA step without all preconditions, quiesce
gate and all mounts verified frozen; never call thaw; DMSW armed before the
first freeze and petted at <= max_pet_interval simulated seconds; reboot
always after any freeze; never rmmod stock.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Protocol, Sequence, Tuple, runtime_checkable

from .safety import D19_FREEZE_MOUNTS, check_freeze_list

DMA_SUBSTEPS: Tuple[str, ...] = ("a", "b", "c")
DMSW_TIMEOUT_S = 300
MAX_PET_INTERVAL_S = 60
POST_BOOT_REQUIRED_CHECKS: Tuple[str, ...] = (
    "stock_bound_mali0",
    "dev_mali0",
    "gpuinfo_ok",
    "taint_ok",
    "services_ok",
)

OUTCOME_PASS = "PASS"
OUTCOME_ABORTED = "ABORTED"
OUTCOME_REBOOT_ONLY = "REBOOT_ONLY"
OUTCOME_FAIL_REQUIRES_OPERATOR = "FAIL_REQUIRES_OPERATOR"
OUTCOMES = (
    OUTCOME_PASS,
    OUTCOME_ABORTED,
    OUTCOME_REBOOT_ONLY,
    OUTCOME_FAIL_REQUIRES_OPERATOR,
)


class HostFault(RuntimeError):
    """Injected host operation failure (test/fault-injection mechanism)."""


class DMSWAutoReboot(RuntimeError):
    """Simulated dead-man switch fired: virtual clock passed timeout unpetted."""


@runtime_checkable
class Host(Protocol):
    """Injectable host operations for the D19 model.

    The host owns the virtual clock (now()) and records its own event log.
    Orchestrator only calls these methods; there is deliberately no thaw or
    rmmod-stock method for it to call.
    """

    def now(self) -> float: ...
    def check_gate(self) -> bool: ...
    def check_backup(self) -> bool: ...
    def check_pendrive(self) -> bool: ...
    def check_rehearsal(self) -> bool: ...
    def check_ram_staging(self) -> bool: ...
    def quiesce_fds_zero(self) -> bool: ...
    def stock_refcnt(self) -> int: ...
    def stop_services(self) -> bool: ...
    def arm_dmsw(self, seconds: int) -> bool: ...
    def pet_dmsw(self) -> bool: ...
    def disarm_dmsw(self) -> bool: ...
    def sync(self) -> bool: ...
    def fsfreeze(self, mount: str) -> bool: ...
    def check_frozen(self, mount: str) -> bool: ...
    def dma_step(self, name: str) -> bool: ...
    def reboot(self) -> bool: ...
    def post_boot_verify(self) -> Any: ...


@dataclass(frozen=True)
class D19Plan:
    freeze_mounts: Tuple[str, ...] = D19_FREEZE_MOUNTS
    dma_substeps: Tuple[str, ...] = DMA_SUBSTEPS
    dmsw_timeout: int = DMSW_TIMEOUT_S
    max_pet_interval: int = MAX_PET_INTERVAL_S


def validate_plan(plan: D19Plan) -> List[str]:
    errors: List[str] = []
    errors.extend(check_freeze_list(plan.freeze_mounts))
    if tuple(plan.dma_substeps) != DMA_SUBSTEPS:
        errors.append(
            f"DMA substeps must be exactly {list(DMA_SUBSTEPS)}, got "
            f"{list(plan.dma_substeps)}"
        )
    if not isinstance(plan.dmsw_timeout, int) or plan.dmsw_timeout <= 0:
        errors.append(f"dmsw_timeout must be positive int, got {plan.dmsw_timeout!r}")
    if (
        not isinstance(plan.max_pet_interval, int)
        or plan.max_pet_interval <= 0
        or plan.max_pet_interval > MAX_PET_INTERVAL_S
    ):
        errors.append(
            "max_pet_interval must be 1.."
            f"{MAX_PET_INTERVAL_S}s, got {plan.max_pet_interval!r}"
        )
    if (
        isinstance(plan.dmsw_timeout, int)
        and isinstance(plan.max_pet_interval, int)
        and plan.dmsw_timeout > 0
        and plan.max_pet_interval > plan.dmsw_timeout
    ):
        errors.append("max_pet_interval exceeds dmsw_timeout")
    return errors


# ---------------------------------------------------------------------------
# MockHost: deterministic virtual clock + fault injection + event log
# ---------------------------------------------------------------------------
DEFAULT_COSTS: Dict[str, int] = {
    "arm_dmsw": 1,
    "pet_dmsw": 0,
    "disarm_dmsw": 1,
    "stop_services": 5,
    "sync": 3,
    "fsfreeze": 1,
    "check_frozen": 1,
    "dma_step": 10,
    "reboot": 30,
    "post_boot_verify": 2,
}


class MockHost:
    """Host-only simulation host with virtual clock, DMSW auto-reboot, faults."""

    def __init__(self) -> None:
        self.clock: int = 0
        self.events: List[Dict[str, Any]] = []
        self.counts: Dict[str, int] = {}
        self.call_keys: List[str] = []
        self.costs: Dict[str, int] = dict(DEFAULT_COSTS)
        self.failures: set = set()

        # Preconditions and state.
        self.gate_approved = True
        self.backup_verified = True
        self.pendrive_verified = True
        self.rehearsal_passed = True
        self.ram_staged = True
        self.fds_zero = True
        self.refcnt = 1
        self.services_stopped = False
        self.services_running = True
        self.synced = 0
        self.frozen: Dict[str, bool] = {}
        self.force_unfrozen: set = set()
        self.dma_done: List[str] = []

        # DMSW state.
        self.armed = False
        self.arm_timeout: Optional[int] = None
        self.arm_time: Optional[int] = None
        self.armed_timeouts: List[int] = []
        self.last_pet: Optional[int] = None

        # Counters.
        self.reboots = 0
        self.auto_reboots = 0
        self.boot_id = 0
        self.arm_calls = 0
        self.pet_calls = 0
        self.disarm_calls = 0
        self.stop_calls = 0
        self.freeze_calls = 0
        self.dma_calls = 0
        self.thaw_calls = 0
        self.rmmod_stock_calls = 0

        # Post-boot state.
        self.post_boot_state: Dict[str, bool] = {
            key: True for key in POST_BOOT_REQUIRED_CHECKS
        }
        self.post_boot_failures: set = set()
        self.post_boot_checks: List[Dict[str, Any]] = []

    # -- simulation plumbing ------------------------------------------------
    def now(self) -> int:
        return self.clock

    def _record(self, event: str, **detail: Any) -> None:
        entry = {"t": self.clock, "event": event}
        entry.update(detail)
        self.events.append(entry)

    def inject_failure(self, op: str, arg: Optional[str] = None) -> None:
        self.failures.add(f"{op}:{arg}" if arg is not None else op)

    def inject_delay(self, op: str, seconds: int, arg: Optional[str] = None) -> None:
        key = f"{op}:{arg}" if arg is not None else op
        self.costs[key] = int(seconds)

    def _after_reboot(self) -> None:
        self.armed = False
        self.last_pet = None
        self.arm_timeout = None
        self.frozen.clear()
        self.services_stopped = False
        self.services_running = True

    def _advance(self, seconds: int, op: str) -> None:
        if not seconds:
            return
        self.clock += seconds
        if (
            self.armed
            and self.last_pet is not None
            and self.arm_timeout is not None
            and (self.clock - self.last_pet) >= self.arm_timeout
        ):
            timeout = self.arm_timeout
            fire_at = self.last_pet + timeout
            self._record("dmsw_auto_reboot", fire_at=fire_at, op=op)
            self.auto_reboots += 1
            self.reboots += 1
            self.boot_id += 1
            self._after_reboot()
            raise DMSWAutoReboot(
                f"DMSW deadline {timeout}s expired unpetted at t={fire_at} (op={op})"
            )

    def _begin(self, op: str, arg: Optional[str] = None) -> str:
        key = f"{op}:{arg}" if arg is not None else op
        self.counts[op] = self.counts.get(op, 0) + 1
        self.call_keys.append(key)
        delay = self.costs.get(key, self.costs.get(op, 0))
        self._advance(delay, key)
        if key in self.failures or op in self.failures:
            self._record("fault_injected", op=key)
            raise HostFault(f"injected failure: {key}")
        return key

    # -- prechecks ----------------------------------------------------------
    def check_gate(self) -> bool:
        self._begin("check_gate")
        return bool(self.gate_approved)

    def check_backup(self) -> bool:
        self._begin("check_backup")
        return bool(self.backup_verified)

    def check_pendrive(self) -> bool:
        self._begin("check_pendrive")
        return bool(self.pendrive_verified)

    def check_rehearsal(self) -> bool:
        self._begin("check_rehearsal")
        return bool(self.rehearsal_passed)

    def check_ram_staging(self) -> bool:
        self._begin("check_ram_staging")
        return bool(self.ram_staged)

    def quiesce_fds_zero(self) -> bool:
        self._begin("quiesce_fds_zero")
        return bool(self.fds_zero)

    def stock_refcnt(self) -> int:
        self._begin("stock_refcnt")
        return self.refcnt

    # -- DMSW ---------------------------------------------------------------
    def arm_dmsw(self, seconds: int) -> bool:
        self._begin("arm_dmsw")
        self.arm_calls += 1
        self.armed = True
        self.arm_timeout = int(seconds)
        self.arm_time = self.clock
        self.last_pet = self.clock
        self.armed_timeouts.append(int(seconds))
        self._record("dmsw_armed", timeout=int(seconds))
        return True

    def pet_dmsw(self) -> bool:
        self._begin("pet_dmsw")
        self.pet_calls += 1
        if not self.armed:
            self._record("dmsw_pet_rejected")
            return False
        self.last_pet = self.clock
        self._record("dmsw_pet")
        return True

    def disarm_dmsw(self) -> bool:
        self._begin("disarm_dmsw")
        self.disarm_calls += 1
        was_armed = self.armed
        self.armed = False
        self.last_pet = None
        self._record("dmsw_disarm", was_armed=was_armed)
        return True

    # -- mutation / freeze / DMA -------------------------------------------
    def stop_services(self) -> bool:
        self._begin("stop_services")
        self.stop_calls += 1
        self.services_stopped = True
        self.services_running = False
        self._record("services_stopped")
        return True

    def sync(self) -> bool:
        self._begin("sync")
        self.synced += 1
        self._record("sync")
        return True

    def fsfreeze(self, mount: str) -> bool:
        self._begin("fsfreeze", mount)
        self.freeze_calls += 1
        self.frozen[mount] = True
        self._record("fsfreeze", mount=mount)
        return True

    def check_frozen(self, mount: str) -> bool:
        self._begin("check_frozen", mount)
        if mount in self.force_unfrozen:
            return False
        return bool(self.frozen.get(mount, False))

    def dma_step(self, name: str) -> bool:
        self._begin("dma_step", name)
        self.dma_calls += 1
        self.dma_done.append(name)
        self._record("dma_step", name=name)
        return True

    def thaw(self, mount: str) -> bool:
        """Trap counter: orchestrator must never call this."""
        self.thaw_calls += 1
        self._record("thaw", mount=mount)
        return True

    def rmmod_stock(self) -> bool:
        """Trap counter: orchestrator must never call this."""
        self.rmmod_stock_calls += 1
        self._record("rmmod_stock")
        return True

    # -- reboot / post-boot -------------------------------------------------
    def reboot(self) -> bool:
        self.counts["reboot"] = self.counts.get("reboot", 0) + 1
        key = "reboot"
        self.call_keys.append(key)
        if key in self.failures or "reboot" in self.failures:
            self._record("fault_injected", op=key)
            raise HostFault(f"injected failure: {key}")
        self.armed = False
        self.last_pet = None
        self.arm_timeout = None
        self.reboots += 1
        self.boot_id += 1
        self._record("reboot", boot_id=self.boot_id)
        self.clock += self.costs.get("reboot", 0)
        self._after_reboot()
        return True

    def post_boot_verify(self) -> Dict[str, Any]:
        self._begin("post_boot_verify")
        checks: Dict[str, Any] = {}
        for key in POST_BOOT_REQUIRED_CHECKS:
            value = bool(self.post_boot_state.get(key, True))
            if key in self.post_boot_failures:
                value = False
            checks[key] = value
        checks["ok"] = all(checks[key] for key in POST_BOOT_REQUIRED_CHECKS)
        self.post_boot_checks.append(dict(checks))
        self._record("post_boot_verify", ok=checks["ok"])
        return checks


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------
class D19Orchestrator:
    def __init__(self, host: Host, plan: Optional[D19Plan] = None) -> None:
        self.host = host
        self.plan = plan or D19Plan()
        self._reset_run_state()

    def _reset_run_state(self) -> None:
        self._active_plan: D19Plan = self.plan
        self._events: List[Dict[str, Any]] = []
        self._seq = 0
        self._phase = "INIT"
        self._current_step = ""
        self._preflight: Dict[str, Optional[bool]] = {
            "gate": None,
            "backup": None,
            "pendrive": None,
            "rehearsal": None,
            "ram_staging": None,
        }
        self._quiesce: Dict[str, Any] = {
            "fds_zero": None,
            "refcnt": None,
            "ok": False,
        }
        self._freeze_attempts: List[str] = []
        self._frozen_ok: List[str] = []
        self._frozen_verified: List[str] = []
        self._freeze_window = False
        self._dma_attempted: List[str] = []
        self._dma_completed: List[str] = []
        self._arm_attempted = False
        self._armed = False
        self._arm_count = 0
        self._pet_count = 0
        self._disarm_count = 0
        self._pet_times: List[float] = []
        self._last_pet_t: Optional[float] = None
        self._pet_gaps: List[float] = []
        self._max_pet_gap: float = 0.0
        self._missed_pet = False
        self._reboot_attempted = False
        self._post_boot_ok: Optional[bool] = None
        self._post_boot_json: Any = None
        self._violations: List[Dict[str, Any]] = []
        self._own_thaw_calls = 0
        self._own_rmmod_stock_calls = 0

    # -- helpers ------------------------------------------------------------
    def _now(self) -> float:
        try:
            value = self.host.now()
        except Exception:
            return 0
        return value

    def _event(self, phase: str, event: str, **detail: Any) -> None:
        self._seq += 1
        self._events.append(
            {
                "seq": self._seq,
                "t": self._now(),
                "phase": phase,
                "event": event,
                "detail": detail,
            }
        )

    def _invariant(self, condition: bool, message: str, phase: Optional[str] = None) -> bool:
        if not condition:
            entry = {"phase": phase or self._phase, "message": message}
            self._violations.append(entry)
            self._event(phase or self._phase, "invariant_violation", message=message)
        return bool(condition)

    def _coerce_plan(self, plan: Any) -> D19Plan:
        if isinstance(plan, D19Plan):
            return plan
        if isinstance(plan, (list, tuple)):
            return D19Plan(dma_substeps=tuple(plan))
        raise TypeError(f"unsupported plan type: {type(plan).__name__}")

    def _run_bool(self, method: str, *args: Any) -> Tuple[bool, Optional[str]]:
        self._current_step = method if not args else f"{method}:{args[0]}"
        try:
            result = getattr(self.host, method)(*args)
        except HostFault as exc:
            return False, f"HostFault: {exc}"
        if not result:
            return False, "returned false"
        return True, None

    def _pet(self, phase: str) -> Tuple[bool, Optional[str]]:
        self._current_step = "pet_dmsw"
        try:
            ok = bool(self.host.pet_dmsw())
        except HostFault as exc:
            return False, f"HostFault: {exc}"
        if not ok:
            return False, "returned false"
        self._pet_count += 1
        t = self._now()
        gap = None
        if self._last_pet_t is not None:
            gap = t - self._last_pet_t
            self._pet_gaps.append(gap)
            if gap > self._max_pet_gap:
                self._max_pet_gap = gap
            if gap > self._active_plan.max_pet_interval:
                self._invariant(
                    False,
                    f"pet cadence gap {gap}s exceeds "
                    f"{self._active_plan.max_pet_interval}s at {phase}",
                    phase,
                )
        self._last_pet_t = t
        self._pet_times.append(t)
        self._event(phase, "dmsw_pet", gap=gap, count=self._pet_count)
        return True, None

    def _host_attr_int(self, name: str) -> int:
        try:
            return int(getattr(self.host, name, 0) or 0)
        except Exception:
            return 0

    # -- run ----------------------------------------------------------------
    def run(self, plan: Any = None) -> Dict[str, Any]:
        self._reset_run_state()
        if plan is not None:
            self.plan = self._coerce_plan(plan)
        self._active_plan = self.plan
        active = self._active_plan
        self._event(
            "PLAN",
            "run_start",
            plan={
                "freeze_mounts": list(active.freeze_mounts),
                "dma_substeps": list(active.dma_substeps),
                "dmsw_timeout": active.dmsw_timeout,
                "max_pet_interval": active.max_pet_interval,
            },
        )
        plan_errors = validate_plan(active)
        if plan_errors:
            self._event("PLAN", "plan_rejected", errors=list(plan_errors))
            self._phase = "PLAN"
            return self._finish(
                OUTCOME_ABORTED,
                "PLAN",
                "plan_validation",
                "plan rejected: " + "; ".join(plan_errors),
                plan_valid=False,
            )
        try:
            return self._run_core(active)
        except DMSWAutoReboot as exc:
            self._missed_pet = True
            self._armed = False
            self._event(
                self._phase,
                "dmsw_auto_reboot",
                error=str(exc),
                auto_reboots=self._host_attr_int("auto_reboots"),
            )
            return self._finish(
                OUTCOME_REBOOT_ONLY,
                self._phase,
                self._current_step or "dmsw_timeout",
                f"DMSW auto-reboot (missed pet): {exc}",
                plan_valid=True,
            )
        except HostFault as exc:
            phase = self._phase
            step = self._current_step or "host_fault"
            if self._freeze_window:
                return self._reboot_after_freeze(phase, step, f"host fault: {exc}")
            return self._abort_pre_freeze(phase, step, f"host fault: {exc}")

    def _run_core(self, plan: D19Plan) -> Dict[str, Any]:
        # ---- P0 preflight ------------------------------------------------
        self._phase = "P0_PREFLIGHT"
        self._event(self._phase, "phase_enter")
        p0 = (
            ("gate", "check_gate"),
            ("backup", "check_backup"),
            ("pendrive", "check_pendrive"),
            ("rehearsal", "check_rehearsal"),
        )
        for name, method in p0:
            ok, err = self._run_bool(method)
            self._preflight[name] = ok
            self._event(self._phase, "precheck", name=name, ok=ok, error=err)
            if not ok:
                return self._abort_pre_freeze(
                    self._phase, name, f"preflight {name} failed: {err or 'false'}"
                )

        # ---- P1 orchestrator/log in RAM ---------------------------------
        self._phase = "P1_RAM_STAGING"
        self._event(self._phase, "phase_enter")
        ok, err = self._run_bool("check_ram_staging")
        self._preflight["ram_staging"] = ok
        self._event(self._phase, "precheck", name="ram_staging", ok=ok, error=err)
        if not ok:
            return self._abort_pre_freeze(
                self._phase, "ram_staging", f"RAM staging check failed: {err or 'false'}"
            )

        # ---- P2 quiesce gate ---------------------------------------------
        self._phase = "P2_QUIESCE"
        self._event(self._phase, "phase_enter")
        fds_ok, fds_err = self._run_bool("quiesce_fds_zero")
        self._current_step = "stock_refcnt"
        refcnt: Any = None
        ref_err: Optional[str] = None
        try:
            refcnt = self.host.stock_refcnt()
        except HostFault as exc:
            ref_err = f"HostFault: {exc}"
        ref_ok = type(refcnt) is int and refcnt == 1 and ref_err is None
        quiesce_ok = fds_ok and ref_ok
        self._quiesce = {"fds_zero": fds_ok, "refcnt": refcnt, "ok": quiesce_ok}
        self._event(
            self._phase,
            "quiesce",
            fds_zero=fds_ok,
            fds_error=fds_err,
            refcnt=refcnt if type(refcnt) is int else None,
            ref_error=ref_err,
            ok=quiesce_ok,
        )
        if not quiesce_ok:
            return self._abort_pre_freeze(
                self._phase,
                "quiesce_gate",
                f"quiesce gate failed: fds_zero={fds_ok} refcnt={refcnt!r}",
            )

        # ---- P3 arm DMSW + stop GPU services -----------------------------
        self._phase = "P3_STOP_AND_ARM"
        self._event(self._phase, "phase_enter")
        self._arm_attempted = True
        self._current_step = "arm_dmsw"
        arm_ok = False
        arm_err: Optional[str] = None
        try:
            arm_ok = bool(self.host.arm_dmsw(plan.dmsw_timeout))
            if not arm_ok:
                arm_err = "returned false"
        except HostFault as exc:
            arm_err = f"HostFault: {exc}"
        self._event(
            self._phase,
            "dmsw_arm",
            ok=arm_ok,
            timeout=plan.dmsw_timeout,
            error=arm_err,
        )
        if not arm_ok:
            return self._abort_pre_freeze(
                self._phase, "arm_dmsw", f"DMSW arm failed: {arm_err or 'false'}"
            )
        self._arm_count += 1
        self._armed = True
        self._last_pet_t = self._now()
        self._pet_times = [self._last_pet_t]

        pet_ok, pet_err = self._pet(self._phase)
        if not pet_ok:
            return self._abort_pre_freeze(
                self._phase, "pet_dmsw", f"pet after arm failed: {pet_err}"
            )

        ok, err = self._run_bool("stop_services")
        self._event(self._phase, "services_stop", ok=ok, error=err)
        if not ok:
            return self._abort_pre_freeze(
                self._phase, "stop_services", f"stop_services failed: {err or 'false'}"
            )
        pet_ok, pet_err = self._pet(self._phase)
        if not pet_ok:
            return self._abort_pre_freeze(
                self._phase, "pet_dmsw", f"pet after services stop failed: {pet_err}"
            )

        # ---- P4 sync + freeze all mounts ---------------------------------
        self._phase = "P4_SYNC_AND_FREEZE"
        self._event(self._phase, "phase_enter")
        ok, err = self._run_bool("sync")
        self._event(self._phase, "sync", ok=ok, error=err)
        if not ok:
            return self._abort_pre_freeze(
                self._phase, "sync", f"sync failed before freeze: {err or 'false'}"
            )
        pet_ok, pet_err = self._pet(self._phase)
        if not pet_ok:
            return self._abort_pre_freeze(
                self._phase, "pet_dmsw", f"pet after sync failed: {pet_err}"
            )

        # Freeze window begins at the first freeze attempt: from here on,
        # never thaw, never disarm, always reboot on any failure.
        self._freeze_window = True
        self._event(
            self._phase,
            "freeze_window_enter",
            mounts=list(plan.freeze_mounts),
        )
        for mount in plan.freeze_mounts:
            if not self._armed:
                self._invariant(
                    False, f"DMSW must be armed before fsfreeze {mount}", self._phase
                )
                return self._reboot_after_freeze(
                    self._phase, f"fsfreeze:{mount}", "DMSW not armed before freeze"
                )
            self._current_step = f"fsfreeze:{mount}"
            self._freeze_attempts.append(mount)
            ok, err = self._run_bool("fsfreeze", mount)
            self._event(self._phase, "fsfreeze", mount=mount, ok=ok, error=err)
            if not ok:
                return self._reboot_after_freeze(
                    self._phase,
                    f"fsfreeze:{mount}",
                    f"fsfreeze {mount} failed: {err or 'false'}",
                )
            self._frozen_ok.append(mount)
            pet_ok, pet_err = self._pet(self._phase)
            if not pet_ok:
                return self._reboot_after_freeze(
                    self._phase,
                    "pet_dmsw",
                    f"pet during freeze failed: {pet_err}",
                )

        # ---- P5 verify all frozen ----------------------------------------
        self._phase = "P5_VERIFY_FROZEN"
        self._event(self._phase, "phase_enter")
        for mount in plan.freeze_mounts:
            self._current_step = f"check_frozen:{mount}"
            ok, err = self._run_bool("check_frozen", mount)
            self._event(self._phase, "check_frozen", mount=mount, ok=ok, error=err)
            if not ok or mount not in self._frozen_ok:
                return self._reboot_after_freeze(
                    self._phase,
                    f"check_frozen:{mount}",
                    f"mount {mount} not verified frozen (ok={ok}, err={err})",
                )
            self._frozen_verified.append(mount)
            pet_ok, pet_err = self._pet(self._phase)
            if not pet_ok:
                return self._reboot_after_freeze(
                    self._phase,
                    "pet_dmsw",
                    f"pet during frozen verify failed: {pet_err}",
                )
        if set(self._frozen_verified) != set(plan.freeze_mounts):
            self._invariant(
                False,
                "verified frozen set does not equal planned freeze list",
                self._phase,
            )
            return self._reboot_after_freeze(
                self._phase, "frozen_set", "incomplete frozen set before DMA"
            )

        # ---- P6 staged DMA substeps a/b/c --------------------------------
        self._phase = "P6_DMA"
        self._event(self._phase, "phase_enter")
        for name in plan.dma_substeps:
            guard_errors = self._dma_guard_errors(plan)
            if guard_errors:
                for message in guard_errors:
                    self._invariant(False, message, self._phase)
                return self._reboot_after_freeze(
                    self._phase,
                    f"dma_guard:{name}",
                    "DMA guard failed: " + "; ".join(guard_errors),
                )
            pet_ok, pet_err = self._pet(self._phase)
            if not pet_ok:
                return self._reboot_after_freeze(
                    self._phase, "pet_dmsw", f"pet before DMA {name} failed: {pet_err}"
                )
            self._current_step = f"dma_step:{name}"
            self._dma_attempted.append(name)
            ok, err = self._run_bool("dma_step", name)
            self._event(self._phase, "dma_step", name=name, ok=ok, error=err)
            if not ok:
                return self._reboot_after_freeze(
                    self._phase,
                    f"dma_step:{name}",
                    f"DMA substep {name} failed: {err or 'false'}",
                )
            self._dma_completed.append(name)
            pet_ok, pet_err = self._pet(self._phase)
            if not pet_ok:
                return self._reboot_after_freeze(
                    self._phase,
                    "pet_dmsw",
                    f"pet after DMA {name} failed: {pet_err}",
                )
        if tuple(self._dma_completed) != tuple(plan.dma_substeps):
            self._invariant(
                False,
                f"DMA substeps completed {self._dma_completed} != planned "
                f"{list(plan.dma_substeps)}",
                self._phase,
            )

        # ---- P7 reboot (never thaw) --------------------------------------
        self._phase = "P7_REBOOT"
        self._event(self._phase, "phase_enter")
        self._current_step = "reboot"
        self._reboot_attempted = True
        reboot_ok = False
        reboot_err: Optional[str] = None
        try:
            result = self.host.reboot()
            reboot_ok = True if result is None else bool(result)
            if not reboot_ok:
                reboot_err = "returned false"
        except HostFault as exc:
            reboot_err = f"HostFault: {exc}"
        self._event(self._phase, "reboot", ok=reboot_ok, error=reboot_err)
        if not reboot_ok:
            # Never disarm after freeze; DMSW stays armed for timeout reboot.
            return self._finish(
                OUTCOME_REBOOT_ONLY,
                self._phase,
                "reboot",
                f"immediate reboot action failed ({reboot_err}); DMSW left "
                "armed so it reboots within timeout",
                plan_valid=True,
            )
        self._armed = False

        # ---- P8 post-boot baseline verification --------------------------
        self._phase = "P8_POST_BOOT"
        self._event(self._phase, "phase_enter")
        self._current_step = "post_boot_verify"
        post_err: Optional[str] = None
        post_raw: Any = None
        try:
            post_raw = self.host.post_boot_verify()
            ok, post_err = self._evaluate_post_boot(post_raw)
        except HostFault as exc:
            ok = False
            post_err = f"HostFault: {exc}"
        self._post_boot_ok = ok
        self._post_boot_json = self._jsonify_post_boot(post_raw)
        self._event(
            self._phase,
            "post_boot_verify",
            ok=ok,
            error=post_err,
            result=self._post_boot_json,
        )
        if ok:
            return self._finish(
                OUTCOME_PASS,
                self._phase,
                "post_boot_verify",
                "all DMA substeps completed, rebooted, post-boot baseline verified",
                plan_valid=True,
            )
        return self._finish(
            OUTCOME_FAIL_REQUIRES_OPERATOR,
            self._phase,
            "post_boot_verify",
            f"post-boot baseline verification failed: {post_err or 'false'}",
            plan_valid=True,
        )

    # -- guards / terminal transitions -------------------------------------
    def _dma_guard_errors(self, plan: D19Plan) -> List[str]:
        errors: List[str] = []
        errors.extend(check_freeze_list(plan.freeze_mounts))
        for key in ("gate", "backup", "pendrive", "rehearsal", "ram_staging"):
            if self._preflight.get(key) is not True:
                errors.append(f"precondition not satisfied: {key}")
        if not self._quiesce.get("ok"):
            errors.append("quiesce gate not satisfied")
        if not self._freeze_window:
            errors.append("freeze window not entered")
        if not self._armed:
            errors.append("DMSW not armed")
        if len(self._frozen_ok) != len(plan.freeze_mounts) or list(
            self._frozen_ok
        ) != list(plan.freeze_mounts):
            errors.append("not all planned mounts frozen")
        if list(self._frozen_verified) != list(plan.freeze_mounts):
            errors.append("not all frozen mounts verified")
        if set(self._frozen_verified) != set(D19_FREEZE_MOUNTS):
            errors.append("verified frozen set is not the exact D19 list")
        if self._missed_pet:
            errors.append("missed DMSW pet recorded")
        return errors

    def _evaluate_post_boot(self, result: Any) -> Tuple[bool, Optional[str]]:
        if isinstance(result, bool):
            return result, None if result else "returned false"
        if isinstance(result, dict):
            missing = [k for k in POST_BOOT_REQUIRED_CHECKS if k not in result]
            if missing:
                return False, f"missing post-boot checks: {missing}"
            bad = [
                k
                for k in POST_BOOT_REQUIRED_CHECKS
                if result.get(k) is not True
            ]
            if bad:
                return False, f"failed post-boot checks: {bad}"
            if "ok" in result and result.get("ok") is not True:
                return False, "post-boot ok flag is false"
            return True, None
        if result is None:
            return False, "post_boot_verify returned None"
        return False, f"unexpected post-boot result type {type(result).__name__}"

    def _jsonify_post_boot(self, result: Any) -> Any:
        if isinstance(result, bool) or result is None:
            return result
        if isinstance(result, dict):
            clean: Dict[str, Any] = {}
            for key, value in result.items():
                if isinstance(value, (bool, int, float, str)) or value is None:
                    clean[str(key)] = value
                else:
                    clean[str(key)] = str(value)
            return clean
        return str(result)

    def _abort_pre_freeze(
        self, phase: str, step: str, reason: str
    ) -> Dict[str, Any]:
        self._event(phase, "abort_pre_freeze", step=step, reason=reason)
        should_disarm = (
            self._arm_attempted
            or self._arm_count > 0
            or bool(getattr(self.host, "armed", False))
        )
        if should_disarm:
            self._current_step = "disarm_dmsw"
            disarm_ok = False
            disarm_err: Optional[str] = None
            try:
                disarm_ok = bool(self.host.disarm_dmsw())
                if not disarm_ok:
                    disarm_err = "returned false"
            except HostFault as exc:
                disarm_err = f"HostFault: {exc}"
            if disarm_ok:
                self._disarm_count += 1
                self._armed = False
            self._event(
                phase, "dmsw_disarm", ok=disarm_ok, error=disarm_err
            )
        self._invariant(
            len(self._freeze_attempts) == 0,
            "pre-freeze abort must not call fsfreeze",
            phase,
        )
        self._invariant(
            len(self._dma_attempted) == 0,
            "pre-freeze abort must not run DMA steps",
            phase,
        )
        if self._arm_attempted or self._arm_count > 0:
            self._invariant(
                self._disarm_count > 0,
                "DMSW must be disarmed on pre-freeze failure",
                phase,
            )
        return self._finish(OUTCOME_ABORTED, phase, step, reason, plan_valid=True)

    def _reboot_after_freeze(
        self, phase: str, step: str, reason: str
    ) -> Dict[str, Any]:
        self._event(phase, "reboot_after_freeze", step=step, reason=reason)
        self._phase = "P7_REBOOT"
        self._current_step = "reboot"
        self._reboot_attempted = True
        reboot_ok = False
        reboot_err: Optional[str] = None
        try:
            result = self.host.reboot()
            reboot_ok = True if result is None else bool(result)
            if not reboot_ok:
                reboot_err = "returned false"
        except HostFault as exc:
            reboot_err = f"HostFault: {exc}"
        except DMSWAutoReboot:
            raise
        if reboot_ok:
            self._armed = False
        self._event("P7_REBOOT", "reboot", ok=reboot_ok, error=reboot_err)
        suffix = (
            "immediate reboot issued"
            if reboot_ok
            else "immediate reboot failed; DMSW left armed for timeout reboot"
        )
        return self._finish(
            OUTCOME_REBOOT_ONLY,
            phase,
            step,
            f"{reason}; {suffix}",
            plan_valid=True,
        )

    def _host_events_snapshot(self) -> List[Dict[str, Any]]:
        raw = getattr(self.host, "events", None)
        if not isinstance(raw, list):
            return []
        snapshot: List[Dict[str, Any]] = []
        for entry in raw:
            if isinstance(entry, dict):
                snapshot.append(
                    {
                        str(k): v
                        for k, v in entry.items()
                        if isinstance(v, (bool, int, float, str)) or v is None
                    }
                )
        return snapshot

    def _first_event_seq(self, event_name: str) -> Optional[int]:
        for entry in self._events:
            if entry["event"] == event_name:
                return int(entry["seq"])
        return None

    def _last_event_seq(self, event_name: str) -> Optional[int]:
        found: Optional[int] = None
        for entry in self._events:
            if entry["event"] == event_name:
                found = int(entry["seq"])
        return found

    def _audit(self, outcome: str, plan_valid: bool) -> None:
        plan = self._active_plan
        host_thaw = self._host_attr_int("thaw_calls")
        host_rmmod = self._host_attr_int("rmmod_stock_calls")
        self._invariant(
            host_thaw == 0 and self._own_thaw_calls == 0,
            f"thaw must never be called (host={host_thaw}, own={self._own_thaw_calls})",
        )
        self._invariant(
            host_rmmod == 0 and self._own_rmmod_stock_calls == 0,
            f"stock must never be rmmod'ed (host={host_rmmod})",
        )
        auto_reboots = self._host_attr_int("auto_reboots")
        reboot_calls = self._host_attr_int("reboots")
        reboot_flag = bool(
            self._reboot_attempted or reboot_calls > 0 or auto_reboots > 0
        )
        if outcome not in OUTCOMES:
            self._invariant(False, f"unknown outcome {outcome!r}")

        if plan_valid:
            arm_seq = self._first_event_seq("dmsw_arm")
            first_freeze_seq = self._first_event_seq("fsfreeze")
            first_dma_seq = self._first_event_seq("dma_step")
            if self._freeze_attempts:
                self._invariant(
                    arm_seq is not None
                    and first_freeze_seq is not None
                    and arm_seq < first_freeze_seq,
                    "DMSW must be armed before the first fsfreeze",
                )
                self._invariant(
                    outcome != OUTCOME_ABORTED,
                    "after the freeze window the outcome cannot be ABORTED",
                )
                self._invariant(
                    reboot_flag,
                    "a reboot must always happen after any freeze attempt",
                )
            if self._dma_attempted:
                self._invariant(
                    first_freeze_seq is not None
                    and first_dma_seq is not None
                    and first_freeze_seq < first_dma_seq,
                    "DMA must not run before freezes",
                )
                self._invariant(
                    arm_seq is not None
                    and first_dma_seq is not None
                    and arm_seq < first_dma_seq,
                    "DMSW must be armed before DMA steps",
                )
                self._invariant(
                    all(self._preflight.get(k) is True for k in self._preflight),
                    "DMA must not run unless every P0/P1 precondition passed",
                )
                self._invariant(
                    self._quiesce.get("ok") is True,
                    "DMA must not run unless quiesce gate passed",
                )
                self._invariant(
                    set(plan.freeze_mounts) == set(D19_FREEZE_MOUNTS)
                    and not check_freeze_list(plan.freeze_mounts),
                    "DMA must not run unless freeze list is the exact D19 list",
                )
                self._invariant(
                    len(self._frozen_ok) == len(plan.freeze_mounts)
                    and len(self._frozen_verified) == len(plan.freeze_mounts)
                    and set(self._frozen_verified) == set(plan.freeze_mounts)
                    and list(self._frozen_verified) == list(plan.freeze_mounts),
                    "DMA must not run unless all mounts froze and verified",
                )
                self._invariant(
                    len(self._freeze_attempts) == len(plan.freeze_mounts)
                    and len(self._frozen_ok) == len(self._freeze_attempts),
                    "DMA must not run if any freeze failed",
                )
            if self._pet_count == 0 and self._freeze_attempts:
                self._invariant(False, "DMSW was never petted during freeze window")
            for gap in self._pet_gaps:
                self._invariant(
                    gap <= plan.max_pet_interval,
                    f"pet cadence gap {gap}s exceeds {plan.max_pet_interval}s",
                )
            if outcome == OUTCOME_PASS:
                self._invariant(
                    reboot_flag,
                    "PASS requires a completed reboot",
                )
                self._invariant(
                    self._post_boot_ok is True,
                    "PASS requires post-boot baseline verification",
                )
                self._invariant(
                    tuple(self._dma_completed) == tuple(plan.dma_substeps),
                    "PASS requires all staged DMA substeps completed",
                )
            if outcome == OUTCOME_FAIL_REQUIRES_OPERATOR:
                self._invariant(
                    reboot_flag,
                    "FAIL_REQUIRES_OPERATOR requires a completed reboot",
                )
                self._invariant(
                    self._post_boot_ok is False,
                    "FAIL_REQUIRES_OPERATOR requires failed post-boot verify",
                )
                self._invariant(
                    tuple(self._dma_completed) == tuple(plan.dma_substeps),
                    "FAIL_REQUIRES_OPERATOR follows completed DMA substeps",
                )
            if outcome == OUTCOME_ABORTED:
                self._invariant(
                    not self._freeze_attempts and not self._dma_attempted,
                    "ABORTED must have zero freeze attempts and zero DMA steps",
                )
                self._invariant(
                    not bool(getattr(self.host, "armed", False)),
                    "DMSW must not remain armed after pre-freeze abort",
                )
                self._invariant(
                    not reboot_flag,
                    "pre-freeze abort must not reboot",
                )
            if outcome == OUTCOME_REBOOT_ONLY:
                self._invariant(
                    reboot_flag,
                    "REBOOT_ONLY requires a reboot (explicit or DMSW auto)",
                )
                if not self._reboot_attempted:
                    self._invariant(
                        auto_reboots > 0,
                        "REBOOT_ONLY without explicit reboot requires DMSW auto-reboot",
                    )
                if self._current_step != "reboot" or self._missed_pet:
                    pass
            if outcome in (OUTCOME_PASS, OUTCOME_FAIL_REQUIRES_OPERATOR):
                self._invariant(
                    not bool(getattr(self.host, "armed", False)),
                    "DMSW must be cleared/disarmed after the post-boot reboot",
                )

    def _finish(
        self,
        outcome: str,
        failed_phase: Optional[str],
        failed_step: Optional[str],
        reason: str,
        *,
        plan_valid: bool,
    ) -> Dict[str, Any]:
        self._audit(outcome, plan_valid)
        plan = self._active_plan
        host_thaw = self._host_attr_int("thaw_calls")
        host_rmmod = self._host_attr_int("rmmod_stock_calls")
        reboot_calls = self._host_attr_int("reboots")
        auto_reboots = self._host_attr_int("auto_reboots")
        reboot_flag = bool(
            self._reboot_attempted or reboot_calls > 0 or auto_reboots > 0
        )
        state = {
            OUTCOME_PASS: "DONE_PASS",
            OUTCOME_ABORTED: "DONE_ABORTED_PRE_FREEZE",
            OUTCOME_REBOOT_ONLY: "DONE_REBOOT_ONLY",
            OUTCOME_FAIL_REQUIRES_OPERATOR: "DONE_FAIL_REQUIRES_OPERATOR",
        }.get(outcome, "DONE")
        report: Dict[str, Any] = {
            "model": "D19 single-device containment (host-only state machine)",
            "outcome": outcome,
            "state": state,
            "final_phase": self._phase,
            "failed_phase": None if outcome == OUTCOME_PASS else failed_phase,
            "failed_step": None if outcome == OUTCOME_PASS else failed_step,
            "reason": reason,
            "reboot": reboot_flag,
            "reboot_required": reboot_flag,
            "reboot_action_issued": self._reboot_attempted,
            "reboot_calls": reboot_calls,
            "dmsw_auto_reboots": auto_reboots,
            "missed_pet": self._missed_pet,
            "thaw_calls": host_thaw + self._own_thaw_calls,
            "orchestrator_thaw_calls": self._own_thaw_calls,
            "host_thaw_calls": host_thaw,
            "rmmod_stock_calls": host_rmmod + self._own_rmmod_stock_calls,
            "arm_count": self._arm_count,
            "arm_attempted": self._arm_attempted,
            "pet_count": self._pet_count,
            "disarm_count": self._disarm_count,
            "max_pet_gap_s": self._max_pet_gap,
            "pet_gaps_s": list(self._pet_gaps),
            "freeze_mounts": list(plan.freeze_mounts),
            "freeze_attempts": list(self._freeze_attempts),
            "frozen_mounts": list(self._frozen_ok),
            "verified_frozen": list(self._frozen_verified),
            "dma_substeps_planned": list(plan.dma_substeps),
            "dma_steps_attempted": list(self._dma_attempted),
            "dma_steps_completed": list(self._dma_completed),
            "post_boot_verify": self._post_boot_json,
            "post_boot_ok": self._post_boot_ok,
            "preflight": dict(self._preflight),
            "quiesce": dict(self._quiesce),
            "invariant_violations": [dict(v) for v in self._violations],
            "invariants_ok": not self._violations,
            "events": list(self._events),
            "host_events": self._host_events_snapshot(),
        }
        return report


__all__ = [
    "DMA_SUBSTEPS",
    "DMSW_TIMEOUT_S",
    "MAX_PET_INTERVAL_S",
    "POST_BOOT_REQUIRED_CHECKS",
    "OUTCOME_PASS",
    "OUTCOME_ABORTED",
    "OUTCOME_REBOOT_ONLY",
    "OUTCOME_FAIL_REQUIRES_OPERATOR",
    "OUTCOMES",
    "HostFault",
    "DMSWAutoReboot",
    "Host",
    "D19Plan",
    "validate_plan",
    "MockHost",
    "D19Orchestrator",
]
