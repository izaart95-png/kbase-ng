# Python 3.12 stdlib, host-only behavioral model (no hardware access).
"""MockPlatform: deterministic host-side platform model for Kbase-NG.

This is a BEHAVIORAL MODEL, not hardware and not a hardware emulator. It cannot
validate silicon behavior, real timing, cache coherency, or MCU-internal
firmware execution. Every value and register below is either taken from the
pinned r44p1 source tree or explicitly marked model-only.

Register constants used here come from:
  * csf/mali_kbase_csf_registers.h  (GLB_* offsets and request masks in csf.py)
  * csf/mali_kbase_csf_firmware.h   (CSF_NUM_DOORBELL=24,
                                     CSF_KERNEL_DOORBELL_NR=0,
                                     CSF_HW_DOORBELL_PAGE_OFFSET=DOORBELLS_BASE,
                                     CSF_HW_DOORBELL_PAGE_SIZE=0x10000)
  * gpu/backend/mali_kbase_gpu_regmap_csf.h (MCU_CONTROL=0x700,
                                     MCU_STATUS=0x704, MCU_CNTRL_ENABLE/AUTO/
                                     DISABLE, MCU_STATUS_HALTED,
                                     DOORBELLS_BASE=0x80000)
  * gpu/mali_kbase_gpu_regmap.h      (GPU_CONTROL_BASE=0x0000)

DEFAULT_PAGE_RANGES is a model-only test-backing range; it has no hardware
meaning. PagePool ranges are expressed as half-open PFN intervals
[start_pfn, end_pfn) and are always supplied explicitly by the caller (a
documented default is used only when MockPlatform is constructed without one).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

PAGE_SHIFT = 12
PAGE_SIZE = 1 << PAGE_SHIFT  # 4096 bytes

# GPU control register constants (r44p1).
GPU_CONTROL_BASE = 0x0000
MCU_CONTROL = 0x700
MCU_STATUS = 0x704
MCU_CNTRL_ENABLE = 1 << 0
MCU_CNTRL_AUTO = 1 << 1
MCU_CNTRL_DISABLE = 0
MCU_CNTRL_DOORBELL_DISABLE_SHIFT = 31
MCU_CNTRL_DOORBELL_DISABLE_MASK = 1 << MCU_CNTRL_DOORBELL_DISABLE_SHIFT
MCU_STATUS_HALTED = 1 << 1

# Doorbell control register layout (r44p1 csf firmware header/registers).
DOORBELLS_BASE = 0x0080000
CSF_HW_DOORBELL_PAGE_OFFSET = DOORBELLS_BASE
CSF_HW_DOORBELL_PAGE_SIZE = 0x10000
CSF_NUM_DOORBELL = 24
CSF_KERNEL_DOORBELL_NR = 0

# Stock default firmware name (mali_kbase_csf_firmware.c module param).
DEFAULT_FIRMWARE_NAME = "mali_csffw.bin"

# Model-only default backing range: 0x10000..0x10200 PFN (512 pages). With
# guard_pages=1 this leaves 510 allocatable PFNs, enough for the 240 interface
# pages of the r44p1 target image. This range is not a hardware fact.
DEFAULT_PAGE_RANGES: Tuple[Tuple[int, int], ...] = ((0x10000, 0x10200),)


class PlatformError(Exception):
    """Base error for host-platform model violations."""


class PagePoolError(PlatformError):
    """Raised when a page allocation/free violates the explicit page policy."""


def doorbell_offset(doorbell_nr: int) -> int:
    """Return the GPU control register offset for doorbell @doorbell_nr."""
    if not isinstance(doorbell_nr, int) or not (0 <= doorbell_nr < CSF_NUM_DOORBELL):
        raise PlatformError(f"doorbell number {doorbell_nr!r} out of range 0..{CSF_NUM_DOORBELL - 1}")
    return CSF_HW_DOORBELL_PAGE_OFFSET + doorbell_nr * CSF_HW_DOORBELL_PAGE_SIZE


class MockClock:
    """Deterministic virtual millisecond clock."""

    def __init__(self, now_ms: int = 0) -> None:
        if not isinstance(now_ms, int) or now_ms < 0:
            raise ValueError("now_ms must be a non-negative integer")
        self._now_ms = now_ms

    @property
    def now_ms(self) -> int:
        return self._now_ms

    def advance(self, ms: int) -> int:
        if not isinstance(ms, int) or ms < 0:
            raise ValueError("clock advance must be a non-negative integer of ms")
        self._now_ms += ms
        return self._now_ms


@dataclass(frozen=True)
class RegisterAccess:
    """Record of a single register operation (allowed or rejected)."""

    seq: int
    time_ms: int
    operation: str  # "read", "write", "hw_write"
    offset: int
    symbol: Optional[str]
    value: int
    allowed: bool


@dataclass(frozen=True)
class PowerEvent:
    time_ms: int
    action: str  # "power_on" | "power_off"


@dataclass(frozen=True)
class FirmwareRequest:
    time_ms: int
    name: str
    ok: bool
    size: int


@dataclass(frozen=True)
class EventRecord:
    time_ms: int
    name: str
    kind: str  # "raise" | "wait"
    result: Optional[bool]
    timeout_ms: Optional[int]


AccessHook = Callable[["MockPlatform", str, int, Optional[int]], Optional[int]]


class MockPlatform:
    """Host behavioral model of the minimal kbase platform surface.

    Surface:
      * virtual clock
      * explicitly mapped 32-bit register words/ranges (GPU control only by
        default) with full access logging and fault-injection hooks
      * PagePool for explicit physical 4 KiB page frames with guard canaries
      * event/IRQ queue with deterministic timeout advancement
      * firmware blob storage + request log
      * power_on/power_off state and call log

    No method touches a real device node, DMA, kernel driver, or firmware
    loader; everything is in-process Python state.
    """

    def __init__(
        self,
        clock: Optional[MockClock] = None,
        page_pool: Optional["PagePool"] = None,
        page_ranges: Optional[Sequence[Tuple[int, int]]] = None,
        guard_pages: int = 1,
    ) -> None:
        self.clock = clock if clock is not None else MockClock()
        if page_pool is not None and page_ranges is not None:
            raise PlatformError("supply either page_pool or page_ranges, not both")
        if page_pool is None:
            ranges = DEFAULT_PAGE_RANGES if page_ranges is None else page_ranges
            page_pool = PagePool(ranges, guard_pages=guard_pages)
        self.page_pool = page_pool

        self.powered = False
        self.power_log: List[PowerEvent] = []

        self._firmware: Dict[str, bytes] = {}
        self.firmware_log: List[FirmwareRequest] = []

        self._events: Dict[str, int] = {}
        self.event_log: List[EventRecord] = []

        self._symbols: Dict[str, int] = {}
        self._registers: Dict[int, int] = {}
        self._ranges: List[Tuple[str, int, int]] = []
        self.access_log: List[RegisterAccess] = []
        self._access_hooks: List[AccessHook] = []

        # Default explicit GPU control register map (only words used by the
        # stock boot/disable/doorbell path).
        self.map_register("MCU_CONTROL", MCU_CONTROL)
        self.map_register("MCU_STATUS", MCU_STATUS)
        for nr in range(CSF_NUM_DOORBELL):
            self.map_register(f"DOORBELL_{nr}", doorbell_offset(nr))
        # Keep symbolic aliases for constants that are not register offsets.
        self._symbols["GPU_CONTROL_BASE"] = GPU_CONTROL_BASE
        self._symbols["DOORBELLS_BASE"] = DOORBELLS_BASE

    # ------------------------------------------------------------------
    # Register/MMIO map
    # ------------------------------------------------------------------
    def map_register(self, name: str, offset: int, reset_value: int = 0) -> int:
        """Explicitly map one 32-bit register word at @offset with symbol @name."""
        if not _is_valid_offset(offset):
            raise PlatformError(f"invalid register offset {offset!r}")
        if offset in self._registers or self._in_any_range(offset):
            raise PlatformError(f"register offset 0x{offset:x} already mapped")
        if name in self._symbols:
            raise PlatformError(f"register symbol {name!r} already defined")
        self._symbols[name] = offset
        self._registers[offset] = reset_value & 0xFFFFFFFF
        return offset

    def map_range(self, name: str, start: int, end: int, reset_value: int = 0) -> None:
        """Explicitly map a half-open range [start, end) of 32-bit words."""
        if not _is_valid_offset(start) or not _is_valid_offset(end) or end <= start:
            raise PlatformError(f"invalid register range 0x{start:x}..0x{end:x}")
        if start % 4 or end % 4:
            raise PlatformError("register range must be 4-byte aligned")
        if name in self._symbols:
            raise PlatformError(f"register symbol {name!r} already defined")
        for off in range(start, end, 4):
            if off in self._registers or self._in_any_range(off):
                raise PlatformError(f"register range overlaps mapped word 0x{off:x}")
        self._symbols[name] = start
        self._ranges.append((name, start, end))
        for off in range(start, end, 4):
            self._registers[off] = reset_value & 0xFFFFFFFF

    def _in_any_range(self, offset: int) -> bool:
        return any(start <= offset < end and (offset - start) % 4 == 0
                   for _, start, end in self._ranges)

    def _range_symbol(self, offset: int) -> Optional[str]:
        for name, start, end in self._ranges:
            if start <= offset < end:
                return f"{name}+0x{offset - start:x}"
        return None

    def resolve(self, ref: int | str) -> Tuple[int, Optional[str]]:
        """Resolve a symbolic name, numeric string, or integer offset."""
        if isinstance(ref, str):
            if ref in self._symbols:
                offset = self._symbols[ref]
                return offset, ref
            try:
                offset = int(ref, 0)
            except ValueError as exc:
                raise PlatformError(f"unknown register symbol {ref!r}") from exc
            return offset, None
        if isinstance(ref, int) and not isinstance(ref, bool):
            return ref, None
        raise PlatformError(f"invalid register reference {ref!r}")

    def _mapped_symbol(self, offset: int) -> Optional[str]:
        for name, sym_offset in self._symbols.items():
            if sym_offset == offset:
                return name
        return None

    def is_mapped(self, ref: int | str) -> bool:
        try:
            offset, _ = self.resolve(ref)
        except PlatformError:
            return False
        return _is_valid_offset(offset) and (
            offset in self._registers or self._in_any_range(offset)
        )

    def _record_access(
        self,
        operation: str,
        offset: int,
        symbol: Optional[str],
        value: int,
        allowed: bool,
    ) -> RegisterAccess:
        entry = RegisterAccess(
            seq=len(self.access_log) + 1,
            time_ms=self.clock.now_ms,
            operation=operation,
            offset=offset,
            symbol=symbol if symbol is not None else self._mapped_symbol(offset),
            value=value & 0xFFFFFFFF,
            allowed=allowed,
        )
        self.access_log.append(entry)
        return entry

    def add_access_hook(self, hook: AccessHook) -> None:
        """Register a fault-injection hook.

        The hook is called before a mapped access as hook(platform, op, offset,
        value). For a read value is None and returning an int overrides the
        value returned to the caller. For a write value is the value to store.
        Raising PlatformError rejects the access (recorded as allowed=False).
        """
        if not callable(hook):
            raise TypeError("access hook must be callable")
        self._access_hooks.append(hook)

    def remove_access_hook(self, hook: AccessHook) -> None:
        try:
            self._access_hooks.remove(hook)
        except ValueError as exc:
            raise PlatformError("access hook not registered") from exc

    def _run_hooks(self, operation: str, offset: int, value: Optional[int]) -> Optional[int]:
        override: Optional[int] = None
        for hook in list(self._access_hooks):
            result = hook(self, operation, offset, value)
            if operation == "read" and result is not None:
                override = int(result)
        return override

    def read_reg(self, ref: int | str) -> int:
        """Read a mapped 32-bit register, logging the access."""
        try:
            offset, symbol = self.resolve(ref)
        except PlatformError as exc:
            self._record_access("read", -1, str(ref), 0, False)
            raise exc
        if not self._is_mapped_offset(offset):
            self._record_access("read", offset, symbol, 0, False)
            raise PlatformError(f"read from unmapped register offset 0x{offset:x}")
        try:
            override = self._run_hooks("read", offset, None)
        except PlatformError:
            self._record_access("read", offset, symbol, 0, False)
            raise
        value = self._registers[offset] if override is None else (override & 0xFFFFFFFF)
        self._record_access("read", offset, symbol, value, True)
        return value

    def write_reg(self, ref: int | str, value: int) -> None:
        """Write a mapped 32-bit register, logging the access."""
        try:
            offset, symbol = self.resolve(ref)
        except PlatformError as exc:
            self._record_access("write", -1, str(ref), int(value), False)
            raise exc
        if not isinstance(value, int) or isinstance(value, bool):
            raise PlatformError("register write value must be an int")
        if not self._is_mapped_offset(offset):
            self._record_access("write", offset, symbol, value, False)
            raise PlatformError(f"write to unmapped register offset 0x{offset:x}")
        try:
            override = self._run_hooks("write", offset, value & 0xFFFFFFFF)
        except PlatformError:
            self._record_access("write", offset, symbol, value, False)
            raise
        stored = value if override is None else override
        stored &= 0xFFFFFFFF
        self._registers[offset] = stored
        self._record_access("write", offset, symbol, stored, True)

    def hw_write_reg(self, ref: int | str, value: int) -> None:
        """Model-side hardware/firmware update of a mapped register.

        Recorded in access_log with operation="hw_write" so the distinction
        between host MMIO writes and modeled device updates stays visible.
        """
        offset, symbol = self.resolve(ref)
        if not self._is_mapped_offset(offset):
            self._record_access("hw_write", offset, symbol, int(value), False)
            raise PlatformError(f"hw write to unmapped register offset 0x{offset:x}")
        if not isinstance(value, int) or isinstance(value, bool):
            raise PlatformError("register hw_write value must be an int")
        try:
            override = self._run_hooks("hw_write", offset, value & 0xFFFFFFFF)
        except PlatformError:
            self._record_access("hw_write", offset, symbol, value, False)
            raise
        stored = (value if override is None else override) & 0xFFFFFFFF
        self._registers[offset] = stored
        self._record_access("hw_write", offset, symbol, stored, True)

    def peek_reg(self, ref: int | str) -> int:
        """Inspect a mapped register value without logging a host access."""
        offset, _ = self.resolve(ref)
        if not self._is_mapped_offset(offset):
            raise PlatformError(f"peek of unmapped register offset 0x{offset:x}")
        return self._registers[offset]

    def _is_mapped_offset(self, offset: int) -> bool:
        if not _is_valid_offset(offset) or offset % 4:
            return False
        return offset in self._registers or self._in_any_range(offset)

    # ------------------------------------------------------------------
    # Events / IRQ
    # ------------------------------------------------------------------
    def raise_event(self, name: str) -> None:
        if not isinstance(name, str) or not name:
            raise PlatformError("event name must be a non-empty string")
        self._events[name] = self._events.get(name, 0) + 1
        self.event_log.append(
            EventRecord(self.clock.now_ms, name, "raise", None, None)
        )

    def event_pending(self, name: str) -> bool:
        return self._events.get(name, 0) > 0

    def wait_event_timeout(self, name: str, timeout_ms: int) -> bool:
        """Deterministic wait_event_timeout model.

        If the named event is pending it is consumed and True is returned with
        no clock advancement. Otherwise virtual time advances by exactly
        timeout_ms and False is returned.
        """
        if not isinstance(timeout_ms, int) or isinstance(timeout_ms, bool) or timeout_ms < 0:
            raise PlatformError("timeout_ms must be a non-negative integer")
        if self._events.get(name, 0) > 0:
            self._events[name] -= 1
            self.event_log.append(
                EventRecord(self.clock.now_ms, name, "wait", True, timeout_ms)
            )
            return True
        self.clock.advance(timeout_ms)
        self.event_log.append(
            EventRecord(self.clock.now_ms, name, "wait", False, timeout_ms)
        )
        return False

    def clear_event(self, name: str) -> None:
        self._events.pop(name, None)

    # ------------------------------------------------------------------
    # Firmware storage
    # ------------------------------------------------------------------
    def provide_firmware(self, name: str, data: bytes) -> None:
        if not isinstance(name, str) or not name:
            raise PlatformError("firmware name must be a non-empty string")
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise TypeError("firmware data must be bytes-like")
        self._firmware[name] = bytes(data)

    def request_firmware(self, name: str = DEFAULT_FIRMWARE_NAME) -> bytes:
        data = self._firmware.get(name)
        ok = data is not None
        size = len(data) if data is not None else 0
        self.firmware_log.append(
            FirmwareRequest(self.clock.now_ms, name, ok, size)
        )
        if data is None:
            raise PlatformError(f"firmware image {name!r} not present in mock storage")
        return data

    # ------------------------------------------------------------------
    # Power state
    # ------------------------------------------------------------------
    def power_on(self) -> None:
        self.powered = True
        self.power_log.append(PowerEvent(self.clock.now_ms, "power_on"))

    def power_off(self) -> None:
        self.powered = False
        self.power_log.append(PowerEvent(self.clock.now_ms, "power_off"))


def _is_valid_offset(offset: int) -> bool:
    return (
        isinstance(offset, int)
        and not isinstance(offset, bool)
        and offset >= 0
        and offset % 4 == 0
        and offset <= 0xFFFFFFFF - 3
    )


class PagePool:
    """Explicit allowed physical 4 KiB page frames with guard canary pages.

    @ranges is a sequence of half-open PFN intervals [start_pfn, end_pfn).
    The first and last @guard_pages PFNs of every interval are reserved as
    canary guard pages: they are never allocated and any attempt to allocate
    them, free them, or otherwise use a PFN outside the declared ranges is
    refused. Each range must contain at least 2*guard_pages + 1 pages.
    """

    def __init__(
        self,
        ranges: Sequence[Tuple[int, int]],
        guard_pages: int = 1,
    ) -> None:
        if not isinstance(guard_pages, int) or isinstance(guard_pages, bool) or guard_pages < 0:
            raise PagePoolError("guard_pages must be a non-negative integer")
        if not ranges:
            raise PagePoolError("at least one explicit PFN range is required")
        normalized: List[Tuple[int, int]] = []
        for item in ranges:
            if not isinstance(item, (tuple, list)) or len(item) != 2:
                raise PagePoolError(f"invalid PFN range {item!r}")
            start, end = item
            if (
                not isinstance(start, int)
                or isinstance(start, bool)
                or not isinstance(end, int)
                or isinstance(end, bool)
                or start < 0
                or end <= start
            ):
                raise PagePoolError(f"invalid PFN range {item!r}")
            if (end - start) < 2 * guard_pages + 1:
                raise PagePoolError(
                    f"range [{start}, {end}) too small for {guard_pages} guard pages"
                )
            normalized.append((start, end))
        normalized.sort()
        for i in range(1, len(normalized)):
            if normalized[i][0] < normalized[i - 1][1]:
                raise PagePoolError("PFN ranges must not overlap")
        self.ranges: Tuple[Tuple[int, int], ...] = tuple(normalized)
        self.guard_pages = guard_pages

        guards: set[int] = set()
        free: set[int] = set()
        for start, end in self.ranges:
            for pfn in range(start, start + guard_pages):
                guards.add(pfn)
            for pfn in range(end - guard_pages, end):
                guards.add(pfn)
            for pfn in range(start + guard_pages, end - guard_pages):
                free.add(pfn)
        self.canary_pfns: Tuple[int, ...] = tuple(sorted(guards))
        self._guard_set = guards
        self._free = free
        self._allocated: Dict[int, str] = {}

    @staticmethod
    def pfn_to_phys(pfn: int) -> int:
        if not isinstance(pfn, int) or isinstance(pfn, bool) or pfn < 0:
            raise PagePoolError(f"invalid PFN {pfn!r}")
        return pfn << PAGE_SHIFT

    @staticmethod
    def phys_to_pfn(phys: int) -> int:
        if not isinstance(phys, int) or isinstance(phys, bool) or phys < 0 or phys % PAGE_SIZE:
            raise PagePoolError(f"invalid physical address 0x{phys:x}")
        return phys >> PAGE_SHIFT

    def contains(self, pfn: int) -> bool:
        return any(start <= pfn < end for start, end in self.ranges)

    def is_guard(self, pfn: int) -> bool:
        return pfn in self._guard_set

    def is_allocated(self, pfn: int) -> bool:
        return pfn in self._allocated

    @property
    def free_count(self) -> int:
        return len(self._free)

    @property
    def allocated(self) -> Dict[int, str]:
        return dict(self._allocated)

    def validate_pfn(self, pfn: int, *, allow_allocated: bool = True) -> int:
        if not isinstance(pfn, int) or isinstance(pfn, bool) or pfn not in range(0, 1 << 52):
            raise PagePoolError(f"invalid PFN {pfn!r}")
        if not self.contains(pfn):
            raise PagePoolError(f"PFN 0x{pfn:x} outside explicit allowed ranges")
        if pfn in self._guard_set:
            raise PagePoolError(f"PFN 0x{pfn:x} is a guard canary page")
        if not allow_allocated and pfn in self._allocated:
            raise PagePoolError(f"PFN 0x{pfn:x} is already allocated")
        return pfn

    def allocate(self, count: int = 1, tag: str = "") -> Tuple[int, ...]:
        """Allocate @count contiguous, non-guard PFNs from the allowed ranges."""
        if not isinstance(count, int) or isinstance(count, bool) or count <= 0:
            raise PagePoolError("allocation count must be a positive integer")
        for start, end in self.ranges:
            first = start + self.guard_pages
            stop = end - self.guard_pages
            pfn = first
            while pfn + count <= stop:
                if all((pfn + i) in self._free for i in range(count)):
                    result = tuple(pfn + i for i in range(count))
                    for p in result:
                        self._free.remove(p)
                        self._allocated[p] = tag
                    return result
                pfn += 1
        raise PagePoolError(
            f"cannot allocate {count} contiguous pages: outside allowed/free PFN ranges"
        )

    def allocate_pages(self, count: int = 1, tag: str = "") -> Tuple[int, ...]:
        return self.allocate(count, tag)

    def free(self, pfns: Iterable[int]) -> None:
        """Free previously allocated PFNs; rejects guard/out-of-range/double free."""
        items = list(pfns)
        if not items:
            raise PagePoolError("free requires at least one PFN")
        if len(set(items)) != len(items):
            raise PagePoolError("duplicate PFN in free list")
        for pfn in items:
            if not isinstance(pfn, int) or isinstance(pfn, bool) or not self.contains(pfn):
                raise PagePoolError(f"free of out-of-range PFN {pfn!r}")
            if pfn in self._guard_set:
                raise PagePoolError(f"refusing to free guard canary PFN 0x{pfn:x}")
            if pfn not in self._allocated:
                raise PagePoolError(f"double or unknown free of PFN 0x{pfn:x}")
        for pfn in items:
            del self._allocated[pfn]
            self._free.add(pfn)

    def free_pages(self, pfns: Iterable[int]) -> None:
        self.free(pfns)
