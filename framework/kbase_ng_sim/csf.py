# Python 3.12 stdlib, host-only behavioral model (no hardware access).
"""CsfBootModel: behavioral model of the r44p1 CSF MCU boot/interface path.

This is a BEHAVIORAL MODEL built from the stock source sequence, not a firmware
emulator and not a silicon validator. It models:

  * firmware image parsing via kbase_ng_sim.firmware.parse_firmware()
  * required shared interface entry (fixed VA 0x04000000 from
    mali_kbase_mem.h KBASE_REG_ZONE_MCU_SHARED_BASE << PAGE_SHIFT)
  * interface page allocation/mapping through injectable callbacks (default:
    MockPlatform PagePool)
  * load_mmu_tables step with an injectable callback/check
  * stop/disable MCU sequence and MCU enable gate
  * boot-complete event wait, fail-closed timeout
  * GLB_VERSION encode/decode and version acceptance
  * capability exposure: GLB version, features, group count, prfcnt size,
    instruction features
  * doorbell ring only after boot and modeled global request ack/timeout
  * fault-injection profiles for each failure mode

It cannot validate silicon behavior, timing, cache/MMU hardware details, or
what real MCU firmware executes internally. All shared interface memory is a
host bytearray populated by the model.

Source references (pinned r44p1 tree):
  * csf/mali_kbase_csf_firmware.c: firmware load sequence, disable_mcu,
    wait_mcu_status_value, CSF_MAX_FW_STOP_LOOPS=100000, enable_mcu
    (writes GPU_CONTROL_REG(MCU_CONTROL) = MCU_CNTRL_AUTO), ring_doorbell,
    set_global_request, wait_for_global_request, parse_capabilities
  * csf/mali_kbase_csf_firmware.h: GLB_VERSION helpers, CSF_NUM_DOORBELL=24,
    CSF_HW_DOORBELL_PAGE_OFFSET, CSF_HW_DOORBELL_PAGE_SIZE=0x10000,
    MIN_SUPPORTED_CSGS=3, MAX_SUPPORTED_CSGS=31
  * csf/mali_kbase_csf_registers.h: GLB_* offsets, GLB_REQ_* bits, GLB_ACK
  * csf/mali_kbase_csf.c lines ~1304-1308: version gate (major < 3 invalid;
    major == 3 && minor < 2 invalid). NOTE: stock parse_capabilities() only
    rejects version == 0; the major/minor rule above is from dvs_supported()
    in mali_kbase_csf.c and is applied here as the boot acceptance gate as
    requested for this model.
  * gpu/backend/mali_kbase_gpu_regmap_csf.h: MCU_CONTROL=0x700,
    MCU_STATUS=0x704, MCU_CNTRL_ENABLE/AUTO/DISABLE, MCU_STATUS_HALTED,
    DOORBELLS_BASE=0x80000 (fetched read-only from the same pinned commit).
"""

from __future__ import annotations

from dataclasses import dataclass
import struct
from typing import Callable, List, Optional, Sequence, Tuple, Union

from .firmware import (
    FirmwareImage,
    FirmwareInterface,
    SHARED_INTERFACE_VA,
    parse_firmware,
)
from .platform import (
    CSF_HW_DOORBELL_PAGE_SIZE,
    CSF_KERNEL_DOORBELL_NR,
    CSF_NUM_DOORBELL,
    MCU_CONTROL,
    MCU_CNTRL_AUTO,
    MCU_CNTRL_DISABLE,
    MCU_CNTRL_ENABLE,
    MCU_STATUS,
    MCU_STATUS_HALTED,
    MockPlatform,
    PAGE_SIZE,
    PlatformError,
    PagePoolError,
    doorbell_offset,
)

# ---------------------------------------------------------------------------
# Constants from r44p1 CSF source
# ---------------------------------------------------------------------------
CSF_MAX_FW_STOP_LOOPS = 100000  # mali_kbase_csf_firmware.c line ~130
MIN_SUPPORTED_CSGS = 3          # mali_kbase_csf_firmware.h
MAX_SUPPORTED_CSGS = 31         # mali_kbase_csf_firmware.h

# GLB control block register offsets (mali_kbase_csf_registers.h).
GLB_VERSION = 0x0000
GLB_FEATURES = 0x0004
GLB_INPUT_VA = 0x0008
GLB_OUTPUT_VA = 0x000C
GLB_GROUP_NUM = 0x0010
GLB_GROUP_STRIDE = 0x0014
GLB_PRFCNT_SIZE = 0x0018
GLB_INSTR_FEATURES = 0x001C
GROUP_CONTROL_0 = 0x1000

# GLB input block offsets (same header).
GLB_REQ = 0x0000
GLB_DB_REQ = 0x0008

# GLB output block offsets (same header).
GLB_ACK = 0x0000
GLB_DB_ACK = 0x0008

# GLB request masks (mali_kbase_csf_registers.h).
GLB_REQ_HALT_MASK = 0x1 << 0
GLB_REQ_CFG_PROGRESS_TIMER_MASK = 0x1 << 1
GLB_REQ_CFG_ALLOC_EN_MASK = 0x1 << 2
GLB_REQ_CFG_PWROFF_TIMER_MASK = 0x1 << 3
GLB_REQ_PROTM_ENTER_MASK = 0x1 << 4
GLB_REQ_PRFCNT_ENABLE_MASK = 0x1 << 5
GLB_REQ_PRFCNT_SAMPLE_MASK = 0x1 << 6
GLB_REQ_COUNTER_ENABLE_MASK = 0x1 << 7
GLB_REQ_PING_MASK = 0x1 << 8
GLB_REQ_FIRMWARE_CONFIG_UPDATE_MASK = 0x1 << 9
GLB_REQ_IDLE_ENABLE_SHIFT = 10
GLB_REQ_IDLE_ENABLE_MASK = 0x1 << GLB_REQ_IDLE_ENABLE_SHIFT
GLB_REQ_IDLE_DISABLE_MASK = 0x1 << GLB_REQ_IDLE_ENABLE_SHIFT
GLB_REQ_SLEEP_MASK = 0x1 << 12
GLB_REQ_INACTIVE_COMPUTE_MASK = 0x1 << 20
GLB_REQ_INACTIVE_FRAGMENT_MASK = 0x1 << 21
GLB_REQ_INACTIVE_TILER_MASK = 0x1 << 22
GLB_REQ_PROTM_EXIT_MASK = 0x1 << 23
GLB_REQ_PRFCNT_THRESHOLD_MASK = 0x1 << 24
GLB_REQ_PRFCNT_OVERFLOW_MASK = 0x1 << 25
GLB_REQ_IDLE_EVENT_MASK = 0x1 << 26
GLB_REQ_DEBUG_CSF_REQ_MASK = 0x1 << 30
GLB_REQ_DEBUG_HOST_REQ_MASK = 0x1 << 31
CSF_GLB_REQ_CFG_MASK = (
    GLB_REQ_CFG_ALLOC_EN_MASK
    | GLB_REQ_CFG_PROGRESS_TIMER_MASK
    | GLB_REQ_CFG_PWROFF_TIMER_MASK
    | GLB_REQ_IDLE_ENABLE_MASK
)

# GLB_VERSION bit layout (mali_kbase_csf_registers.h lines ~268-283 and
# mali_kbase_csf_firmware.h kbase_csf_interface_version() lines ~901-913).
GLB_VERSION_PATCH_SHIFT = 0
GLB_VERSION_PATCH_MASK = 0xFFFF << GLB_VERSION_PATCH_SHIFT
GLB_VERSION_MINOR_SHIFT = 16
GLB_VERSION_MINOR_MASK = 0xFF << GLB_VERSION_MINOR_SHIFT
GLB_VERSION_MAJOR_SHIFT = 24
GLB_VERSION_MAJOR_MASK = 0xFF << GLB_VERSION_MAJOR_SHIFT

# Linux errno used by stock wait_for_global_request_with_timeout().
ETIMEDOUT = 110

# Event names used in the platform event queue.
EVENT_BOOT_COMPLETE = "csf.firmware.boot_complete"
EVENT_GLOBAL_REQUEST = "csf.global_request_ack"

# Model-only placeholders (NOT hardware-defined constants):
# MCU_STATUS after enable is set to a nonzero value that differs from the
# stop target MCU_CNTRL_DISABLE (0), so a stalled disable is observable.
MODEL_MCU_STATUS_RUNNING = MCU_CNTRL_ENABLE
# Default modeled boot wait; stock reads csf_firmware_boot_timeout_ms module
# param / CSF_FIRMWARE_BOOT_TIMEOUT. This default is a model convenience only.
DEFAULT_BOOT_TIMEOUT_MS = 1000


# ---------------------------------------------------------------------------
# GLB version helpers and acceptance gate
# ---------------------------------------------------------------------------
def encode_glb_version(major: int, minor: int, patch: int) -> int:
    """Encode GLB_VERSION: major bits 31:24, minor 23:16, patch 15:0."""
    for name, value, max_value in (
        ("major", major, 0xFF),
        ("minor", minor, 0xFF),
        ("patch", patch, 0xFFFF),
    ):
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or value < 0
            or value > max_value
        ):
            raise ValueError(f"GLB version {name} out of range: {value!r}")
    return (
        (major << GLB_VERSION_MAJOR_SHIFT)
        | (minor << GLB_VERSION_MINOR_SHIFT)
        | (patch << GLB_VERSION_PATCH_SHIFT)
    )


def decode_glb_version(reg: int) -> Tuple[int, int, int]:
    """Decode a GLB_VERSION word into (major, minor, patch)."""
    if not isinstance(reg, int) or isinstance(reg, bool):
        raise TypeError("GLB version register must be an int")
    reg &= 0xFFFFFFFF
    major = (reg >> GLB_VERSION_MAJOR_SHIFT) & 0xFF
    minor = (reg >> GLB_VERSION_MINOR_SHIFT) & 0xFF
    patch = (reg >> GLB_VERSION_PATCH_SHIFT) & 0xFFFF
    return major, minor, patch


# Alias names matching the source helper style.
glb_version_encode = encode_glb_version
glb_version_decode = decode_glb_version


def is_glb_version_supported(reg: int) -> bool:
    """Version gate from mali_kbase_csf.c lines ~1304-1308 (dvs_supported).

    Rejects zero, major < 3, and major == 3 with minor < 2. Majors above 3
    are accepted by this gate; patch is ignored.
    """
    major, minor, _patch = decode_glb_version(reg)
    if reg & 0xFFFFFFFF == 0:
        return False
    if major < 3:
        return False
    if major == 3 and minor < 2:
        return False
    return True


GLB_VERSION_2_0_0 = encode_glb_version(2, 0, 0)
GLB_VERSION_2_5_0 = encode_glb_version(2, 5, 0)
GLB_VERSION_3_1_0 = encode_glb_version(3, 1, 0)
GLB_VERSION_3_2_0 = encode_glb_version(3, 2, 0)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------
class CsfError(Exception):
    """Base error for CSF boot/interface model failures."""


class CsfPrerequisiteError(CsfError):
    """MCU operation attempted before required prerequisites were satisfied."""


class CsfBootTimeout(CsfError):
    """Boot-complete event did not arrive within the modeled timeout."""


class CsfVersionError(CsfError):
    """GLB_VERSION missing or rejected by the acceptance gate."""


class CsfCapabilityError(CsfError):
    """GLB interface capabilities are out of the stock-validated bounds."""


class CsfDisableTimeout(CsfError):
    """MCU_STATUS did not reach the stop value within CSF_MAX_FW_STOP_LOOPS."""


class CsfDoorbellError(CsfError):
    """Doorbell ring attempted before boot or with an invalid doorbell number."""


# ---------------------------------------------------------------------------
# Fault profile and capability parameters
# ---------------------------------------------------------------------------
@dataclass
class FaultProfile:
    """Inject one or more modeled boot-path faults.

    no_boot_event:
        enable_mcu succeeds and writes MCU_CONTROL but no boot-complete event
        is raised; wait_for_boot times out and fails closed.
    bad_glb_version:
        Encoded GLB_VERSION word, or (major, minor, patch) tuple, populated in
        the shared interface instead of params.glb_version (e.g. 2.x or 3.1).
    stall_mcu_disable:
        disable_mcu writes MCU_CONTROL=MCU_CNTRL_DISABLE but MCU_STATUS never
        reaches the stop value; wait loop expires at CSF_MAX_FW_STOP_LOOPS.
    doorbell_no_ack:
        ring_doorbell writes the doorbell register but the modeled firmware
        never updates GLB_DB_ACK / GLB_ACK and raises no ack event; global
        request waits time out.
    wrong_shared_interface:
        the shared interface is mapped at virtual_start + PAGE_SIZE instead of
        virtual_start; mapping verification rejects before MCU enable.
    partial_firmware_load:
        interface mapping aborts with CsfError after mapping the first
        interface; boot helper cleanup must release partial allocations.
    """

    no_boot_event: bool = False
    bad_glb_version: Optional[Union[int, Tuple[int, int, int]]] = None
    stall_mcu_disable: bool = False
    doorbell_no_ack: bool = False
    wrong_shared_interface: bool = False
    partial_firmware_load: bool = False

    def resolved_glb_version(self) -> Optional[int]:
        if self.bad_glb_version is None:
            return None
        if isinstance(self.bad_glb_version, tuple):
            if len(self.bad_glb_version) != 3:
                raise ValueError("bad_glb_version tuple must be (major, minor, patch)")
            return encode_glb_version(*self.bad_glb_version)
        if isinstance(self.bad_glb_version, int) and not isinstance(self.bad_glb_version, bool):
            return self.bad_glb_version & 0xFFFFFFFF
        raise TypeError("bad_glb_version must be an encoded int or (major, minor, patch)")


@dataclass(frozen=True)
class CapabilityParams:
    """Modeled firmware-supplied GLB interface values.

    GLB field offsets are from mali_kbase_csf_registers.h. input_va_offset and
    output_va_offset are MODEL-ONLY choices inside the shared interface page
    (they only need to be distinct, aligned, and inside the shared region so
    iface_gpu_va_to_cpu() bounds checks can be modeled).
    """

    glb_version: int = GLB_VERSION_3_2_0
    glb_features: int = 0
    group_num: int = 4
    group_stride: int = 0x100
    prfcnt_size: int = 0
    instr_features: int = 0
    input_va_offset: int = 0x800
    output_va_offset: int = 0x400


@dataclass(frozen=True)
class InterfaceMapping:
    """Record of one mapped firmware interface."""

    name: str
    sequence_index: int
    virtual_start: int
    virtual_end: int
    va: int
    pfns: Tuple[int, ...]
    num_pages: int
    shared: bool


Allocator = Callable[[int, FirmwareInterface], Sequence[int]]
Mapper = Callable[[FirmwareInterface, Sequence[int], int], None]
Releaser = Callable[[Sequence[int]], None]
MmuLoader = Callable[["CsfBootModel"], Optional[Union[bool, int]]]


def _u32(buf: bytearray, offset: int) -> int:
    return struct.unpack_from("<I", buf, offset)[0]


def _put_u32(buf: bytearray, offset: int, value: int) -> None:
    struct.pack_into("<I", buf, offset, value & 0xFFFFFFFF)


# ---------------------------------------------------------------------------
# CSF boot model
# ---------------------------------------------------------------------------
class CsfBootModel:
    """Behavioral model of the stock CSF boot path, not firmware emulation."""

    def __init__(
        self,
        platform: MockPlatform,
        firmware: Union[bytes, bytearray, memoryview, FirmwareImage],
        *,
        faults: Optional[FaultProfile] = None,
        params: Optional[CapabilityParams] = None,
        allocate_pages: Optional[Allocator] = None,
        map_interface: Optional[Mapper] = None,
        release_pages: Optional[Releaser] = None,
        mmu_loader: Optional[MmuLoader] = None,
    ) -> None:
        if not isinstance(platform, MockPlatform):
            raise TypeError("platform must be a MockPlatform")
        if isinstance(firmware, (bytes, bytearray, memoryview)):
            image = parse_firmware(bytes(firmware))
        elif isinstance(firmware, FirmwareImage):
            image = firmware
        else:
            raise TypeError("firmware must be bytes-like or a parsed FirmwareImage")
        if image.shared_interface is None:
            raise CsfError("Shared interface region not found")

        self.platform = platform
        self.image = image
        self.shared_interface: FirmwareInterface = image.shared_interface
        self.faults = faults if faults is not None else FaultProfile()
        self.params = params if params is not None else CapabilityParams()

        self.firmware_parsed = True
        self.mapped_interfaces: List[InterfaceMapping] = []
        self.interface_allocations: List[Tuple[int, ...]] = []
        self.shared_interface_mapped = False
        self.mmu_tables_loaded = False
        self.enabled = False
        self.booted = False
        self.boot_interrupt_received = False

        self.shared_memory: Optional[bytearray] = None
        self.glb_input_va: Optional[int] = None
        self.glb_output_va: Optional[int] = None
        self.glb_version: Optional[int] = None
        self.glb_features: Optional[int] = None
        self.group_num: Optional[int] = None
        self.group_stride: Optional[int] = None
        self.prfcnt_size: Optional[int] = None
        self.instr_features: Optional[int] = None

        self.doorbell_rings: List[Tuple[int, int]] = []
        self.last_mcu_stop_loops = 0
        self.cleanup_errors: List[str] = []

        self._allocator = allocate_pages
        self._mapper = map_interface
        self._releaser = release_pages
        self._mmu_loader = mmu_loader

    # -- callbacks --------------------------------------------------------
    def _default_allocate(self, num_pages: int, iface: FirmwareInterface) -> Tuple[int, ...]:
        return self.platform.page_pool.allocate(
            num_pages, tag=f"csf_interface:0x{iface.virtual_start:x}"
        )

    def _default_map(self, iface: FirmwareInterface, pfns: Sequence[int], va: int) -> None:
        if va % PAGE_SIZE:
            raise CsfError(f"interface mapping VA 0x{va:x} is not page aligned")
        if len(pfns) != iface.num_pages:
            raise CsfError(
                f"mapping page count mismatch: got {len(pfns)}, expected {iface.num_pages}"
            )
        if self._allocator is None:
            for pfn in pfns:
                if not self.platform.page_pool.is_allocated(pfn):
                    raise CsfError(f"mapping PFN 0x{pfn:x} is not allocated from PagePool")

    def _default_release(self, pfns: Sequence[int]) -> None:
        self.platform.page_pool.free(pfns)

    # -- interface mapping ------------------------------------------------
    def map_interfaces(self) -> None:
        """Allocate and map all firmware interfaces; require shared interface.

        Calls allocate_pages(num_pages, iface) and map_interface(iface, pfns,
        va). Verification requires the shared interface mapping to start at
        its firmware-specified virtual_start (0x04000000).
        """
        if self.mapped_interfaces:
            raise CsfError("firmware interfaces already mapped")
        if self.image.shared_interface is None:
            raise CsfError("Shared interface region not found")
        interfaces = list(self.image.interfaces)
        if not interfaces:
            raise CsfError("firmware image contains no interface entries")

        allocator = self._allocator or self._default_allocate
        mapper = self._mapper or self._default_map

        for index, iface in enumerate(interfaces):
            pfns = tuple(int(p) for p in allocator(iface.num_pages, iface))
            self.interface_allocations.append(pfns)
            if len(pfns) != iface.num_pages:
                raise CsfError(
                    f"interface {index}: allocator returned {len(pfns)} pages, "
                    f"need {iface.num_pages}"
                )
            if len(set(pfns)) != len(pfns) or any(p < 0 for p in pfns):
                raise CsfError(f"interface {index}: invalid PFN list {pfns!r}")

            va = iface.virtual_start
            if self.faults.wrong_shared_interface and iface is self.shared_interface:
                va = iface.virtual_start + PAGE_SIZE

            mapper(iface, pfns, va)
            self.mapped_interfaces.append(
                InterfaceMapping(
                    name=iface.name,
                    sequence_index=index,
                    virtual_start=iface.virtual_start,
                    virtual_end=iface.virtual_end,
                    va=va,
                    pfns=pfns,
                    num_pages=iface.num_pages,
                    shared=(iface is self.shared_interface),
                )
            )
            if self.faults.partial_firmware_load:
                raise CsfError(
                    f"partial firmware load: mapping aborted after interface "
                    f"{index + 1}/{len(interfaces)}"
                )

        self._verify_shared_interface_mapping()
        self.shared_memory = bytearray(self.shared_interface.num_pages * PAGE_SIZE)

    def _verify_shared_interface_mapping(self) -> None:
        shared = self.shared_interface
        if shared.virtual_start != SHARED_INTERFACE_VA:
            raise CsfError(
                f"shared interface virtual_start 0x{shared.virtual_start:x} "
                f"!= 0x{SHARED_INTERFACE_VA:x}"
            )
        shared_maps = [m for m in self.mapped_interfaces if m.shared]
        good = [
            m
            for m in shared_maps
            if m.va == shared.virtual_start
            and m.num_pages == shared.num_pages
            and len(m.pfns) == shared.num_pages
        ]
        if not good:
            actual = shared_maps[-1].va if shared_maps else None
            if actual is None:
                raise CsfError("shared interface was not mapped")
            raise CsfError(
                f"shared interface mapped at 0x{actual:x}, expected "
                f"0x{shared.virtual_start:x}"
            )
        if shared.num_pages <= 0:
            raise CsfError("shared interface has zero pages")
        self.shared_interface_mapped = True

    def cleanup(self) -> None:
        """Best-effort release of interface allocations and teardown state."""
        errors: List[str] = []
        releaser = self._releaser or self._default_release
        for pfns in reversed(self.interface_allocations):
            try:
                releaser(pfns)
            except Exception as exc:  # cleanup must not mask the primary error
                errors.append(str(exc))
        self.interface_allocations.clear()
        self.mapped_interfaces.clear()
        self.shared_interface_mapped = False
        self.shared_memory = None
        self.mmu_tables_loaded = False
        self.booted = False
        self.enabled = False
        self.cleanup_errors.extend(errors)

    # -- MMU step ---------------------------------------------------------
    def load_mmu_tables(self) -> bool:
        """Model load_mmu_tables(): invoke optional callback, mark loaded."""
        if self.mmu_tables_loaded:
            raise CsfError("MMU tables already loaded")
        if not self.firmware_parsed:
            raise CsfPrerequisiteError("cannot load MMU tables before firmware parse")
        if self._mmu_loader is not None:
            try:
                result = self._mmu_loader(self)
            except Exception:
                self.mmu_tables_loaded = False
                raise
            if result is False or (
                isinstance(result, int) and not isinstance(result, bool) and result < 0
            ):
                raise CsfError(f"MMU table loader reported failure: {result!r}")
        self.mmu_tables_loaded = True
        return True

    # -- shared interface memory -----------------------------------------
    def _read_shared_u32(self, offset: int) -> int:
        if self.shared_memory is None:
            raise CsfError("shared interface memory is not mapped")
        if offset < 0 or offset + 4 > len(self.shared_memory) or offset % 4:
            raise CsfError(f"shared interface offset 0x{offset:x} out of range")
        return _u32(self.shared_memory, offset)

    def _write_shared_u32(self, offset: int, value: int) -> None:
        if self.shared_memory is None:
            raise CsfError("shared interface memory is not mapped")
        if offset < 0 or offset + 4 > len(self.shared_memory) or offset % 4:
            raise CsfError(f"shared interface offset 0x{offset:x} out of range")
        _put_u32(self.shared_memory, offset, value)

    def read_shared_u32(self, offset: int) -> int:
        """Read a little-endian u32 from shared interface memory (model API)."""
        return self._read_shared_u32(offset)

    def _va_to_offset(self, va: int) -> int:
        if self.shared_memory is None:
            raise CsfError("shared interface memory is not mapped")
        start = self.shared_interface.virtual_start
        end = start + len(self.shared_memory)
        if va < start or va + 4 > end or va % 4:
            raise CsfError(
                f"address 0x{va:x} not within shared interface "
                f"[0x{start:x}, 0x{end:x})"
            )
        return va - start

    def _read_shared_at_va(self, va: int) -> int:
        return self._read_shared_u32(self._va_to_offset(va))

    def _write_shared_at_va(self, va: int, value: int) -> None:
        self._write_shared_u32(self._va_to_offset(va), value)

    def _populate_shared_interface(self) -> None:
        """Model firmware filling GLB fields after boot (model behavior)."""
        if self.shared_memory is None:
            raise CsfError("shared interface memory is not mapped")
        size = len(self.shared_memory)
        if size < 0x20:
            raise CsfError("shared interface too small for GLB control block")
        self.shared_memory[:] = b"\0" * size
        version = self.faults.resolved_glb_version()
        if version is None:
            version = self.params.glb_version
        self.glb_input_va = self.shared_interface.virtual_start + self.params.input_va_offset
        self.glb_output_va = self.shared_interface.virtual_start + self.params.output_va_offset

        self._write_shared_u32(GLB_VERSION, version)
        self._write_shared_u32(GLB_FEATURES, self.params.glb_features)
        self._write_shared_u32(GLB_INPUT_VA, self.glb_input_va)
        self._write_shared_u32(GLB_OUTPUT_VA, self.glb_output_va)
        self._write_shared_u32(GLB_GROUP_NUM, self.params.group_num)
        self._write_shared_u32(GLB_GROUP_STRIDE, self.params.group_stride)
        self._write_shared_u32(GLB_PRFCNT_SIZE, self.params.prfcnt_size)
        self._write_shared_u32(GLB_INSTR_FEATURES, self.params.instr_features)

    def _parse_capabilities(self) -> None:
        """Model parse_capabilities(): validate and expose GLB fields."""
        if self.shared_memory is None:
            raise CsfError("shared interface memory is not mapped")
        version = self._read_shared_u32(GLB_VERSION)
        if version == 0:
            raise CsfVersionError(
                "Version check failed. Firmware may have failed to boot."
            )
        if not is_glb_version_supported(version):
            major, minor, patch = decode_glb_version(version)
            raise CsfVersionError(
                f"GLB_VERSION {major}.{minor}.{patch} rejected by acceptance gate "
                f"(requires major > 3 or major == 3 with minor >= 2)"
            )
        features = self._read_shared_u32(GLB_FEATURES)
        input_va = self._read_shared_u32(GLB_INPUT_VA)
        output_va = self._read_shared_u32(GLB_OUTPUT_VA)
        region_start = self.shared_interface.virtual_start
        region_end = region_start + len(self.shared_memory)
        for label, va in (("GLB_INPUT_VA", input_va), ("GLB_OUTPUT_VA", output_va)):
            if va < region_start or va >= region_end:
                raise CsfCapabilityError(
                    f"{label}=0x{va:x} outside shared interface "
                    f"[0x{region_start:x}, 0x{region_end:x})"
                )
        group_num = self._read_shared_u32(GLB_GROUP_NUM)
        if group_num < MIN_SUPPORTED_CSGS or group_num > MAX_SUPPORTED_CSGS:
            raise CsfCapabilityError(
                f"interface containing {group_num} CSGs outside range "
                f"{MIN_SUPPORTED_CSGS}-{MAX_SUPPORTED_CSGS}"
            )
        group_stride = self._read_shared_u32(GLB_GROUP_STRIDE)
        prfcnt_size = self._read_shared_u32(GLB_PRFCNT_SIZE)
        if version >= encode_glb_version(1, 1, 0):
            instr_features = self._read_shared_u32(GLB_INSTR_FEATURES)
        else:
            instr_features = 0
        end_of_groups = GROUP_CONTROL_0 + group_num * group_stride
        if end_of_groups > len(self.shared_memory):
            raise CsfCapabilityError(
                f"interface size of {self.shared_interface.num_pages} pages "
                f"exceeded by {group_num} CSGs with stride 0x{group_stride:x}"
            )

        self.glb_input_va = input_va
        self.glb_output_va = output_va
        self.glb_version = version
        self.glb_features = features
        self.group_num = group_num
        self.group_stride = group_stride
        self.prfcnt_size = prfcnt_size
        self.instr_features = instr_features

    @property
    def glb_version_decoded(self) -> Optional[Tuple[int, int, int]]:
        if self.glb_version is None:
            return None
        return decode_glb_version(self.glb_version)

    # -- MCU enable / boot wait / disable ---------------------------------
    def _missing_prerequisites(self) -> List[str]:
        missing: List[str] = []
        if not self.firmware_parsed or self.image is None or self.shared_interface is None:
            missing.append("firmware parsed")
        if not self.shared_interface_mapped or self.shared_memory is None:
            missing.append("shared interface mapped")
        if not self.mmu_tables_loaded:
            missing.append("MMU tables loaded")
        if not self.platform.powered:
            missing.append("platform powered")
        return missing

    def enable_mcu(self) -> bool:
        """Write MCU_CONTROL only after all prerequisites hold (stock AUTO)."""
        if self.enabled:
            raise CsfError("MCU already enabled")
        missing = self._missing_prerequisites()
        if missing:
            raise CsfPrerequisiteError(
                "cannot enable MCU; missing prerequisites: " + ", ".join(missing)
            )
        self.platform.write_reg("MCU_CONTROL", MCU_CNTRL_AUTO)
        self.enabled = True
        self.platform.hw_write_reg("MCU_STATUS", MODEL_MCU_STATUS_RUNNING)
        if not self.faults.no_boot_event:
            self._populate_shared_interface()
            self.platform.raise_event(EVENT_BOOT_COMPLETE)
        return True

    def wait_for_boot(self, timeout_ms: int) -> bool:
        """Wait for boot-complete interrupt; timeout is a boot failure here.

        Stock wait_for_firmware_boot() logs a timeout and clears the flag.
        This model is fail-closed: timeout raises CsfBootTimeout. On event,
        parse_capabilities() runs and failures raise without setting booted.
        """
        if not self.enabled:
            raise CsfPrerequisiteError("wait_for_boot requires enable_mcu first")
        got = self.platform.wait_event_timeout(EVENT_BOOT_COMPLETE, timeout_ms)
        self.boot_interrupt_received = got
        if not got:
            self.booted = False
            raise CsfBootTimeout(
                f"Timed out waiting for fw boot completion ({timeout_ms} ms)"
            )
        try:
            self._parse_capabilities()
        except CsfError:
            self.booted = False
            raise
        self.booted = True
        return True

    def wait_mcu_status_value(
        self,
        val: int,
        max_loops: int = CSF_MAX_FW_STOP_LOOPS,
    ) -> int:
        """Stock wait_mcu_status_value(): return 0 on match, -1 on timeout.

        Stock loop: while (--max_loops && MCU_STATUS != val) {}. On the
        stall_mcu_disable fault the modeled status is frozen, so the remaining
        loop budget is accounted without emitting 99999 duplicate reads.
        """
        if not isinstance(max_loops, int) or isinstance(max_loops, bool) or max_loops < 0:
            raise CsfError("max_loops must be a non-negative integer")
        if max_loops == 0:
            self.last_mcu_stop_loops = 0
            return -1
        loops = max_loops
        reads = 0
        while True:
            loops -= 1
            if loops == 0:
                self.last_mcu_stop_loops = max_loops
                return -1
            status = self.platform.read_reg(MCU_STATUS)
            reads += 1
            if status == val:
                self.last_mcu_stop_loops = reads
                return 0
            if self.faults.stall_mcu_disable and val == MCU_CNTRL_DISABLE:
                # Frozen status: stock would burn the remaining loop budget.
                self.last_mcu_stop_loops = max_loops
                return -1

    def wait_for_firmware_stop(self) -> bool:
        """Stock wait_for_firmware_stop(), fail-closed on timeout."""
        if self.wait_mcu_status_value(MCU_CNTRL_DISABLE) < 0:
            raise CsfDisableTimeout("Firmware failed to stop")
        return True

    def disable_mcu(self, wait: bool = True) -> bool:
        """Write MCU_CONTROL=MCU_CNTRL_DISABLE and optionally wait for stop."""
        if not self.enabled:
            raise CsfPrerequisiteError("MCU is not enabled")
        self.platform.write_reg(MCU_CONTROL, MCU_CNTRL_DISABLE)
        if not self.faults.stall_mcu_disable:
            self.platform.hw_write_reg(MCU_STATUS, MCU_CNTRL_DISABLE)
        if wait:
            self.wait_for_firmware_stop()
        self.enabled = False
        self.booted = False
        return True

    @property
    def mcu_status(self) -> int:
        """Model inspection of MCU_STATUS without adding an access-log entry."""
        return self.platform.peek_reg(MCU_STATUS)

    @property
    def mcu_halted(self) -> bool:
        """Stock kbase_csf_firmware_mcu_halted(): MCU_STATUS == HALTED."""
        return self.mcu_status == MCU_STATUS_HALTED

    # -- doorbell / global requests --------------------------------------
    def ring_doorbell(self, doorbell_nr: int = CSF_KERNEL_DOORBELL_NR) -> bool:
        """Ring a doorbell only after boot; returns modeled ack status.

        Writes (u32)1 to CSF_HW_DOORBELL_PAGE_OFFSET + nr * PAGE_SIZE (stock
        kbase_csf_ring_doorbell). With doorbell_no_ack the write happens but
        the modeled firmware updates no GLB_DB_ACK/GLB_ACK and raises no event.
        """
        if not self.booted:
            raise CsfDoorbellError("doorbell ring before firmware boot")
        if (
            not isinstance(doorbell_nr, int)
            or isinstance(doorbell_nr, bool)
            or not (0 <= doorbell_nr < CSF_NUM_DOORBELL)
        ):
            raise CsfDoorbellError(f"invalid doorbell number {doorbell_nr!r}")
        if self.glb_input_va is None or self.glb_output_va is None:
            raise CsfError("GLB interface input/output addresses not available")

        offset = doorbell_offset(doorbell_nr)
        self.platform.write_reg(offset, 1)
        self.doorbell_rings.append((self.platform.clock.now_ms, doorbell_nr))

        if self.faults.doorbell_no_ack:
            return False

        self._write_shared_at_va(self.glb_output_va + GLB_DB_ACK, 1)
        req = self._read_shared_at_va(self.glb_input_va + GLB_REQ)
        ack = self._read_shared_at_va(self.glb_output_va + GLB_ACK)
        if req != ack:
            self._write_shared_at_va(self.glb_output_va + GLB_ACK, req)
            self.platform.raise_event(EVENT_GLOBAL_REQUEST)
        return True

    def set_global_request(self, mask: int) -> int:
        """Stock set_global_request(): toggle requested mask bits vs GLB_ACK."""
        if not self.booted:
            raise CsfPrerequisiteError("global request before firmware boot")
        if (
            not isinstance(mask, int)
            or isinstance(mask, bool)
            or mask < 0
            or mask > 0xFFFFFFFF
        ):
            raise CsfError(f"invalid global request mask {mask!r}")
        if self.glb_input_va is None or self.glb_output_va is None:
            raise CsfError("GLB interface input/output addresses not available")
        ack = self._read_shared_at_va(self.glb_output_va + GLB_ACK)
        glb_req = ack ^ mask
        current = self._read_shared_at_va(self.glb_input_va + GLB_REQ)
        new_req = (current & ~mask & 0xFFFFFFFF) | (glb_req & mask)
        self._write_shared_at_va(self.glb_input_va + GLB_REQ, new_req)
        return new_req

    def _global_request_complete(self, mask: int) -> bool:
        if self.glb_input_va is None or self.glb_output_va is None:
            raise CsfError("GLB interface input/output addresses not available")
        ack = self._read_shared_at_va(self.glb_output_va + GLB_ACK)
        req = self._read_shared_at_va(self.glb_input_va + GLB_REQ)
        return (ack & mask) == (req & mask)

    def wait_for_global_request(self, mask: int, timeout_ms: int) -> int:
        """Model wait_for_global_request_with_timeout(): 0 or -ETIMEDOUT."""
        if not self.booted:
            raise CsfPrerequisiteError("global request wait before firmware boot")
        if self._global_request_complete(mask):
            if self.platform.event_pending(EVENT_GLOBAL_REQUEST):
                self.platform.wait_event_timeout(EVENT_GLOBAL_REQUEST, 0)
            return 0
        got = self.platform.wait_event_timeout(EVENT_GLOBAL_REQUEST, timeout_ms)
        if got and self._global_request_complete(mask):
            return 0
        return -ETIMEDOUT

    def request_global(self, mask: int, timeout_ms: int) -> int:
        """Convenience: set request, ring kernel doorbell, wait for ack."""
        self.set_global_request(mask)
        self.ring_doorbell(CSF_KERNEL_DOORBELL_NR)
        return self.wait_for_global_request(mask, timeout_ms)


# ---------------------------------------------------------------------------
# Top-level boot helper with paired power-off on every error path
# ---------------------------------------------------------------------------
def boot_firmware(
    platform: MockPlatform,
    fw_bytes: Union[bytes, bytearray, memoryview],
    *,
    faults: Optional[FaultProfile] = None,
    params: Optional[CapabilityParams] = None,
    allocate_pages: Optional[Allocator] = None,
    map_interface: Optional[Mapper] = None,
    release_pages: Optional[Releaser] = None,
    mmu_loader: Optional[MmuLoader] = None,
    boot_timeout_ms: int = DEFAULT_BOOT_TIMEOUT_MS,
) -> CsfBootModel:
    """Run the modeled stock boot sequence with fail-closed cleanup.

    Sequence: power_on -> parse firmware -> map interfaces -> load_mmu_tables
    -> enable_mcu -> wait_for_boot. On ANY exception after power_on: best-effort
    disable MCU if it was enabled, best-effort cleanup of mapped interface
    pages, then always power_off before re-raising. On success the model is
    returned with the platform still powered and booted (caller owns shutdown).
    """
    platform.power_on()
    model: Optional[CsfBootModel] = None
    try:
        model = CsfBootModel(
            platform,
            fw_bytes,
            faults=faults,
            params=params,
            allocate_pages=allocate_pages,
            map_interface=map_interface,
            release_pages=release_pages,
            mmu_loader=mmu_loader,
        )
        model.map_interfaces()
        model.load_mmu_tables()
        model.enable_mcu()
        model.wait_for_boot(boot_timeout_ms)
        return model
    except BaseException:
        if model is not None:
            try:
                if model.enabled:
                    model.disable_mcu(wait=True)
            except Exception:
                pass
            try:
                model.cleanup()
            except Exception:
                pass
        platform.power_off()
        raise
