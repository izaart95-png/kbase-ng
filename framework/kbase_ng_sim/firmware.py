"""r44p1 CSF firmware image parser (host-only model).

Mirrors the load-time checks and entry parsing in stock kbase r44p1:

    csf/mali_kbase_csf_firmware.c
      - FIRMWARE_HEADER_MAGIC 0xC3F13A6E, header length 0x14, version 0.3
      - entry_type()/entry_size()/entry_update()/entry_optional()
      - load_firmware_entry() dispatch and per-type validation
      - parse_memory_setup_entry()
    csf/mali_kbase_csf_firmware_cfg.c  (configuration entries)
    csf/mali_kbase_csf_trace_buffer.c  (trace buffer entries)
    csf/mali_kbase_csf_firmware_log.c  (function call list entry)
    csf/mali_kbase_csf_firmware_core_dump.c (core dump entry)

Strict host model: every bounds condition the stock code relies on implicitly
(e.g. entry crossing entry_end_offset) is rejected here with -EINVAL instead
of reading past the image. That is a fail-closed superset of stock checks and
never accepts an image stock would reject (except where annotated MIRROR).
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import struct
from typing import Dict, List, Optional

# ---------------------------------------------------------------------------
# Constants from r44p1 source
# ---------------------------------------------------------------------------
FIRMWARE_HEADER_MAGIC = 0xC3F13A6E
FIRMWARE_HEADER_VERSION_MAJOR = 0
FIRMWARE_HEADER_VERSION_MINOR = 3
FIRMWARE_HEADER_LENGTH = 0x14

# Entry types (csf/mali_kbase_csf_firmware.c)
CSF_FIRMWARE_ENTRY_TYPE_INTERFACE = 0
CSF_FIRMWARE_ENTRY_TYPE_CONFIGURATION = 1
CSF_FIRMWARE_ENTRY_TYPE_TRACE_BUFFER = 3
CSF_FIRMWARE_ENTRY_TYPE_TIMELINE_METADATA = 4
CSF_FIRMWARE_ENTRY_TYPE_BUILD_INFO_METADATA = 6
CSF_FIRMWARE_ENTRY_TYPE_FUNC_CALL_LIST = 7
CSF_FIRMWARE_ENTRY_TYPE_CORE_DUMP = 9

# Entry flags (csf/mali_kbase_csf_defs.h)
CSF_FIRMWARE_ENTRY_READ = 1 << 0
CSF_FIRMWARE_ENTRY_WRITE = 1 << 1
CSF_FIRMWARE_ENTRY_EXECUTE = 1 << 2
CSF_FIRMWARE_ENTRY_CACHE_MODE = 3 << 3
CSF_FIRMWARE_ENTRY_PROTECTED = 1 << 5
CSF_FIRMWARE_ENTRY_SHARED = 1 << 30
CSF_FIRMWARE_ENTRY_ZERO = 1 << 31
CSF_FIRMWARE_ENTRY_SUPPORTED_FLAGS = (
    CSF_FIRMWARE_ENTRY_READ
    | CSF_FIRMWARE_ENTRY_WRITE
    | CSF_FIRMWARE_ENTRY_EXECUTE
    | CSF_FIRMWARE_ENTRY_PROTECTED
    | CSF_FIRMWARE_ENTRY_SHARED
    | CSF_FIRMWARE_ENTRY_ZERO
    | CSF_FIRMWARE_ENTRY_CACHE_MODE
)

CSF_FIRMWARE_CACHE_MODE_NONE = 0 << 3
CSF_FIRMWARE_CACHE_MODE_CACHED = 1 << 3
CSF_FIRMWARE_CACHE_MODE_UNCACHED_COHERENT = 2 << 3
CSF_FIRMWARE_CACHE_MODE_CACHED_COHERENT = 3 << 3

INTERFACE_ENTRY_NAME_OFFSET = 0x14
CONFIGURATION_ENTRY_NAME_OFFSET = 0xC
TRACE_BUFFER_ENTRY_NAME_OFFSET = 0x1C
TL_METADATA_ENTRY_NAME_OFFSET = 0x8
BUILD_INFO_METADATA_SIZE_OFFSET = 0x4
FUNC_CALL_LIST_ENTRY_NAME_OFFSET = 0x8
CORE_DUMP_ENTRY_START_ADDR_OFFSET = 0x4

BUILD_INFO_GIT_SHA_LEN = 40
BUILD_INFO_GIT_DIRTY_LEN = 1
BUILD_INFO_GIT_SHA_PATTERN = b"git_sha: "

FW_CORE_DUMP_DATA_VERSION_MAJOR = 0
FW_CORE_DUMP_DATA_VERSION_MINOR = 1
FW_CORE_DUMP_DATA_VERSION = (FW_CORE_DUMP_DATA_VERSION_MAJOR << 8) | FW_CORE_DUMP_DATA_VERSION_MINOR

# KBASE_REG_ZONE_MCU_SHARED_BASE (mali_kbase_mem.h) = 0x04000000 >> PAGE_SHIFT
PAGE_SHIFT = 12
PAGE_SIZE = 1 << PAGE_SHIFT
KBASE_REG_ZONE_MCU_SHARED_BASE = 0x04000000 >> PAGE_SHIFT
SHARED_INTERFACE_VA = KBASE_REG_ZONE_MCU_SHARED_BASE << PAGE_SHIFT

# Linux errno values used by the stock parser.
EINVAL = 22
EPERM = 1


class FirmwareError(ValueError):
    """Stock-equivalent firmware parse failure. `code` is negative errno."""

    def __init__(self, message: str, code: int = -EINVAL):
        super().__init__(message)
        self.code = code


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class FirmwareHeader:
    magic: int
    version_major: int
    version_minor: int
    version_hash: int
    entry_end_offset: int
    file_size: int


@dataclass(frozen=True)
class FirmwareEntry:
    offset: int
    header: int
    entry_type: int
    size: int
    updatable: bool
    optional: bool
    sha256: str


@dataclass(frozen=True)
class FirmwareInterface:
    entry: FirmwareEntry
    flags: int
    virtual_start: int
    virtual_end: int
    data_start: int
    data_end: int
    name: str
    virtual_exe_start: int
    num_pages: int
    protected: bool
    shared: bool
    cache_mode: int


@dataclass(frozen=True)
class FirmwareConfig:
    entry: FirmwareEntry
    address: int
    min: int
    max: int
    name: str
    updatable: bool


@dataclass(frozen=True)
class TraceBuffer:
    entry: FirmwareEntry
    type: int
    size_address: int
    insert_address: int
    extract_address: int
    data_address: int
    trace_enable: int
    trace_enable_entry_count: int
    name: str
    updatable: bool


@dataclass(frozen=True)
class TimelineMetadata:
    entry: FirmwareEntry
    data_start: int
    data_size: int
    name: str
    data_sha256: str


@dataclass(frozen=True)
class BuildInfo:
    entry: FirmwareEntry
    meta_start_addr: int
    git_sha: Optional[str]  # exact stock string, may carry trailing ' ' or '+'


@dataclass(frozen=True)
class FuncCallList:
    entry: FirmwareEntry
    va_start: int
    va_end: int


@dataclass(frozen=True)
class CoreDump:
    entry: FirmwareEntry
    version: int
    mcu_regs_addr: int


@dataclass(frozen=True)
class UnknownEntry:
    entry: FirmwareEntry
    optional: bool


@dataclass
class FirmwareImage:
    data_size: int
    sha256: str
    header: FirmwareHeader
    entries: List[FirmwareEntry] = field(default_factory=list)
    interfaces: List[FirmwareInterface] = field(default_factory=list)
    configs: List[FirmwareConfig] = field(default_factory=list)
    trace_buffers: List[TraceBuffer] = field(default_factory=list)
    timeline_metadata: List[TimelineMetadata] = field(default_factory=list)
    build_info: Optional[BuildInfo] = None
    func_call_lists: List[FuncCallList] = field(default_factory=list)
    core_dumps: List[CoreDump] = field(default_factory=list)
    unknown_entries: List[UnknownEntry] = field(default_factory=list)
    shared_interface: Optional[FirmwareInterface] = None

    # -- lookup helpers ----------------------------------------------------
    def interface_by_va(self, virtual_start: int) -> Optional[FirmwareInterface]:
        for iface in self.interfaces:
            if iface.virtual_start == virtual_start:
                return iface
        return None

    def config_by_name(self, name: str) -> Optional[FirmwareConfig]:
        for cfg in self.configs:
            if cfg.name == name:
                return cfg
        return None

    def trace_by_name(self, name: str) -> Optional[TraceBuffer]:
        for buf in self.trace_buffers:
            if buf.name == name:
                return buf
        return None

    def timeline_by_name(self, name: str) -> Optional[TimelineMetadata]:
        for item in self.timeline_metadata:
            if item.name == name:
                return item
        return None

    def summary(self) -> Dict[str, object]:
        """Machine-readable summary used by CLI and golden comparison."""
        return {
            "file_size": self.data_size,
            "sha256": self.sha256,
            "header": {
                "magic_hex": f"0x{self.header.magic:08x}",
                "version_major": self.header.version_major,
                "version_minor": self.header.version_minor,
                "version_hash_hex": f"0x{self.header.version_hash:08x}",
                "entry_end_offset": self.header.entry_end_offset,
            },
            "entry_count": len(self.entries),
            "entries": [
                {
                    "offset": e.offset,
                    "type": e.entry_type,
                    "size": e.size,
                    "updatable": e.updatable,
                    "optional": e.optional,
                    "header_hex": f"0x{e.header:08x}",
                    "sha256": e.sha256,
                }
                for e in self.entries
            ],
            "interfaces": [
                {
                    "flags_hex": f"0x{i.flags:x}",
                    "virtual_start": i.virtual_start,
                    "virtual_end": i.virtual_end,
                    "data_start": i.data_start,
                    "data_end": i.data_end,
                    "name": i.name,
                    "virtual_exe_start": i.virtual_exe_start,
                    "num_pages": i.num_pages,
                    "protected": i.protected,
                    "shared": i.shared,
                    "cache_mode": i.cache_mode,
                }
                for i in self.interfaces
            ],
            "configs": [
                {
                    "address": c.address,
                    "min": c.min,
                    "max": c.max,
                    "name": c.name,
                    "updatable": c.updatable,
                }
                for c in self.configs
            ],
            "trace_buffers": [
                {
                    "type": t.type,
                    "size_address": t.size_address,
                    "insert_address": t.insert_address,
                    "extract_address": t.extract_address,
                    "data_address": t.data_address,
                    "trace_enable": t.trace_enable,
                    "trace_enable_entry_count": t.trace_enable_entry_count,
                    "name": t.name,
                    "updatable": t.updatable,
                }
                for t in self.trace_buffers
            ],
            "timeline_metadata": [
                {
                    "data_start": m.data_start,
                    "data_size": m.data_size,
                    "name": m.name,
                    "data_sha256": m.data_sha256,
                }
                for m in self.timeline_metadata
            ],
            "build_info": None
            if self.build_info is None
            else {
                "meta_start_addr": self.build_info.meta_start_addr,
                "git_sha": self.build_info.git_sha,
            },
            "func_call_lists": [
                {"va_start": f.va_start, "va_end": f.va_end} for f in self.func_call_lists
            ],
            "core_dumps": [
                {"version": d.version, "mcu_regs_addr": d.mcu_regs_addr}
                for d in self.core_dumps
            ],
            "unknown_optional_types": sorted({u.entry.entry_type for u in self.unknown_entries}),
            "shared_interface": None
            if self.shared_interface is None
            else {
                "virtual_start": self.shared_interface.virtual_start,
                "virtual_end": self.shared_interface.virtual_end,
                "flags_hex": f"0x{self.shared_interface.flags:x}",
                "num_pages": self.shared_interface.num_pages,
            },
        }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
def _u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def _entry_type(header: int) -> int:
    return header & 0xFF


def _entry_size(header: int) -> int:
    return (header >> 8) & 0xFF


def _entry_update(header: int) -> bool:
    return bool((header >> 30) & 0x1)


def _entry_optional(header: int) -> bool:
    return bool((header >> 31) & 0x1)


def _cstring(data: bytes) -> str:
    """C string view: bytes up to first NUL, decoded with replacement."""
    end = data.find(b"\0")
    if end >= 0:
        data = data[:end]
    return data.decode("utf-8", errors="replace")


def _parse_git_sha(data: bytes, meta_start_addr: int) -> Optional[str]:
    """Mirror parse_build_info_metadata_entry() git SHA extraction."""
    if meta_start_addr >= len(data):
        raise FirmwareError(
            f"build-info meta_start_addr 0x{meta_start_addr:x} outside image"
        )
    # Stock uses strstr() on the image's C string starting at meta_start_addr.
    nul = data.find(b"\0", meta_start_addr)
    region = data[meta_start_addr:] if nul < 0 else data[meta_start_addr:nul]
    pos = region.find(BUILD_INFO_GIT_SHA_PATTERN)
    if pos < 0:
        return None
    tail = region[pos + len(BUILD_INFO_GIT_SHA_PATTERN):]
    if len(tail) < BUILD_INFO_GIT_SHA_LEN + BUILD_INFO_GIT_DIRTY_LEN:
        return None
    chars: List[str] = []
    i = 0
    while i < BUILD_INFO_GIT_SHA_LEN and i < len(tail):
        ch = chr(tail[i])
        if ch not in "0123456789abcdefABCDEF":
            break
        chars.append(ch)
        i += 1
    if i < len(tail) and chr(tail[i]) in (" ", "+"):
        chars.append(chr(tail[i]))
    return "".join(chars)


# ---------------------------------------------------------------------------
# Entry parsing
# ---------------------------------------------------------------------------
def _parse_interface(data: bytes, entry: FirmwareEntry, payload: bytes) -> FirmwareInterface:
    # load_firmware_entry() already removed the 4-byte header and checked
    # payload_len >= INTERFACE_ENTRY_NAME_OFFSET + sizeof(u32) == 0x18.
    if len(payload) < INTERFACE_ENTRY_NAME_OFFSET + 4:
        raise FirmwareError("Interface memory setup entry too short")
    flags, virtual_start, virtual_end, data_start, data_end = struct.unpack_from(
        "<5I", payload, 0
    )
    if data_end < data_start:
        raise FirmwareError(
            f"Firmware corrupt, data_end < data_start (0x{data_end:x}<0x{data_start:x})"
        )
    if virtual_end < virtual_start:
        raise FirmwareError(
            f"Firmware corrupt, virtual_end < virtual_start "
            f"(0x{virtual_end:x}<0x{virtual_start:x})"
        )
    if data_end > len(data):
        raise FirmwareError(
            f"Firmware corrupt, data_end=0x{data_end:x} > fw->size=0x{len(data):x}"
        )
    if (virtual_start & (PAGE_SIZE - 1)) != 0 or (virtual_end & (PAGE_SIZE - 1)) != 0:
        raise FirmwareError(
            f"Firmware corrupt: virtual addresses not page aligned: "
            f"0x{virtual_start:x}-0x{virtual_end:x}"
        )
    if (flags & CSF_FIRMWARE_ENTRY_SUPPORTED_FLAGS) != flags:
        raise FirmwareError(
            f"Firmware contains interface with unsupported flags (0x{flags:x})"
        )

    name_area = payload[INTERFACE_ENTRY_NAME_OFFSET:]
    nul = name_area.find(b"\0")
    if nul < 0:
        raise FirmwareError("Memory setup entry name is not NUL-terminated")
    name = name_area[:nul].decode("utf-8", errors="replace")
    # Stock requires size >= name_offset + name_len + 1 + sizeof(u32).
    vex_off = INTERFACE_ENTRY_NAME_OFFSET + nul + 1
    if len(payload) < vex_off + 4:
        raise FirmwareError(
            "Memory setup entry too short to contain virtual_exe_start"
        )
    virtual_exe_start = _u32(payload, vex_off)
    num_pages = (virtual_end - virtual_start) >> PAGE_SHIFT
    cache_mode = flags & CSF_FIRMWARE_ENTRY_CACHE_MODE
    shared = virtual_start == SHARED_INTERFACE_VA
    return FirmwareInterface(
        entry=entry,
        flags=flags,
        virtual_start=virtual_start,
        virtual_end=virtual_end,
        data_start=data_start,
        data_end=data_end,
        name=name,
        virtual_exe_start=virtual_exe_start,
        num_pages=num_pages,
        protected=bool(flags & CSF_FIRMWARE_ENTRY_PROTECTED),
        shared=shared,
        cache_mode=cache_mode,
    )


def _parse_config(entry: FirmwareEntry, payload: bytes) -> FirmwareConfig:
    if len(payload) < CONFIGURATION_ENTRY_NAME_OFFSET + 4:
        raise FirmwareError("Configuration option entry too short")
    address, min_val, max_val = struct.unpack_from("<3I", payload, 0)
    name = _cstring(payload[CONFIGURATION_ENTRY_NAME_OFFSET:])
    return FirmwareConfig(
        entry=entry,
        address=address,
        min=min_val,
        max=max_val,
        name=name,
        updatable=entry.updatable,
    )


def _parse_trace_buffer(entry: FirmwareEntry, payload: bytes) -> TraceBuffer:
    if len(payload) < TRACE_BUFFER_ENTRY_NAME_OFFSET + 4:
        raise FirmwareError("Trace Buffer entry too short")
    (
        buf_type,
        size_address,
        insert_address,
        extract_address,
        data_address,
        trace_enable,
        trace_enable_entry_count,
    ) = struct.unpack_from("<7I", payload, 0)
    name = _cstring(payload[TRACE_BUFFER_ENTRY_NAME_OFFSET:])
    return TraceBuffer(
        entry=entry,
        type=buf_type,
        size_address=size_address,
        insert_address=insert_address,
        extract_address=extract_address,
        data_address=data_address,
        trace_enable=trace_enable,
        trace_enable_entry_count=trace_enable_entry_count,
        name=name,
        updatable=entry.updatable,
    )


def _parse_timeline(
    data: bytes, entry: FirmwareEntry, payload: bytes
) -> TimelineMetadata:
    if len(payload) < TL_METADATA_ENTRY_NAME_OFFSET + 4:
        raise FirmwareError("Timeline metadata entry too short")
    data_start, data_size = struct.unpack_from("<2I", payload, 0)
    data_end = data_start + data_size
    if data_end > len(data):
        raise FirmwareError(
            f"Firmware corrupt, file truncated? data_end=0x{data_end:x} > "
            f"fw->size=0x{len(data):x}"
        )
    name = _cstring(payload[TL_METADATA_ENTRY_NAME_OFFSET:])
    blob = data[data_start:data_end]
    return TimelineMetadata(
        entry=entry,
        data_start=data_start,
        data_size=data_size,
        name=name,
        data_sha256=hashlib.sha256(blob).hexdigest(),
    )


def _parse_build_info(data: bytes, entry: FirmwareEntry, payload: bytes) -> BuildInfo:
    if len(payload) < BUILD_INFO_METADATA_SIZE_OFFSET + 4:
        raise FirmwareError("Build info metadata entry too short")
    meta_start_addr = _u32(payload, 0)
    return BuildInfo(
        entry=entry,
        meta_start_addr=meta_start_addr,
        git_sha=_parse_git_sha(data, meta_start_addr),
    )


def _parse_func_call_list(entry: FirmwareEntry, payload: bytes) -> FuncCallList:
    if len(payload) < FUNC_CALL_LIST_ENTRY_NAME_OFFSET + 4:
        raise FirmwareError("Function call list entry too short")
    va_start, va_end = struct.unpack_from("<2I", payload, 0)
    return FuncCallList(entry=entry, va_start=va_start, va_end=va_end)


def _parse_core_dump(entry: FirmwareEntry, payload: bytes) -> CoreDump:
    if len(payload) < CORE_DUMP_ENTRY_START_ADDR_OFFSET + 4:
        raise FirmwareError("FW Core dump entry too short")
    version_word = _u32(payload, 0)
    version = version_word & 0xFFFF
    if version != FW_CORE_DUMP_DATA_VERSION:
        raise FirmwareError(
            f"Unsupported core dump data version {version}",
            code=-EPERM,
        )
    mcu_regs_addr = _u32(payload, CORE_DUMP_ENTRY_START_ADDR_OFFSET)
    return CoreDump(entry=entry, version=version, mcu_regs_addr=mcu_regs_addr)


# ---------------------------------------------------------------------------
# Public parser
# ---------------------------------------------------------------------------
def parse_firmware(data: bytes) -> FirmwareImage:
    """Parse and validate a CSF firmware image like kbase r44p1 load_init()."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("firmware image must be bytes-like")
    data = bytes(data)

    if len(data) < FIRMWARE_HEADER_LENGTH:
        raise FirmwareError("Firmware too small")

    magic = _u32(data, 0)
    if magic != FIRMWARE_HEADER_MAGIC:
        raise FirmwareError(f"Incorrect firmware magic 0x{magic:08x}")

    version_minor = data[4]
    version_major = data[5]
    if (
        version_major != FIRMWARE_HEADER_VERSION_MAJOR
        or version_minor != FIRMWARE_HEADER_VERSION_MINOR
    ):
        raise FirmwareError(
            f"Firmware header version {version_major}.{version_minor} not understood"
        )

    version_hash = _u32(data, 8)
    entry_end_offset = _u32(data, 0x10)
    if entry_end_offset > len(data):
        raise FirmwareError("Firmware image is truncated")
    if entry_end_offset < FIRMWARE_HEADER_LENGTH:
        raise FirmwareError("Firmware entry table ends before header")

    header = FirmwareHeader(
        magic=magic,
        version_major=version_major,
        version_minor=version_minor,
        version_hash=version_hash,
        entry_end_offset=entry_end_offset,
        file_size=len(data),
    )

    image = FirmwareImage(
        data_size=len(data),
        sha256=hashlib.sha256(data).hexdigest(),
        header=header,
    )

    offset = FIRMWARE_HEADER_LENGTH
    while offset < entry_end_offset:
        if offset % 4 != 0:
            raise FirmwareError(
                f"Firmware entry isn't 32 bit aligned, offset=0x{offset:x}"
            )
        if offset + 4 > entry_end_offset:
            raise FirmwareError(
                f"Firmware entry header truncated at offset=0x{offset:x}"
            )
        header_word = _u32(data, offset)
        entry_type = _entry_type(header_word)
        size = _entry_size(header_word)
        updatable = _entry_update(header_word)
        optional = _entry_optional(header_word)

        if size < 4:
            raise FirmwareError(f"Size field too small: {size}")
        if size % 4 != 0:
            raise FirmwareError(
                f"Firmware entry isn't 32 bit aligned, offset=0x{offset:x} size=0x{size:x}"
            )
        if offset + size > entry_end_offset:
            raise FirmwareError(
                f"Firmware entry at offset=0x{offset:x} size=0x{size:x} crosses "
                f"entry table end 0x{entry_end_offset:x}"
            )
        if offset + size > len(data):
            raise FirmwareError(
                f"Firmware entry at offset=0x{offset:x} size=0x{size:x} crosses "
                f"image end 0x{len(data):x}"
            )

        entry_bytes = data[offset : offset + size]
        payload = entry_bytes[4:]
        entry = FirmwareEntry(
            offset=offset,
            header=header_word,
            entry_type=entry_type,
            size=size,
            updatable=updatable,
            optional=optional,
            sha256=hashlib.sha256(entry_bytes).hexdigest(),
        )
        image.entries.append(entry)

        if entry_type == CSF_FIRMWARE_ENTRY_TYPE_INTERFACE:
            iface = _parse_interface(data, entry, payload)
            image.interfaces.append(iface)
            if iface.shared:
                # MIRROR stock: last matching entry wins; stock does not reject
                # duplicates despite the comment saying there shall be one.
                image.shared_interface = iface
        elif entry_type == CSF_FIRMWARE_ENTRY_TYPE_CONFIGURATION:
            image.configs.append(_parse_config(entry, payload))
        elif entry_type == CSF_FIRMWARE_ENTRY_TYPE_TRACE_BUFFER:
            image.trace_buffers.append(_parse_trace_buffer(entry, payload))
        elif entry_type == CSF_FIRMWARE_ENTRY_TYPE_TIMELINE_METADATA:
            image.timeline_metadata.append(_parse_timeline(data, entry, payload))
        elif entry_type == CSF_FIRMWARE_ENTRY_TYPE_BUILD_INFO_METADATA:
            image.build_info = _parse_build_info(data, entry, payload)
        elif entry_type == CSF_FIRMWARE_ENTRY_TYPE_FUNC_CALL_LIST:
            image.func_call_lists.append(_parse_func_call_list(entry, payload))
        elif entry_type == CSF_FIRMWARE_ENTRY_TYPE_CORE_DUMP:
            image.core_dumps.append(_parse_core_dump(entry, payload))
        else:
            if not optional:
                raise FirmwareError(
                    f"Unsupported non-optional entry type {entry_type} in firmware"
                )
            image.unknown_entries.append(UnknownEntry(entry=entry, optional=optional))

        offset += size

    if offset != entry_end_offset:
        raise FirmwareError(
            f"Firmware entry table ended at 0x{offset:x}, expected 0x{entry_end_offset:x}"
        )
    if image.shared_interface is None:
        raise FirmwareError("Shared interface region not found")

    return image


# ---------------------------------------------------------------------------
# Target firmware expectations (mali_csffw.bin, r44p1, git_sha 82671e4a...)
# ---------------------------------------------------------------------------
TARGET_GIT_SHA = "82671e4adc0692a4700070ac9b4b8b0a6d637c52"
TARGET_EXPECTED_ENTRY_TYPES = {
    CSF_FIRMWARE_ENTRY_TYPE_INTERFACE,
    CSF_FIRMWARE_ENTRY_TYPE_CONFIGURATION,
    CSF_FIRMWARE_ENTRY_TYPE_TRACE_BUFFER,
    CSF_FIRMWARE_ENTRY_TYPE_TIMELINE_METADATA,
    CSF_FIRMWARE_ENTRY_TYPE_BUILD_INFO_METADATA,
    CSF_FIRMWARE_ENTRY_TYPE_FUNC_CALL_LIST,
    CSF_FIRMWARE_ENTRY_TYPE_CORE_DUMP,
}


def validate_target_image(image: FirmwareImage) -> List[str]:
    """Return a list of target-firmware expectation failures (empty = pass).

    These are the acceptance assertions from analysis/phase3/plan.md M3.0
    for the pulled artifact artifacts/mali_csffw.bin.
    """
    errors: List[str] = []
    h = image.header
    if h.magic != FIRMWARE_HEADER_MAGIC:
        errors.append("magic mismatch")
    if (h.version_major, h.version_minor) != (0, 3):
        errors.append(f"unexpected version {h.version_major}.{h.version_minor}")
    if not image.interfaces:
        errors.append("no interface sections")
    if image.shared_interface is None:
        errors.append("no shared interface")
    if image.build_info is None:
        errors.append("missing build info entry")
    elif image.build_info.git_sha is None:
        errors.append("build info git_sha missing/invalid")
    elif image.build_info.git_sha.rstrip(" +") != TARGET_GIT_SHA:
        errors.append(
            f"build info git_sha {image.build_info.git_sha!r} != {TARGET_GIT_SHA}"
        )
    present_types = {e.entry_type for e in image.entries}
    missing = TARGET_EXPECTED_ENTRY_TYPES - present_types
    if missing:
        errors.append(f"missing entry types {sorted(missing)}")
    if not image.configs:
        errors.append("no configuration entries")
    if not image.trace_buffers:
        errors.append("no trace buffer entries")
    return errors
