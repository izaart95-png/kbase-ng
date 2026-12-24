# Language: Python 3.12 (stdlib only)
# Runtime: CPython 3.12, host-side only
# Role: strict AArch64 Mali MMU page-table model matching stock r44p1 mode_aarch64.c
# Host-only model (not silicon validation); no device access primitives.

"""Strict AArch64 Mali MMU model for Kbase-NG.

Sources (pinned NothingOSS r44p1):
  mali_kbase_mmu_mode_aarch64.c  ATE/PTE encoding, flags, valid-entry counts
  mali_kbase_defs.h:105-109      MIDGARD_MMU_LEVEL / TOPLEVEL / BOTTOMLEVEL
  mali_kbase_mem.h:112-165       KBASE_REG_* flag values
  mali_kbase_mmu.h:27            KBASE_MMU_PAGE_ENTRIES = 512
  mali_kbase_mmu.c:1599,1748,2406,2465,2889,3209,3228  4 levels x 9-bit index,
                                2MB L2 huge leaf ATE rules, entry counts
  mali_kbase_gpu_regmap.h:329-333 AS_TRANSCFG_ADRMODE_AARCH64_4K

Model assumptions not fixed by source macros (documented, fail-closed):
  * 4KB granule / PAGE_SHIFT 12; 4 levels of 9-bit indices -> 48-bit VA.
  * Physical addresses are capped at 48 bits; stock masks only bits 55-58 in
    pte_to_phy_addr.  PA must be 4KB aligned and must not overlap descriptor bits.
  * L2 leaf ATE models a 2MB huge page when AddressSpace maps exactly 512 pages
    at a 2MB-aligned VA with a contiguous 2MB-aligned supplied physical range
    (or an auto-allocated contiguous aligned block).  ATEs at L0/L1 are rejected
    by the address-space walker (stock teardown says no support for them).
  * set_num_valid_entries rejects counts >512 (stock WARN_ON_ONCE then truncates).
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Iterable, Iterator, MutableSequence, Optional, Sequence

# ---------------------------------------------------------------------------
# Constants from stock source (values are literal from the cited lines)
# ---------------------------------------------------------------------------
PAGE_SHIFT = 12
PAGE_SIZE = 1 << PAGE_SHIFT
PAGE_OFFSET_MASK = PAGE_SIZE - 1
U64_MASK = (1 << 64) - 1
PAGE_MASK = U64_MASK & ~PAGE_OFFSET_MASK


def MIDGARD_MMU_LEVEL(x: int) -> int:
    """MIDGARD_MMU_LEVEL(x) (mali_kbase_defs.h:105)."""
    return x


MIDGARD_MMU_TOPLEVEL = MIDGARD_MMU_LEVEL(0)      # defs.h:107
MIDGARD_MMU_BOTTOMLEVEL = MIDGARD_MMU_LEVEL(3)   # defs.h:109
TOPLEVEL = MIDGARD_MMU_TOPLEVEL
BOTTOMLEVEL = MIDGARD_MMU_BOTTOMLEVEL
NUM_MMU_LEVELS = 4
KBASE_MMU_PAGE_ENTRIES = 512                     # mali_kbase_mmu.h:27
ENTRY_SIZE_BYTES = 8
NUM_VA_INDEX_BITS = 9
NUM_VA_INDEX_MASK = (1 << NUM_VA_INDEX_BITS) - 1  # 0x1FF

# Entry type bits (mali_kbase_mmu_mode_aarch64.c:28-36)
ENTRY_TYPE_MASK = 3
ENTRY_IS_ATE_L3 = 3
ENTRY_IS_ATE_L02 = 1
ENTRY_IS_INVAL = 2
ENTRY_IS_PTE = 3

# Entry attribute bits (mali_kbase_mmu_mode_aarch64.c:38-44)
ENTRY_ACCESS_RW = 1 << 6
ENTRY_ACCESS_RO = 3 << 6
ENTRY_ACCESS_BIT = 1 << 10
ENTRY_NX_BIT = 1 << 54
UNUSED_BIT_POSITION_IN_PAGE_DESCRIPTOR = 55
VALID_ENTRY_MASK = 0xF << UNUSED_BIT_POSITION_IN_PAGE_DESCRIPTOR

# Shareability bits (mali_kbase_defs.h:2230-2234)
SHARE_BOTH_BITS = 2 << 8
SHARE_INNER_BITS = 3 << 8

# KBASE_REG flags consumed by get_mmu_flags() (mali_kbase_mem.h:116-165)
KBASE_REG_GPU_WR = 1 << 2                 # mali_kbase_mem.h:116
KBASE_REG_GPU_NX = 1 << 3                 # mali_kbase_mem.h:118
KBASE_REG_SHARE_IN = 1 << 9               # mali_kbase_mem.h:135
KBASE_REG_SHARE_BOTH = 1 << 10            # mali_kbase_mem.h:137
KBASE_REG_GPU_RD = 1 << 14                # mali_kbase_mem.h:158
KBASE_REG_MEMATTR_MASK = 7 << 16          # mali_kbase_mem.h:163

# Union of KBASE_REG fields consumed by stock get_mmu_flags().
SUPPORTED_KBASE_REG_FLAGS = (
    KBASE_REG_GPU_WR
    | KBASE_REG_GPU_NX
    | KBASE_REG_SHARE_IN
    | KBASE_REG_SHARE_BOTH
    | KBASE_REG_GPU_RD
    | KBASE_REG_MEMATTR_MASK
)

# Model geometry (derived from 4 levels, 512 entries/table, 4KB granule).
VA_BITS = PAGE_SHIFT + NUM_MMU_LEVELS * NUM_VA_INDEX_BITS   # 48
VA_LIMIT = 1 << VA_BITS
PHYS_BITS = 48
PHYS_LIMIT = 1 << PHYS_BITS
HUGE_PAGE_PAGES = KBASE_MMU_PAGE_ENTRIES
HUGE_PAGE_SIZE = PAGE_SIZE * HUGE_PAGE_PAGES                 # 2 MiB
HUGE_PAGE_MASK = U64_MASK & ~(HUGE_PAGE_SIZE - 1)
MEMATTR_ENTRY_SHIFT = 2


def KBASE_REG_MEMATTR_INDEX(x: int) -> int:
    """KBASE_REG_MEMATTR_INDEX(x) (mali_kbase_mem.h:164)."""
    return (_check_u64(x, "x") & 7) << 16


def KBASE_REG_MEMATTR_VALUE(x: int) -> int:
    """KBASE_REG_MEMATTR_VALUE(x) (mali_kbase_mem.h:165)."""
    return (_check_u64(x, "x") & KBASE_REG_MEMATTR_MASK) >> 16


class MmuError(Exception):
    """Strict model rejection (containment, encoding, geometry, API misuse)."""


def _check_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise MmuError(f"{name} must be an int")
    return value


def _check_u64(value: object, name: str) -> int:
    ivalue = _check_int(value, name)
    if ivalue < 0 or ivalue > U64_MASK:
        raise MmuError(f"{name} does not fit in u64: {ivalue!r}")
    return ivalue


def _validate_pa(pa: object) -> int:
    p = _check_int(pa, "physical address")
    if p < 0 or p >= PHYS_LIMIT:
        raise MmuError(f"physical address outside 48-bit PA space: {p:#x}")
    if p & PAGE_OFFSET_MASK:
        raise MmuError(f"physical address not 4KB aligned: {p:#x}")
    return p


def _validate_level(level: object, *, allow_bottom: bool = True) -> int:
    lv = _check_int(level, "level")
    max_level = MIDGARD_MMU_BOTTOMLEVEL if allow_bottom else MIDGARD_MMU_BOTTOMLEVEL - 1
    if lv < MIDGARD_MMU_TOPLEVEL or lv > max_level:
        raise MmuError(f"invalid MMU level: {lv}")
    return lv


def _validate_va(va: object) -> int:
    v = _check_int(va, "virtual address")
    if v < 0 or v >= VA_LIMIT:
        raise MmuError(f"virtual address outside 48-bit VA space: {v:#x}")
    if v & PAGE_OFFSET_MASK:
        raise MmuError(f"virtual address not 4KB aligned: {v:#x}")
    return v


def _validate_va_range(va: object, n_pages: object) -> tuple[int, int]:
    v = _validate_va(va)
    n = _check_int(n_pages, "n_pages")
    if n <= 0:
        raise MmuError("n_pages must be positive")
    end = v + n * PAGE_SIZE
    if end > VA_LIMIT:
        raise MmuError(f"VA range exceeds 48-bit space: {v:#x}+{n} pages")
    return v, n


def _validate_table_range(seq: object, min_len: int = 1) -> Sequence[int]:
    if not hasattr(seq, "__len__") or not hasattr(seq, "__getitem__"):
        raise MmuError("page table must be a sequence of u64 entries")
    if len(seq) < min_len:  # type: ignore[arg-type]
        raise MmuError(f"page table needs at least {min_len} entries")
    return seq  # type: ignore[return-value]


# ---------------------------------------------------------------------------
# Containment: AllowList and PhysicalArena
# ---------------------------------------------------------------------------
def _validate_range(start: object, end: object) -> tuple[int, int]:
    s = _check_int(start, "range start")
    e = _check_int(end, "range end")
    if s < 0 or e > PHYS_LIMIT:
        raise MmuError(f"physical range outside 48-bit PA space: [{s:#x},{e:#x})")
    if s >= e:
        raise MmuError(f"empty or inverted physical range: [{s:#x},{e:#x})")
    if (s & PAGE_OFFSET_MASK) or (e & PAGE_OFFSET_MASK):
        raise MmuError(f"physical range not 4KB aligned: [{s:#x},{e:#x})")
    return s, e


class AllowList:
    """Explicit set of permitted physical 4KB frames (half-open byte ranges)."""

    def __init__(self, ranges: Iterable[tuple[int, int]]):
        normalized: list[tuple[int, int]] = []
        try:
            items = list(ranges)
        except TypeError as exc:
            raise MmuError("ranges must be an iterable of (start, end)") from exc
        for item in items:
            if not isinstance(item, (tuple, list)) or len(item) != 2:
                raise MmuError("each range must be a (start, end) pair")
            s, e = _validate_range(item[0], item[1])
            normalized.append((s, e))
        normalized.sort()
        merged: list[tuple[int, int]] = []
        for s, e in normalized:
            if merged and s <= merged[-1][1]:
                merged[-1] = (merged[-1][0], max(merged[-1][1], e))
            else:
                merged.append((s, e))
        self._ranges: tuple[tuple[int, int], ...] = tuple(merged)

    @property
    def ranges(self) -> tuple[tuple[int, int], ...]:
        return self._ranges

    @property
    def num_frames(self) -> int:
        return sum((e - s) // PAGE_SIZE for s, e in self._ranges)

    def in_allowed_range(self, pa: object) -> bool:
        if isinstance(pa, bool) or not isinstance(pa, int):
            return False
        if pa < 0 or pa >= PHYS_LIMIT or (pa & PAGE_OFFSET_MASK):
            return False
        for s, e in self._ranges:
            if s <= pa < e:
                return True
        return False

    def contains_pa(self, pa: object) -> bool:
        return self.in_allowed_range(pa)

    def __contains__(self, pa: object) -> bool:
        return self.contains_pa(pa)

    def require_pa(self, pa: object) -> int:
        p = _check_int(pa, "physical address")
        if p < 0 or p >= PHYS_LIMIT:
            raise MmuError(f"physical address outside 48-bit PA space: {p:#x}")
        if p & PAGE_OFFSET_MASK:
            raise MmuError(f"physical address not 4KB aligned: {p:#x}")
        if not self.in_allowed_range(p):
            raise MmuError(f"physical address outside allow-list: {p:#x}")
        return p

    def iter_frames(self) -> Iterator[int]:
        for s, e in self._ranges:
            for pa in range(s, e, PAGE_SIZE):
                yield pa


class PhysicalArena(AllowList):
    """Permitted physical frames with allocation ownership and canary guards."""

    def __init__(
        self,
        ranges: Iterable[tuple[int, int]],
        *,
        guard_frames: Iterable[int] = (),
        guard_ranges: Iterable[tuple[int, int]] = (),
        canary_byte: int = 0xA5,
    ):
        super().__init__(ranges)
        cb = _check_int(canary_byte, "canary_byte")
        if cb < 0 or cb > 0xFF:
            raise MmuError("canary_byte must be in 0..255")
        guard: set[int] = set()
        for item in guard_frames:
            p = _validate_pa(item)
            if not self.in_allowed_range(p):
                raise MmuError(f"guard frame outside allow-list: {p:#x}")
            guard.add(p)
        for item in guard_ranges:
            if not isinstance(item, (tuple, list)) or len(item) != 2:
                raise MmuError("each guard range must be a (start, end) pair")
            s, e = _validate_range(item[0], item[1])
            for p in range(s, e, PAGE_SIZE):
                if not self.in_allowed_range(p):
                    raise MmuError(f"guard frame outside allow-list: {p:#x}")
                guard.add(p)
        self._guard: frozenset[int] = frozenset(guard)
        self._canary_byte = cb
        self._canary_pattern = bytes([cb]) * PAGE_SIZE
        self._owners: dict[int, str] = {}
        self._released: list[int] = []
        self._memory: dict[int, bytearray] = {
            p: bytearray(self._canary_pattern) for p in guard
        }
        self._cursor_range = 0
        self._cursor_pa = self._ranges[0][0] if self._ranges else 0

    @property
    def guard_frames(self) -> tuple[int, ...]:
        return tuple(sorted(self._guard))

    @property
    def canary_frames(self) -> tuple[int, ...]:
        return self.guard_frames

    @property
    def canary_byte(self) -> int:
        return self._canary_byte

    @property
    def canary_pattern(self) -> bytes:
        return self._canary_pattern

    def is_guard(self, pa: object) -> bool:
        return isinstance(pa, int) and not isinstance(pa, bool) and pa in self._guard

    def contains_pa(self, pa: object) -> bool:
        return self.in_allowed_range(pa) and not self.is_guard(pa)

    def require_pa(self, pa: object) -> int:
        p = AllowList.require_pa(self, pa)
        if p in self._guard:
            raise MmuError(
                f"guard/canary physical frame is not mappable: {p:#x}"
            )
        return p

    def owner(self, pa: object) -> Optional[str]:
        p = _check_int(pa, "physical address")
        if p in self._guard:
            return "guard"
        return self._owners.get(p)

    def is_allocated(self, pa: object) -> bool:
        return (
            isinstance(pa, int)
            and not isinstance(pa, bool)
            and pa in self._owners
        )

    @property
    def allocated_frames(self) -> tuple[int, ...]:
        return tuple(sorted(self._owners))

    def _check_owner(self, owner: object) -> str:
        if not isinstance(owner, str) or not owner:
            raise MmuError("owner must be a non-empty string")
        return owner

    def _allocate(self, pa: int, owner: str) -> int:
        self._owners[pa] = owner
        self._memory[pa] = bytearray(PAGE_SIZE)
        return pa

    def alloc_frame(self, owner: str = "anon") -> int:
        own = self._check_owner(owner)
        while self._released:
            pa = self._released.pop()
            if (
                pa not in self._owners
                and pa not in self._guard
                and self.in_allowed_range(pa)
            ):
                return self._allocate(pa, own)
        idx = self._cursor_range
        pa = self._cursor_pa
        ranges = self._ranges
        while idx < len(ranges):
            start, end = ranges[idx]
            if pa < start:
                pa = start
            if pa >= end:
                idx += 1
                if idx < len(ranges):
                    pa = ranges[idx][0]
                continue
            if pa in self._guard or pa in self._owners:
                pa += PAGE_SIZE
                continue
            self._cursor_range = idx
            self._cursor_pa = pa + PAGE_SIZE
            return self._allocate(pa, own)
        raise MmuError("PhysicalArena exhausted: no free 4KB frame")

    def free_frame(self, pa: object, *, owner: Optional[str] = None) -> None:
        p = AllowList.require_pa(self, pa)
        if p in self._guard:
            raise MmuError(f"cannot free guard frame: {p:#x}")
        if p not in self._owners:
            raise MmuError(f"frame is not allocated by arena: {p:#x}")
        if owner is not None and self._owners[p] != owner:
            raise MmuError(
                f"owner mismatch for {p:#x}: {self._owners[p]!r} != {owner!r}"
            )
        del self._owners[p]
        self._released.append(p)

    def alloc_frames(self, count: object, owner: str = "anon") -> list[int]:
        n = _check_int(count, "count")
        if n <= 0:
            raise MmuError("count must be positive")
        own = self._check_owner(owner)
        out: list[int] = []
        try:
            for _ in range(n):
                out.append(self.alloc_frame(own))
        except Exception:
            for pa in reversed(out):
                self.free_frame(pa, owner=own)
            raise
        return out

    def alloc_contiguous(
        self,
        count: object,
        *,
        alignment_pages: int = 1,
        owner: str = "anon",
    ) -> list[int]:
        n = _check_int(count, "count")
        if n <= 0:
            raise MmuError("count must be positive")
        ap = _check_int(alignment_pages, "alignment_pages")
        if ap <= 0 or (ap & (ap - 1)):
            raise MmuError("alignment_pages must be a positive power of two")
        own = self._check_owner(owner)
        align_bytes = ap * PAGE_SIZE
        for start, end in self._ranges:
            cand = ((start + align_bytes - 1) // align_bytes) * align_bytes
            while cand + n * PAGE_SIZE <= end:
                ok = True
                for i in range(n):
                    p = cand + i * PAGE_SIZE
                    if p in self._guard or p in self._owners:
                        ok = False
                        break
                if ok:
                    for i in range(n):
                        self._allocate(cand + i * PAGE_SIZE, own)
                    return [cand + i * PAGE_SIZE for i in range(n)]
                cand += align_bytes
        raise MmuError(
            f"PhysicalArena has no contiguous aligned block of {n} frames"
        )

    def frame_bytes(self, pa: object) -> bytearray:
        p = AllowList.require_pa(self, pa)
        buf = self._memory.get(p)
        if buf is None:
            if p in self._guard:
                buf = bytearray(self._canary_pattern)
            else:
                buf = bytearray(PAGE_SIZE)
            self._memory[p] = buf
        return buf

    def read_frame(self, pa: object) -> bytes:
        return bytes(self.frame_bytes(pa))

    def write_frame(self, pa: object, data: bytes) -> None:
        p = AllowList.require_pa(self, pa)
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise MmuError("frame data must be bytes-like")
        if len(data) != PAGE_SIZE:
            raise MmuError(f"frame write must be {PAGE_SIZE} bytes")
        buf = self.frame_bytes(p)
        buf[:] = bytes(data)

    def write_u64(self, pa: object, offset: object, value: object) -> None:
        p = self.require_pa(pa)
        off = _check_int(offset, "offset")
        if off < 0 or off > PAGE_SIZE - 8 or (off & 7):
            raise MmuError(f"invalid u64 offset in frame: {off}")
        val = _check_u64(value, "value")
        struct.pack_into("<Q", self.frame_bytes(p), off, val)

    def read_u64(self, pa: object, offset: object) -> int:
        p = self.require_pa(pa)
        off = _check_int(offset, "offset")
        if off < 0 or off > PAGE_SIZE - 8 or (off & 7):
            raise MmuError(f"invalid u64 offset in frame: {off}")
        return struct.unpack_from("<Q", self.frame_bytes(p), off)[0]

    def check_canaries(self) -> bool:
        for pa in self._guard:
            buf = self._memory.get(pa)
            if buf is None or bytes(buf) != self._canary_pattern:
                raise MmuError(f"canary guard frame corrupted: {pa:#x}")
        return True


# ---------------------------------------------------------------------------
# Stock mirror functions: flags, ATE/PTE encode/decode, validity, counts
# ---------------------------------------------------------------------------
PA_MASK = (PHYS_LIMIT - 1) & ~PAGE_OFFSET_MASK
ATTRIBUTE_MASK = (
    (7 << MEMATTR_ENTRY_SHIFT)
    | ENTRY_ACCESS_RO
    | SHARE_BOTH_BITS
    | SHARE_INNER_BITS
    | ENTRY_ACCESS_BIT
    | ENTRY_NX_BIT
)
_KNOWN_ATE_BITS = (
    PA_MASK
    | ENTRY_TYPE_MASK
    | (7 << MEMATTR_ENTRY_SHIFT)
    | (3 << 6)
    | (3 << 8)
    | ENTRY_ACCESS_BIT
    | ENTRY_NX_BIT
    | VALID_ENTRY_MASK
)


def get_mmu_flags(flags: object) -> int:
    """Map KBASE_REG flags to MMU entry flags exactly like get_mmu_flags()."""
    f = _check_u64(flags, "flags")
    unsupported = f & ~SUPPORTED_KBASE_REG_FLAGS
    if unsupported:
        raise MmuError(f"unsupported KBASE_REG flag bits: {unsupported:#x}")
    mmu_flags = (KBASE_REG_MEMATTR_VALUE(f) << MEMATTR_ENTRY_SHIFT)
    if f & KBASE_REG_GPU_WR:
        mmu_flags |= ENTRY_ACCESS_RW
    elif f & KBASE_REG_GPU_RD:
        mmu_flags |= ENTRY_ACCESS_RO
    if f & KBASE_REG_GPU_NX:
        mmu_flags |= ENTRY_NX_BIT
    if f & KBASE_REG_SHARE_BOTH:
        mmu_flags |= SHARE_BOTH_BITS
    elif f & KBASE_REG_SHARE_IN:
        mmu_flags |= SHARE_INNER_BITS
    return mmu_flags


def _require_allowed(allowlist: object, pa: int) -> int:
    if not isinstance(allowlist, AllowList):
        raise MmuError("allowlist must be an AllowList or PhysicalArena")
    return allowlist.require_pa(pa)


def encode_ate(
    pa: object,
    flags: object,
    level: object,
    allowlist: object,
) -> int:
    """entry_set_ate() encoding: pa | mmu_flags | access bit | type bits."""
    lv = _validate_level(level)
    p = _validate_pa(pa)
    mmu_flags = get_mmu_flags(flags)
    _require_allowed(allowlist, p)
    entry_type = ENTRY_IS_ATE_L3 if lv == MIDGARD_MMU_BOTTOMLEVEL else ENTRY_IS_ATE_L02
    entry = p | mmu_flags | ENTRY_ACCESS_BIT | entry_type
    if entry > U64_MASK:
        raise MmuError(f"encoded ATE overflows u64: {entry:#x}")
    return entry


def encode_pte(pa: object, allowlist: object, level: object = None) -> int:
    """entry_set_pte() encoding for a page-table pointer at L0..L2."""
    if level is not None:
        _validate_level(level, allow_bottom=False)
    p = _validate_pa(pa)
    _require_allowed(allowlist, p)
    entry = (p & PAGE_MASK) | ENTRY_ACCESS_BIT | ENTRY_IS_PTE
    if entry > U64_MASK:
        raise MmuError(f"encoded PTE overflows u64: {entry:#x}")
    return entry


def pte_to_phy_addr(entry: object) -> int:
    """Stock pte_to_phy_addr(): bit0 gate, clear bits 55-58 and low 12."""
    e = _check_u64(entry, "entry")
    if not (e & 1):
        return 0
    e &= ~VALID_ENTRY_MASK
    return e & ~PAGE_OFFSET_MASK


def ate_is_valid(entry: object, level: object) -> bool:
    e = _check_u64(entry, "entry")
    lv = _validate_level(level)
    if lv == MIDGARD_MMU_BOTTOMLEVEL:
        return (e & ENTRY_TYPE_MASK) == ENTRY_IS_ATE_L3
    return (e & ENTRY_TYPE_MASK) == ENTRY_IS_ATE_L02


def pte_is_valid(entry: object, level: object) -> bool:
    e = _check_u64(entry, "entry")
    lv = _validate_level(level)
    if lv == MIDGARD_MMU_BOTTOMLEVEL:
        return False
    return (e & ENTRY_TYPE_MASK) == ENTRY_IS_PTE


@dataclass(frozen=True)
class DecodedAte:
    raw: int
    level: Optional[int]
    entry_type: int
    pa: int
    flags: int
    mmu_flags: int
    memattr: int
    access: int
    share: int
    access_bit: bool
    nx: bool
    valid_entries_field: int
    unused_bits: int
    valid: Optional[bool]
    is_ate: bool
    is_pte: bool

    @property
    def type(self) -> int:
        return self.entry_type


def decode_ate(entry: object, level: object = None) -> DecodedAte:
    raw = _check_u64(entry, "entry")
    lv: Optional[int] = None
    if level is not None:
        lv = _validate_level(level)
    entry_type = raw & ENTRY_TYPE_MASK
    pa = raw & PA_MASK
    memattr = (raw >> MEMATTR_ENTRY_SHIFT) & 7
    access = (raw >> 6) & 3
    share = (raw >> 8) & 3
    access_bit = bool(raw & ENTRY_ACCESS_BIT)
    nx = bool(raw & ENTRY_NX_BIT)
    count_field = (raw >> UNUSED_BIT_POSITION_IN_PAGE_DESCRIPTOR) & 0xF
    flags = KBASE_REG_MEMATTR_INDEX(memattr)
    if access == 1:
        flags |= KBASE_REG_GPU_WR
    elif access == 3:
        flags |= KBASE_REG_GPU_RD
    if nx:
        flags |= KBASE_REG_GPU_NX
    if share == 2:
        flags |= KBASE_REG_SHARE_BOTH
    elif share == 3:
        flags |= KBASE_REG_SHARE_IN
    mmu_flags = get_mmu_flags(flags)
    unused = raw & ~_KNOWN_ATE_BITS & U64_MASK
    if lv is None:
        valid: Optional[bool] = None
        is_ate = entry_type in (ENTRY_IS_ATE_L02, ENTRY_IS_ATE_L3)
        is_pte = entry_type == ENTRY_IS_PTE
    else:
        valid = ate_is_valid(raw, lv)
        is_ate = valid
        is_pte = pte_is_valid(raw, lv)
    return DecodedAte(
        raw=raw,
        level=lv,
        entry_type=entry_type,
        pa=pa,
        flags=flags,
        mmu_flags=mmu_flags,
        memattr=memattr,
        access=access,
        share=share,
        access_bit=access_bit,
        nx=nx,
        valid_entries_field=count_field,
        unused_bits=unused,
        valid=valid,
        is_ate=is_ate,
        is_pte=is_pte,
    )


def entries_invalidate(
    entries: MutableSequence[int],
    count: object = None,
    start: object = 0,
) -> None:
    """entries_invalidate(): set count entries at start to ENTRY_IS_INVAL."""
    if not hasattr(entries, "__setitem__") or not hasattr(entries, "__len__"):
        raise MmuError("entries must be a mutable sequence")
    st = _check_int(start, "start")
    if st < 0:
        raise MmuError("start must be non-negative")
    if count is None:
        cnt = len(entries) - st
    else:
        cnt = _check_int(count, "count")
    if cnt < 0 or st > len(entries) or st + cnt > len(entries):
        raise MmuError(f"invalidate range out of bounds: start={st} count={cnt}")
    for i in range(st, st + cnt):
        entries[i] = ENTRY_IS_INVAL


def get_num_valid_entries(pgd: Sequence[int]) -> int:
    """Pack/unpack pgd[0..2] bits 55..58 as a 12-bit count (0..4095)."""
    seq = _validate_table_range(pgd, 3)
    v0 = _check_u64(seq[0], "pgd[0]")
    v1 = _check_u64(seq[1], "pgd[1]")
    v2 = _check_u64(seq[2], "pgd[2]")
    count = (v2 & VALID_ENTRY_MASK) >> (UNUSED_BIT_POSITION_IN_PAGE_DESCRIPTOR - 8)
    count |= (v1 & VALID_ENTRY_MASK) >> (UNUSED_BIT_POSITION_IN_PAGE_DESCRIPTOR - 4)
    count |= (v0 & VALID_ENTRY_MASK) >> UNUSED_BIT_POSITION_IN_PAGE_DESCRIPTOR
    return count


def set_num_valid_entries(pgd: MutableSequence[int], count: object) -> None:
    seq = _validate_table_range(pgd, 3)
    if not hasattr(seq, "__setitem__"):
        raise MmuError("pgd must be a mutable sequence")
    cnt = _check_int(count, "count")
    if cnt < 0 or cnt > KBASE_MMU_PAGE_ENTRIES:
        raise MmuError(f"valid entry count out of range 0..512: {cnt}")
    old0 = _check_u64(seq[0], "pgd[0]")
    old1 = _check_u64(seq[1], "pgd[1]")
    old2 = _check_u64(seq[2], "pgd[2]")
    new0 = (old0 & ~VALID_ENTRY_MASK) | ((cnt & 0xF) << 55)
    new1 = (old1 & ~VALID_ENTRY_MASK) | (((cnt >> 4) & 0xF) << 55)
    new2 = (old2 & ~VALID_ENTRY_MASK) | (((cnt >> 8) & 0xF) << 55)
    seq[0] = new0 & U64_MASK
    seq[1] = new1 & U64_MASK
    seq[2] = new2 & U64_MASK


def _check_entry_target(entries: object, index: object) -> tuple[MutableSequence[int], int]:
    if not hasattr(entries, "__setitem__") or not hasattr(entries, "__len__"):
        raise MmuError("entries must be a mutable sequence")
    idx = _check_int(index, "index")
    if idx < 0 or idx >= len(entries):  # type: ignore[arg-type]
        raise MmuError(f"entry index out of range: {idx}")
    return entries, idx  # type: ignore[return-value]


def entry_set_ate(
    entries: MutableSequence[int],
    index: object,
    pa: object,
    flags: object,
    level: object,
    allowlist: object,
) -> int:
    target, idx = _check_entry_target(entries, index)
    entry = encode_ate(pa, flags, level, allowlist)
    target[idx] = entry
    return entry


def entry_set_pte(
    entries: MutableSequence[int],
    index: object,
    pa: object,
    allowlist: object,
    level: object = None,
) -> int:
    target, idx = _check_entry_target(entries, index)
    entry = encode_pte(pa, allowlist, level=level)
    target[idx] = entry
    return entry


# ---------------------------------------------------------------------------
# Address-space page-table model
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class WalkStep:
    level: int
    table_pa: int
    index: int
    entry: int
    entry_type: int


@dataclass(frozen=True)
class WalkResult:
    va: int
    level: int
    entry: int
    entry_type: int
    valid: bool
    is_leaf: bool
    is_huge: bool
    leaf_pa: Optional[int]
    table_pa: int
    decoded: DecodedAte
    path: tuple[WalkStep, ...]

    @property
    def pa(self) -> Optional[int]:
        return self.leaf_pa

    @property
    def type(self) -> int:
        return self.entry_type

    @property
    def flags(self) -> int:
        return self.decoded.flags

    @property
    def mmu_flags(self) -> int:
        return self.decoded.mmu_flags

    @property
    def is_valid(self) -> bool:
        return self.valid


@dataclass(frozen=True)
class FlushRequest:
    op: str
    va: int
    n_pages: int
    levels: tuple[int, ...]


class AddressSpace:
    """4-level AArch64 page-table model backed by a PhysicalArena."""

    def __init__(self, arena: PhysicalArena):
        if not isinstance(arena, PhysicalArena):
            raise MmuError("AddressSpace requires a PhysicalArena")
        self.arena = arena
        self.pending_flush: list[FlushRequest] = []
        self._tables: dict[int, list[int]] = {}
        self._auto_data: set[int] = set()
        root_pa = arena.alloc_frame(owner="mmu:pgd")
        try:
            arena.require_pa(root_pa)
            entries = [0] * KBASE_MMU_PAGE_ENTRIES
            entries_invalidate(entries, KBASE_MMU_PAGE_ENTRIES)
            set_num_valid_entries(entries, 0)
            self._tables[root_pa] = entries
            self._write_full_table(root_pa)
        except Exception:
            self._tables.pop(root_pa, None)
            try:
                arena.free_frame(root_pa, owner="mmu:pgd")
            except Exception:
                pass
            raise
        self.root_pa = root_pa

    # -- table helpers -----------------------------------------------------
    def _index(self, va: int, level: int) -> int:
        shift = PAGE_SHIFT + (MIDGARD_MMU_BOTTOMLEVEL - level) * NUM_VA_INDEX_BITS
        return (va >> shift) & NUM_VA_INDEX_MASK

    def _write_full_table(self, table_pa: int, entries: Optional[list[int]] = None) -> None:
        if entries is None:
            entries = self._tables[table_pa]
        if len(entries) != KBASE_MMU_PAGE_ENTRIES:
            raise MmuError("page-table page must hold exactly 512 u64 entries")
        for value in entries:
            _check_u64(value, "page-table entry")
        self.arena.write_frame(
            table_pa, struct.pack("<512Q", *entries)
        )

    def _sync_entry(self, table_pa: int, index: int) -> None:
        self.arena.write_u64(
            table_pa, index * ENTRY_SIZE_BYTES, self._tables[table_pa][index]
        )

    def _sync_indices(self, table_pa: int, indices: Iterable[int]) -> None:
        for i in set(indices):
            if 0 <= i < KBASE_MMU_PAGE_ENTRIES:
                self._sync_entry(table_pa, i)

    def _allocate_table(self, level: int) -> int:
        lv = _validate_level(level)
        if lv == MIDGARD_MMU_TOPLEVEL:
            raise MmuError("root PGD page is allocated only by AddressSpace()")
        owner = f"mmu:pt:L{lv}"
        pa = self.arena.alloc_frame(owner=owner)
        try:
            self.arena.require_pa(pa)
            entries = [ENTRY_IS_INVAL] * KBASE_MMU_PAGE_ENTRIES
            set_num_valid_entries(entries, 0)
            self._write_full_table(pa, entries)
        except Exception:
            try:
                self.arena.free_frame(pa, owner=owner)
            except Exception:
                pass
            raise
        self._tables[pa] = entries
        return pa

    def _replace_entry(self, table_pa: int, index: int, raw: int, delta: int) -> None:
        if index < 0 or index >= KBASE_MMU_PAGE_ENTRIES:
            raise MmuError(f"page-table index out of range: {index}")
        value = _check_u64(raw, "entry")
        entries = self._tables[table_pa]
        old_count = get_num_valid_entries(entries)
        new_count = old_count + delta
        if new_count < 0 or new_count > KBASE_MMU_PAGE_ENTRIES:
            raise MmuError(f"valid entry count out of range: {new_count}")
        entries[index] = value
        set_num_valid_entries(entries, new_count)
        self._sync_indices(table_pa, (index, 0, 1, 2))

    def _invalidate_entries(self, table_pa: int, start: int, count: int) -> None:
        entries = self._tables[table_pa]
        if start < 0 or count < 0 or start + count > KBASE_MMU_PAGE_ENTRIES:
            raise MmuError("invalidate range out of bounds")
        old_count = get_num_valid_entries(entries)
        if old_count < count:
            raise MmuError(
                f"valid entry count {old_count} smaller than invalidated {count}"
            )
        entries_invalidate(entries, count, start)
        set_num_valid_entries(entries, old_count - count)
        self._sync_indices(
            table_pa, list(range(start, start + count)) + [0, 1, 2]
        )

    def _prune_empty_tables(
        self, path: tuple[WalkStep, ...], table_pa: int, table_level: int
    ) -> None:
        child_pa = table_pa
        child_level = table_level
        while child_level > MIDGARD_MMU_TOPLEVEL:
            entries = self._tables.get(child_pa)
            if entries is None:
                raise MmuError("internal: missing page table during prune")
            if get_num_valid_entries(entries) != 0:
                break
            parent_step = path[child_level - 1]
            parent_pa = parent_step.table_pa
            owner = f"mmu:pt:L{child_level}"
            self.arena.free_frame(child_pa, owner=owner)
            del self._tables[child_pa]
            self._invalidate_entries(parent_pa, parent_step.index, 1)
            child_pa = parent_pa
            child_level -= 1

    def _snapshot_tables(self) -> dict[int, list[int]]:
        return {pa: list(entries) for pa, entries in self._tables.items()}

    def _restore_tables(self, snap: dict[int, list[int]]) -> None:
        new_pas = [pa for pa in self._tables if pa not in snap]
        for pa in new_pas:
            if self.arena.is_allocated(pa):
                try:
                    self.arena.free_frame(pa)
                except MmuError:
                    pass
        self._tables = {pa: list(entries) for pa, entries in snap.items()}
        for pa, entries in self._tables.items():
            self._write_full_table(pa, entries)

    def _free_auto_frames(self, frames: Iterable[int]) -> None:
        for pa in reversed(list(frames)):
            if pa in self._auto_data:
                continue
            if self.arena.is_allocated(pa):
                try:
                    self.arena.free_frame(pa)
                except MmuError:
                    pass

    def _require_huge_leaf(self, leaf_pa: int) -> None:
        if leaf_pa & (HUGE_PAGE_SIZE - 1):
            raise MmuError(f"L2 huge ATE leaf not 2MB aligned: {leaf_pa:#x}")
        for i in range(HUGE_PAGE_PAGES):
            self.arena.require_pa(leaf_pa + i * PAGE_SIZE)
        if leaf_pa + HUGE_PAGE_SIZE > PHYS_LIMIT:
            raise MmuError(f"L2 huge ATE leaf exceeds PA space: {leaf_pa:#x}")

    # -- walk --------------------------------------------------------------
    def walk(self, va: object) -> WalkResult:
        v = _validate_va(va)
        current = self.root_pa
        path: list[WalkStep] = []
        for level in range(MIDGARD_MMU_TOPLEVEL, MIDGARD_MMU_BOTTOMLEVEL + 1):
            if current not in self._tables:
                raise MmuError(
                    f"page-table chain points to unknown table frame {current:#x}"
                )
            entries = self._tables[current]
            idx = self._index(v, level)
            entry = entries[idx]
            step = WalkStep(
                level=level,
                table_pa=current,
                index=idx,
                entry=entry,
                entry_type=entry & ENTRY_TYPE_MASK,
            )
            path.append(step)
            if level == MIDGARD_MMU_BOTTOMLEVEL:
                decoded = decode_ate(entry, level)
                if ate_is_valid(entry, level):
                    leaf = decoded.pa
                    self.arena.require_pa(leaf)
                    return WalkResult(
                        va=v,
                        level=level,
                        entry=entry,
                        entry_type=step.entry_type,
                        valid=True,
                        is_leaf=True,
                        is_huge=False,
                        leaf_pa=leaf,
                        table_pa=current,
                        decoded=decoded,
                        path=tuple(path),
                    )
                return WalkResult(
                    va=v,
                    level=level,
                    entry=entry,
                    entry_type=step.entry_type,
                    valid=False,
                    is_leaf=False,
                    is_huge=False,
                    leaf_pa=None,
                    table_pa=current,
                    decoded=decoded,
                    path=tuple(path),
                )
            if pte_is_valid(entry, level):
                child = pte_to_phy_addr(entry)
                if child not in self._tables:
                    raise MmuError(
                        f"PTE at level {level} points to unknown table {child:#x}"
                    )
                self.arena.require_pa(child)
                current = child
                continue
            if ate_is_valid(entry, level):
                if level != MIDGARD_MMU_LEVEL(2):
                    raise MmuError(
                        f"ATE at level {level} unsupported; stock uses L2 huge only"
                    )
                decoded = decode_ate(entry, level)
                leaf = decoded.pa
                self._require_huge_leaf(leaf)
                return WalkResult(
                    va=v,
                    level=level,
                    entry=entry,
                    entry_type=step.entry_type,
                    valid=True,
                    is_leaf=True,
                    is_huge=True,
                    leaf_pa=leaf,
                    table_pa=current,
                    decoded=decoded,
                    path=tuple(path),
                )
            decoded = decode_ate(entry, level)
            return WalkResult(
                va=v,
                level=level,
                entry=entry,
                entry_type=step.entry_type,
                valid=False,
                is_leaf=False,
                is_huge=False,
                leaf_pa=None,
                table_pa=current,
                decoded=decoded,
                path=tuple(path),
            )
        raise MmuError("internal: walk fell through")

    # -- map / unmap -------------------------------------------------------
    def _commit_normal(self, va: int, encoded_entry: int) -> None:
        current = self.root_pa
        for level in (0, 1, 2):
            idx = self._index(va, level)
            entry = self._tables[current][idx]
            if pte_is_valid(entry, level):
                child = pte_to_phy_addr(entry)
                if child not in self._tables:
                    raise MmuError(
                        f"PTE at level {level} points to unknown table {child:#x}"
                    )
                self.arena.require_pa(child)
                current = child
                continue
            if ate_is_valid(entry, level):
                raise MmuError(f"unsupported ATE at level {level} in table path")
            child = self._allocate_table(level + 1)
            pte = encode_pte(child, self.arena, level=level)
            self._replace_entry(current, idx, pte, 1)
            current = child
        idx3 = self._index(va, 3)
        table = self._tables[current]
        entry = table[idx3]
        if ate_is_valid(entry, 3) or pte_is_valid(entry, 3):
            raise MmuError(f"mapping already exists at VA {va:#x}")
        self._replace_entry(current, idx3, encoded_entry, 1)

    def _commit_huge(self, va: int, leaf_pa: int, flags: int) -> None:
        current = self.root_pa
        for level in (0, 1):
            idx = self._index(va, level)
            entry = self._tables[current][idx]
            if pte_is_valid(entry, level):
                child = pte_to_phy_addr(entry)
                if child not in self._tables:
                    raise MmuError(
                        f"PTE at level {level} points to unknown table {child:#x}"
                    )
                self.arena.require_pa(child)
                current = child
                continue
            if ate_is_valid(entry, level):
                raise MmuError(f"unsupported ATE at level {level} in table path")
            child = self._allocate_table(level + 1)
            pte = encode_pte(child, self.arena, level=level)
            self._replace_entry(current, idx, pte, 1)
            current = child
        idx2 = self._index(va, 2)
        entries = self._tables[current]
        entry = entries[idx2]
        if ate_is_valid(entry, 2) or pte_is_valid(entry, 2):
            raise MmuError(f"L2 mapping already exists at VA {va:#x}")
        old_count = get_num_valid_entries(entries)
        if old_count >= KBASE_MMU_PAGE_ENTRIES:
            raise MmuError("L2 page table valid-entry count is full")
        entry_set_ate(entries, idx2, leaf_pa, flags, 2, self.arena)
        set_num_valid_entries(entries, old_count + 1)
        self._sync_indices(current, (idx2, 0, 1, 2))

    def map_page_range(
        self,
        va: object,
        n_pages: object,
        flags: object,
        physical_frames: Optional[Iterable[int]] = None,
    ) -> list[int]:
        v, n = _validate_va_range(va, n_pages)
        get_mmu_flags(flags)  # reject unsupported flags before allocation
        frames: Optional[list[int]] = None
        if physical_frames is not None:
            try:
                raw_frames = list(physical_frames)
            except TypeError as exc:
                raise MmuError("physical_frames must be iterable of PAs") from exc
            if len(raw_frames) != n:
                raise MmuError(
                    f"physical_frames length {len(raw_frames)} != n_pages {n}"
                )
            frames = []
            for item in raw_frames:
                p = _validate_pa(item)
                self.arena.require_pa(p)
                if p in self._tables or p in self._auto_data:
                    raise MmuError(f"cannot map MMU-owned frame as data: {p:#x}")
                own = self.arena.owner(p)
                if own is not None and own.startswith("mmu:"):
                    raise MmuError(f"cannot map MMU-owned frame as data: {p:#x}")
                frames.append(p)
        for i in range(n):
            existing = self.walk(v + i * PAGE_SIZE)
            if existing.valid:
                raise MmuError(
                    f"mapping overlaps existing leaf at VA {v + i * PAGE_SIZE:#x}"
                )
        auto = frames is None
        auto_frames: list[int] = []
        huge = False
        huge_aligned = n == HUGE_PAGE_PAGES and (v & (HUGE_PAGE_SIZE - 1)) == 0
        if auto:
            owner = f"mmu:data:{v:#x}"
            if huge_aligned:
                try:
                    frames = self.arena.alloc_contiguous(
                        HUGE_PAGE_PAGES,
                        alignment_pages=HUGE_PAGE_PAGES,
                        owner=owner,
                    )
                    huge = True
                except MmuError:
                    frames = None
            if frames is None:
                frames = self.arena.alloc_frames(n, owner=owner)
            auto_frames = frames
        elif huge_aligned:
            f0 = frames[0]
            if (f0 & (HUGE_PAGE_SIZE - 1)) == 0 and all(
                frames[i] == f0 + i * PAGE_SIZE for i in range(HUGE_PAGE_PAGES)
            ):
                huge = True
        assert frames is not None
        try:
            if huge:
                encode_ate(frames[0], flags, 2, self.arena)
                leaf_entries: list[int] = []
            else:
                leaf_entries = [
                    encode_ate(frame, flags, 3, self.arena) for frame in frames
                ]
            snap = self._snapshot_tables()
            try:
                if huge:
                    self._commit_huge(v, frames[0], flags)
                else:
                    for i in range(n):
                        self._commit_normal(v + i * PAGE_SIZE, leaf_entries[i])
            except Exception:
                self._restore_tables(snap)
                raise
        except Exception:
            if auto:
                self._free_auto_frames(auto_frames)
            raise
        if auto:
            self._auto_data.update(frames)
        self.pending_flush.append(
            FlushRequest("map", v, n, (2,) if huge else (3,))
        )
        return list(frames)

    def unmap(self, va: object, n_pages: object = 1) -> list[int]:
        v, n = _validate_va_range(va, n_pages)
        end = v + n * PAGE_SIZE
        for i in range(n):
            page_va = v + i * PAGE_SIZE
            r = self.walk(page_va)
            if not r.valid:
                raise MmuError(f"unmap of unmapped VA: {page_va:#x}")
            if r.is_huge:
                hb = page_va & HUGE_PAGE_MASK
                if v > hb or end < hb + HUGE_PAGE_SIZE:
                    raise MmuError(
                        "partial 2MB huge-page unmap rejected (stock pcount=0)"
                    )
        unmapped: list[int] = []
        levels: set[int] = set()
        cur = v
        remaining = n
        while remaining > 0:
            r = self.walk(cur)
            if not r.valid:
                raise MmuError(f"internal: unmap walk lost leaf at {cur:#x}")
            idx = r.path[-1].index
            if r.is_huge:
                if (cur & (HUGE_PAGE_SIZE - 1)) or remaining < HUGE_PAGE_PAGES:
                    raise MmuError("partial 2MB huge-page unmap rejected")
                leaf = r.leaf_pa
                assert leaf is not None
                self._invalidate_entries(r.table_pa, idx, 1)
                self._prune_empty_tables(r.path, r.table_pa, 2)
                for j in range(HUGE_PAGE_PAGES):
                    frame = leaf + j * PAGE_SIZE
                    unmapped.append(frame)
                    if frame in self._auto_data:
                        self.arena.free_frame(frame)
                        self._auto_data.discard(frame)
                levels.add(2)
                cur += HUGE_PAGE_SIZE
                remaining -= HUGE_PAGE_PAGES
            else:
                leaf = r.leaf_pa
                assert leaf is not None
                self._invalidate_entries(r.table_pa, idx, 1)
                self._prune_empty_tables(r.path, r.table_pa, 3)
                if leaf in self._auto_data:
                    self.arena.free_frame(leaf)
                    self._auto_data.discard(leaf)
                unmapped.append(leaf)
                levels.add(3)
                cur += PAGE_SIZE
                remaining -= 1
        self.pending_flush.append(
            FlushRequest("unmap", v, n, tuple(sorted(levels)))
        )
        return unmapped

    def take_pending_flushes(self) -> list[FlushRequest]:
        out = list(self.pending_flush)
        self.pending_flush.clear()
        return out

    def clear_pending_flush(self) -> None:
        self.pending_flush.clear()

    @property
    def has_pending_flush(self) -> bool:
        return bool(self.pending_flush)
