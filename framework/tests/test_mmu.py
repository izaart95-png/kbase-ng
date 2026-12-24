"""Host-only tests for the strict r44p1 AArch64 Mali MMU model."""

from __future__ import annotations

import re
import struct
import sys
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
FRAMEWORK_DIR = TESTS_DIR.parent
REPO_ROOT = FRAMEWORK_DIR.parent
sys.path.insert(0, str(FRAMEWORK_DIR))

from kbase_ng_sim import mmu as m  # noqa: E402

BASE = 0x10000000
PAGE = m.PAGE_SIZE
HUGE = m.HUGE_PAGE_SIZE


def arena_with_pages(
    pages: int = 32,
    *,
    base: int = BASE,
    guards: tuple[int, ...] = (),
    guard_ranges: tuple[tuple[int, int], ...] = (),
    canary_byte: int = 0xA5,
) -> m.PhysicalArena:
    return m.PhysicalArena(
        [(base, base + pages * PAGE)],
        guard_frames=[base + g * PAGE for g in guards],
        guard_ranges=guard_ranges,
        canary_byte=canary_byte,
    )


def make_va(l0: int, l1: int, l2: int, l3: int) -> int:
    return (l0 << 39) | (l1 << 30) | (l2 << 21) | (l3 << 12)


class ConstantsAndFlagsTests(unittest.TestCase):
    def test_source_constants_exact(self):
        self.assertEqual(m.MIDGARD_MMU_LEVEL(0), 0)
        self.assertEqual(m.MIDGARD_MMU_LEVEL(3), 3)
        self.assertEqual(m.MIDGARD_MMU_TOPLEVEL, 0)
        self.assertEqual(m.MIDGARD_MMU_BOTTOMLEVEL, 3)
        self.assertEqual(m.KBASE_MMU_PAGE_ENTRIES, 512)
        self.assertEqual(m.ENTRY_TYPE_MASK, 3)
        self.assertEqual(m.ENTRY_IS_ATE_L02, 1)
        self.assertEqual(m.ENTRY_IS_INVAL, 2)
        self.assertEqual(m.ENTRY_IS_ATE_L3, 3)
        self.assertEqual(m.ENTRY_IS_PTE, 3)
        self.assertEqual(m.ENTRY_ACCESS_RW, 1 << 6)
        self.assertEqual(m.ENTRY_ACCESS_RO, 3 << 6)
        self.assertEqual(m.ENTRY_ACCESS_BIT, 1 << 10)
        self.assertEqual(m.ENTRY_NX_BIT, 1 << 54)
        self.assertEqual(m.UNUSED_BIT_POSITION_IN_PAGE_DESCRIPTOR, 55)
        self.assertEqual(m.VALID_ENTRY_MASK, 0xF << 55)
        self.assertEqual(m.SHARE_BOTH_BITS, 2 << 8)
        self.assertEqual(m.SHARE_INNER_BITS, 3 << 8)
        self.assertEqual(m.KBASE_REG_GPU_WR, 1 << 2)
        self.assertEqual(m.KBASE_REG_GPU_NX, 1 << 3)
        self.assertEqual(m.KBASE_REG_SHARE_IN, 1 << 9)
        self.assertEqual(m.KBASE_REG_SHARE_BOTH, 1 << 10)
        self.assertEqual(m.KBASE_REG_GPU_RD, 1 << 14)
        self.assertEqual(m.KBASE_REG_MEMATTR_MASK, 7 << 16)
        self.assertEqual(m.KBASE_REG_MEMATTR_INDEX(5), 5 << 16)
        self.assertEqual(m.KBASE_REG_MEMATTR_VALUE(5 << 16), 5)

    def test_get_mmu_flags_golden(self):
        g = m.get_mmu_flags
        self.assertEqual(g(0), 0)
        self.assertEqual(g(m.KBASE_REG_GPU_WR), 0x40)
        self.assertEqual(g(m.KBASE_REG_GPU_RD), 0xC0)
        self.assertEqual(g(m.KBASE_REG_GPU_RD | m.KBASE_REG_GPU_WR), 0x40)
        self.assertEqual(g(m.KBASE_REG_GPU_NX), 1 << 54)
        self.assertEqual(g(m.KBASE_REG_SHARE_BOTH), 0x200)
        self.assertEqual(g(m.KBASE_REG_SHARE_IN), 0x300)
        self.assertEqual(
            g(m.KBASE_REG_SHARE_BOTH | m.KBASE_REG_SHARE_IN), 0x200
        )
        for idx in range(8):
            self.assertEqual(g(m.KBASE_REG_MEMATTR_INDEX(idx)), idx << 2)
        flags = (
            m.KBASE_REG_GPU_WR
            | m.KBASE_REG_GPU_NX
            | m.KBASE_REG_SHARE_BOTH
            | m.KBASE_REG_MEMATTR_INDEX(3)
        )
        self.assertEqual(g(flags), 1 << 54 | 0x24C)

    def test_unsupported_and_overflow_flags_rejected(self):
        for bad in (
            1 << 5,               # KBASE_REG_GPU_CACHED, ignored by stock
            1 << 15,              # KBASE_REG_CPU_RD, not MMU-flags input
            1 << 18 | 1 << 19,    # bit outside MEMATTR field
            1 << 40,
            1 << 64,
            -1,
            True,
        ):
            with self.subTest(flags=bad):
                with self.assertRaises(m.MmuError):
                    m.get_mmu_flags(bad)


class GoldenEncodingTests(unittest.TestCase):
    PA = 0x12345000

    def setUp(self):
        self.allow = m.AllowList([(self.PA, self.PA + PAGE)])

    def test_hand_computed_ate_golden_all_levels(self):
        pa = self.PA
        a = self.allow
        RW = m.KBASE_REG_GPU_WR
        RD = m.KBASE_REG_GPU_RD
        # flags=0: access bit 0x400 + type (1 for L0-2, 3 for L3)
        self.assertEqual(m.encode_ate(pa, 0, 0, a), 0x12345401)
        self.assertEqual(m.encode_ate(pa, 0, 1, a), 0x12345401)
        self.assertEqual(m.encode_ate(pa, 0, 2, a), 0x12345401)
        self.assertEqual(m.encode_ate(pa, 0, 3, a), 0x12345403)
        # RW adds 1<<6 = 0x40
        self.assertEqual(m.encode_ate(pa, RW, 0, a), 0x12345441)
        self.assertEqual(m.encode_ate(pa, RW, 1, a), 0x12345441)
        self.assertEqual(m.encode_ate(pa, RW, 2, a), 0x12345441)
        self.assertEqual(m.encode_ate(pa, RW, 3, a), 0x12345443)
        # RO adds 3<<6 = 0xC0
        self.assertEqual(m.encode_ate(pa, RD, 0, a), 0x123454C1)
        self.assertEqual(m.encode_ate(pa, RD, 1, a), 0x123454C1)
        self.assertEqual(m.encode_ate(pa, RD, 2, a), 0x123454C1)
        self.assertEqual(m.encode_ate(pa, RD, 3, a), 0x123454C3)

    def test_hand_computed_nx_share_memattr_golden(self):
        pa = self.PA
        a = self.allow
        flags = (
            m.KBASE_REG_GPU_WR
            | m.KBASE_REG_GPU_NX
            | m.KBASE_REG_SHARE_BOTH
            | m.KBASE_REG_MEMATTR_INDEX(3)
        )
        self.assertEqual(m.encode_ate(pa, flags, 3, a), 0x004000001234564F)
        self.assertEqual(m.encode_ate(pa, flags, 2, a), 0x004000001234564D)

        flags2 = (
            m.KBASE_REG_GPU_RD
            | m.KBASE_REG_SHARE_IN
            | m.KBASE_REG_MEMATTR_INDEX(5)
        )
        self.assertEqual(m.encode_ate(pa, flags2, 2, a), 0x123457D5)
        self.assertEqual(m.encode_ate(pa, flags2, 3, a), 0x123457D7)

    def test_all_memattr_indices_golden(self):
        expected_l0 = [
            0x12345441, 0x12345445, 0x12345449, 0x1234544D,
            0x12345451, 0x12345455, 0x12345459, 0x1234545D,
        ]
        expected_l3 = [
            0x12345443, 0x12345447, 0x1234544B, 0x1234544F,
            0x12345453, 0x12345457, 0x1234545B, 0x1234545F,
        ]
        for i in range(8):
            flags = m.KBASE_REG_GPU_WR | m.KBASE_REG_MEMATTR_INDEX(i)
            with self.subTest(memattr=i):
                self.assertEqual(
                    m.encode_ate(self.PA, flags, 0, self.allow), expected_l0[i]
                )
                self.assertEqual(
                    m.encode_ate(self.PA, flags, 3, self.allow), expected_l3[i]
                )

    def test_decode_round_trip(self):
        flags_cases = [
            0,
            m.KBASE_REG_GPU_WR,
            m.KBASE_REG_GPU_RD,
            m.KBASE_REG_GPU_WR | m.KBASE_REG_GPU_NX,
            m.KBASE_REG_GPU_RD | m.KBASE_REG_SHARE_BOTH,
            m.KBASE_REG_GPU_WR | m.KBASE_REG_SHARE_IN,
            m.KBASE_REG_GPU_WR | m.KBASE_REG_SHARE_BOTH
            | m.KBASE_REG_GPU_NX | m.KBASE_REG_MEMATTR_INDEX(7),
            m.KBASE_REG_GPU_RD | m.KBASE_REG_SHARE_IN
            | m.KBASE_REG_MEMATTR_INDEX(4),
        ]
        for level in range(4):
            for flags in flags_cases:
                entry = m.encode_ate(self.PA, flags, level, self.allow)
                dec = m.decode_ate(entry, level)
                with self.subTest(level=level, flags=flags):
                    self.assertEqual(dec.raw, entry)
                    self.assertEqual(dec.pa, self.PA)
                    self.assertEqual(dec.flags, flags)
                    self.assertEqual(dec.mmu_flags, m.get_mmu_flags(flags))
                    self.assertEqual(dec.valid, True)
                    self.assertTrue(dec.is_ate)
                    self.assertFalse(dec.is_pte)
                    self.assertTrue(dec.access_bit)
                    self.assertEqual(dec.nx, bool(flags & m.KBASE_REG_GPU_NX))
                    self.assertEqual(
                        dec.memattr, m.KBASE_REG_MEMATTR_VALUE(flags)
                    )
                    self.assertEqual(dec.unused_bits, 0)
                    self.assertEqual(dec.valid_entries_field, 0)
                    self.assertEqual(
                        dec.entry_type,
                        3 if level == 3 else 1,
                    )
                    re_encoded = m.encode_ate(
                        dec.pa, dec.flags, level, self.allow
                    )
                    self.assertEqual(re_encoded, entry)
                    self.assertIsNone(m.decode_ate(entry).valid)

    def test_count_bits_ignored_by_decode(self):
        entry = m.encode_ate(self.PA, m.KBASE_REG_GPU_RD, 2, self.allow)
        dirty = entry | (0xF << 55)
        dec = m.decode_ate(dirty, 2)
        self.assertEqual(dec.pa, self.PA)
        self.assertEqual(dec.valid_entries_field, 0xF)
        self.assertTrue(dec.valid)
        self.assertEqual(dec.flags, m.KBASE_REG_GPU_RD)
        self.assertEqual(dec.unused_bits, 0)


class PteAndValidityTests(unittest.TestCase):
    PA = 0x12345000

    def setUp(self):
        self.allow = m.AllowList([(self.PA, self.PA + PAGE)])

    def test_encode_pte_golden_and_levels(self):
        expected = 0x12345403
        for level in (None, 0, 1, 2):
            self.assertEqual(
                m.encode_pte(self.PA, self.allow, level=level), expected
            )
        self.assertEqual(m.encode_pte(self.PA, self.allow), expected)
        for bad_level in (-1, 3, 4, True):
            with self.assertRaises(m.MmuError):
                m.encode_pte(self.PA, self.allow, level=bad_level)

    def test_ate_and_pte_validity_predicates(self):
        ate02 = m.encode_ate(self.PA, 0, 2, self.allow)
        ate3 = m.encode_ate(self.PA, 0, 3, self.allow)
        pte = m.encode_pte(self.PA, self.allow)
        for level in (0, 1, 2):
            self.assertTrue(m.ate_is_valid(ate02, level))
            self.assertFalse(m.ate_is_valid(ate3, level))
            self.assertTrue(m.pte_is_valid(pte, level))
            self.assertTrue(m.pte_is_valid(ate3, level))  # same type bits
            self.assertFalse(m.pte_is_valid(ate02, level))
            self.assertFalse(m.ate_is_valid(m.ENTRY_IS_INVAL, level))
            self.assertFalse(m.pte_is_valid(m.ENTRY_IS_INVAL, level))
            self.assertFalse(m.ate_is_valid(0, level))
            self.assertFalse(m.pte_is_valid(0, level))
        self.assertTrue(m.ate_is_valid(ate3, 3))
        self.assertFalse(m.ate_is_valid(ate02, 3))
        self.assertFalse(m.pte_is_valid(pte, 3))
        self.assertFalse(m.pte_is_valid(ate3, 3))
        self.assertFalse(m.ate_is_valid(m.ENTRY_IS_INVAL, 3))
        for bad in (-1, 4, True):
            with self.assertRaises(m.MmuError):
                m.ate_is_valid(ate3, bad)
            with self.assertRaises(m.MmuError):
                m.pte_is_valid(pte, bad)

    def test_pte_to_phy_addr_stock_mask_behavior(self):
        pa = self.PA
        pte = m.encode_pte(pa, self.allow)
        self.assertEqual(m.pte_to_phy_addr(pte), pa)
        self.assertEqual(m.pte_to_phy_addr(m.ENTRY_IS_INVAL), 0)
        self.assertEqual(m.pte_to_phy_addr(0), 0)
        # bit0 clear suppresses everything, even with high PA-like bits
        self.assertEqual(m.pte_to_phy_addr(pa | 0x800 | 2), 0)
        # bits 55-58 are masked off
        self.assertEqual(m.pte_to_phy_addr(pte | (0xF << 55)), pa)
        self.assertEqual(m.pte_to_phy_addr((1 << 58) | pa | 1), pa)
        # low 12 bits are masked off when bit0 is set
        self.assertEqual(m.pte_to_phy_addr(pa | 0xFFF), pa)
        # stock keeps bits 12..54, including NX bit 54
        entry = pa | m.ENTRY_NX_BIT | 0xABC | (0xF << 55) | 1
        self.assertEqual(m.pte_to_phy_addr(entry), pa | m.ENTRY_NX_BIT)


class ValidCountTests(unittest.TestCase):
    def test_hand_computed_count_packing(self):
        cases = {
            1: (1 << 55, 0, 0),
            15: (0xF << 55, 0, 0),
            16: (0, 1 << 55, 0),
            255: (0xF << 55, 0xF << 55, 0),
            256: (0, 0, 1 << 55),
            511: (0xF << 55, 0xF << 55, 1 << 55),
            512: (0, 0, 2 << 55),
        }
        for count, (e0, e1, e2) in cases.items():
            pgd = [0] * 512
            m.set_num_valid_entries(pgd, count)
            with self.subTest(count=count):
                self.assertEqual(pgd[0], e0)
                self.assertEqual(pgd[1], e1)
                self.assertEqual(pgd[2], e2)
                self.assertEqual(m.get_num_valid_entries(pgd), count)
                self.assertEqual(pgd[3:], [0] * 509)
        pgd = [0] * 512
        self.assertEqual(m.get_num_valid_entries(pgd), 0)
        m.set_num_valid_entries(pgd, 0)
        self.assertEqual(m.get_num_valid_entries(pgd), 0)

    def test_count_preserves_other_entry_bits(self):
        orig0 = 0x0000000000000FFF
        orig1 = (1 << 54) | 0x12345000
        orig2 = 0x00F0000000000002  # bits 55-58 are replaced
        pgd = [orig0, orig1, orig2] + [0x2] * 509
        m.set_num_valid_entries(pgd, 0xABC & 511)
        self.assertEqual(pgd[0] & ~m.VALID_ENTRY_MASK, orig0 & ~m.VALID_ENTRY_MASK)
        self.assertEqual(pgd[1] & ~m.VALID_ENTRY_MASK, orig1 & ~m.VALID_ENTRY_MASK)
        self.assertEqual(pgd[2] & ~m.VALID_ENTRY_MASK, orig2 & ~m.VALID_ENTRY_MASK)
        self.assertEqual(m.get_num_valid_entries(pgd), 0xABC & 511)

    def test_count_rejections(self):
        for bad in (-1, 513, 512 + 1, 4095, 4096, 1 << 12, True):
            pgd = [0] * 512
            with self.subTest(count=bad):
                with self.assertRaises(m.MmuError):
                    m.set_num_valid_entries(pgd, bad)
                self.assertEqual(m.get_num_valid_entries(pgd), 0)
        with self.assertRaises(m.MmuError):
            m.get_num_valid_entries([0, 0])
        with self.assertRaises(m.MmuError):
            m.set_num_valid_entries([0, 0], 1)


class ContainmentAndEncodingRejectionTests(unittest.TestCase):
    PA = 0x12345000

    def test_invalid_entries_invalidate(self):
        page = [0xFFFFFFFFFFFFFFFF] * 512
        m.entries_invalidate(page, 512)
        self.assertEqual(page, [m.ENTRY_IS_INVAL] * 512)
        page2 = [7] * 10
        m.entries_invalidate(page2, 3, 4)
        self.assertEqual(page2[:4], [7] * 4)
        self.assertEqual(page2[4:7], [2, 2, 2])
        self.assertEqual(page2[7:], [7] * 3)
        m.entries_invalidate(page2, 0, 2)
        with self.assertRaises(m.MmuError):
            m.entries_invalidate(page2, 9, 2)
        with self.assertRaises(m.MmuError):
            m.entries_invalidate(page2, -1, 0)
        self.assertEqual(m.pte_to_phy_addr(m.ENTRY_IS_INVAL), 0)
        for level in range(4):
            self.assertFalse(m.ate_is_valid(m.ENTRY_IS_INVAL, level))
            self.assertFalse(m.pte_is_valid(m.ENTRY_IS_INVAL, level))
            dec = m.decode_ate(m.ENTRY_IS_INVAL, level)
            self.assertFalse(dec.valid)
            self.assertEqual(dec.entry_type, m.ENTRY_IS_INVAL)

    def test_pa_alignment_range_and_allowlist_rejections(self):
        allow = m.AllowList([(BASE, BASE + 16 * PAGE)])
        bad_pas = [
            BASE + 1,
            BASE + PAGE - 1,
            -PAGE,
            (1 << 48),
            (1 << 48) + BASE,
            True,
        ]
        for pa in bad_pas:
            with self.subTest(pa=pa):
                with self.assertRaises(m.MmuError):
                    m.encode_ate(pa, 0, 3, allow)
                with self.assertRaises(m.MmuError):
                    m.encode_pte(pa, allow)
        for pa in (BASE - PAGE, BASE + 16 * PAGE, 0x20000000):
            with self.subTest(outside=pa):
                with self.assertRaises(m.MmuError):
                    m.encode_ate(pa, 0, 3, allow)
                with self.assertRaises(m.MmuError):
                    m.encode_pte(pa, allow)
        with self.assertRaises(m.MmuError):
            m.encode_ate(BASE, 0, -1, allow)
        with self.assertRaises(m.MmuError):
            m.encode_ate(BASE, 0, 4, allow)
        with self.assertRaises(m.MmuError):
            m.encode_ate(BASE, 0, 3, None)
        with self.assertRaises(m.MmuError):
            m.encode_ate(BASE, 1 << 5, 3, allow)

    def test_guard_frame_rejected_for_ate_and_pte(self):
        arena = arena_with_pages(8, guards=(3,))
        guard_pa = BASE + 3 * PAGE
        for fn in (
            lambda: m.encode_ate(guard_pa, 0, 3, arena),
            lambda: m.encode_pte(guard_pa, arena),
        ):
            with self.assertRaises(m.MmuError):
                fn()
        self.assertEqual(arena.owner(guard_pa), "guard")
        self.assertFalse(arena.contains_pa(guard_pa))
        self.assertTrue(arena.is_guard(guard_pa))

    def test_entry_set_failure_never_writes(self):
        allow = m.AllowList([(self.PA, self.PA + PAGE)])
        sentinel = 0xDEADBEEFCAFEBABE
        entries = [sentinel] * 8
        calls = [
            lambda: m.entry_set_ate(entries, 2, self.PA + 1, 0, 3, allow),
            lambda: m.entry_set_ate(entries, 2, self.PA + PAGE, 0, 3, allow),
            lambda: m.entry_set_ate(entries, 2, self.PA, 1 << 5, 3, allow),
            lambda: m.entry_set_ate(entries, 8, self.PA, 0, 3, allow),
            lambda: m.entry_set_ate(entries, -1, self.PA, 0, 3, allow),
            lambda: m.entry_set_pte(entries, 2, self.PA + 1, allow),
            lambda: m.entry_set_pte(entries, 2, self.PA + PAGE, allow),
            lambda: m.entry_set_pte(entries, 2, self.PA, allow, level=3),
            lambda: m.entry_set_pte(entries, 99, self.PA, allow),
        ]
        for i, call in enumerate(calls):
            with self.subTest(case=i):
                with self.assertRaises(m.MmuError):
                    call()
                self.assertEqual(entries, [sentinel] * 8)
        # Successful writes return and store the exact golden encoding.
        v = m.entry_set_ate(entries, 3, self.PA, 0, 3, allow)
        self.assertEqual(v, 0x12345403)
        self.assertEqual(entries[3], v)
        p = m.entry_set_pte(entries, 4, self.PA, allow, level=2)
        self.assertEqual(p, 0x12345403)
        self.assertEqual(entries[4], p)
        self.assertEqual(entries[0], sentinel)

    def test_allowlist_and_arena_validation(self):
        bad_ranges = [
            [(-PAGE, PAGE)],
            [(1, 2 * PAGE)],
            [(BASE, BASE + 100)],
            [(BASE + PAGE, BASE)],
            [(BASE, BASE)],
            [(BASE, (1 << 48) + PAGE)],
        ]
        for ranges in bad_ranges:
            with self.subTest(ranges=ranges):
                with self.assertRaises(m.MmuError):
                    m.AllowList(ranges)
        arena = arena_with_pages(8, guards=(2,))
        with self.assertRaises(m.MmuError):
            m.PhysicalArena([(BASE, BASE + 8 * PAGE)], guard_frames=[BASE + 8 * PAGE])
        with self.assertRaises(m.MmuError):
            m.PhysicalArena([(BASE, BASE + 8 * PAGE)], guard_frames=[1])
        with self.assertRaises(m.MmuError):
            arena_with_pages(8, canary_byte=256)

    def test_arena_alloc_free_ownership_and_canaries(self):
        arena = arena_with_pages(4, guards=(2,), canary_byte=0x5A)
        guard = BASE + 2 * PAGE
        self.assertEqual(arena.guard_frames, (guard,))
        self.assertEqual(arena.canary_byte, 0x5A)
        self.assertEqual(arena.canary_pattern, bytes([0x5A]) * PAGE)
        a = arena.alloc_frame(owner="driver-a")
        b = arena.alloc_frame(owner="driver-b")
        c = arena.alloc_frame(owner="driver-c")
        self.assertEqual((a, b, c), (BASE, BASE + PAGE, BASE + 3 * PAGE))
        self.assertEqual(arena.owner(a), "driver-a")
        self.assertTrue(arena.is_allocated(b))
        with self.assertRaises(m.MmuError):
            arena.alloc_frame()  # guard skipped and all 3 usable frames used
        with self.assertRaises(m.MmuError):
            arena.free_frame(guard)
        with self.assertRaises(m.MmuError):
            arena.free_frame(b, owner="wrong")
        with self.assertRaises(m.MmuError):
            arena.free_frame(BASE + 99 * PAGE)
        arena.free_frame(b, owner="driver-b")
        self.assertIsNone(arena.owner(b))
        with self.assertRaises(m.MmuError):
            arena.free_frame(b)
        re = arena.alloc_frame(owner="driver-d")
        self.assertEqual(re, b)
        self.assertEqual(arena.owner(re), "driver-d")
        self.assertTrue(arena.check_canaries())
        self.assertEqual(
            arena.read_frame(guard), bytes([0x5A]) * PAGE
        )
        arena.write_frame(guard, b"\0" * PAGE)
        with self.assertRaises(m.MmuError):
            arena.check_canaries()
        self.assertTrue(arena.contains_pa(a))
        self.assertFalse(arena.contains_pa(guard))
        self.assertFalse(arena.contains_pa(BASE + 99 * PAGE))

def read_table(arena: m.PhysicalArena, table_pa: int) -> list[int]:
    return list(struct.unpack("<512Q", arena.read_frame(table_pa)))


class AddressSpaceBasicsTests(unittest.TestCase):
    VA = make_va(1, 2, 3, 4)

    def test_requires_arena_and_allocates_root(self):
        with self.assertRaises(m.MmuError):
            m.AddressSpace(m.AllowList([(BASE, BASE + PAGE)]))
        with self.assertRaises(m.MmuError):
            m.AddressSpace(m.PhysicalArena([]))
        arena = arena_with_pages(8)
        aspace = m.AddressSpace(arena)
        self.assertEqual(aspace.root_pa, BASE)
        self.assertEqual(arena.owner(aspace.root_pa), "mmu:pgd")
        self.assertEqual(aspace.pending_flush, [])
        self.assertFalse(aspace.has_pending_flush)
        table = read_table(arena, aspace.root_pa)
        self.assertEqual(table, [m.ENTRY_IS_INVAL] * 512)

    def test_walk_empty_space_reports_root_invalid(self):
        arena = arena_with_pages(8)
        aspace = m.AddressSpace(arena)
        r = aspace.walk(self.VA)
        self.assertFalse(r.valid)
        self.assertFalse(r.is_valid)
        self.assertFalse(r.is_leaf)
        self.assertFalse(r.is_huge)
        self.assertIsNone(r.pa)
        self.assertIsNone(r.leaf_pa)
        self.assertEqual(r.level, 0)
        self.assertEqual(r.entry, m.ENTRY_IS_INVAL)
        self.assertEqual(r.table_pa, aspace.root_pa)
        self.assertEqual(len(r.path), 1)
        self.assertEqual(r.path[0].index, 1)
        self.assertEqual(r.flags, 0)
        self.assertEqual(r.mmu_flags, 0)

    def test_map_single_page_auto_walk_and_flush(self):
        arena = arena_with_pages(32)
        aspace = m.AddressSpace(arena)
        flags = m.KBASE_REG_GPU_WR | m.KBASE_REG_MEMATTR_INDEX(3)
        mapped = aspace.map_page_range(self.VA, 1, flags)
        self.assertEqual(mapped, [BASE + PAGE])
        self.assertEqual(arena.owner(mapped[0]), f"mmu:data:{self.VA:#x}")

        r = aspace.walk(self.VA)
        self.assertTrue(r.valid)
        self.assertTrue(r.is_leaf)
        self.assertFalse(r.is_huge)
        self.assertEqual(r.level, 3)
        self.assertEqual(r.leaf_pa, mapped[0])
        self.assertEqual(r.table_pa, r.path[-1].table_pa)
        self.assertEqual([step.index for step in r.path], [1, 2, 3, 4])
        self.assertEqual([step.level for step in r.path], [0, 1, 2, 3])
        self.assertEqual(r.entry, m.encode_ate(mapped[0], flags, 3, arena))
        self.assertEqual(r.type, m.ENTRY_IS_ATE_L3)
        self.assertEqual(r.flags, flags)
        self.assertEqual(r.mmu_flags, m.get_mmu_flags(flags))
        self.assertTrue(r.decoded.valid)

        table_pas = [step.table_pa for step in r.path]
        self.assertEqual(table_pas[0], aspace.root_pa)
        for i in range(3):
            self.assertEqual(
                r.path[i].entry,
                m.encode_pte(table_pas[i + 1], arena, level=i),
            )
            self.assertEqual(
                m.get_num_valid_entries(read_table(arena, table_pas[i])), 1
            )
        leaf_table = read_table(arena, r.table_pa)
        self.assertEqual(leaf_table[4], r.entry)
        self.assertEqual(arena.read_u64(r.table_pa, 4 * 8), r.entry)
        self.assertEqual(m.get_num_valid_entries(leaf_table), 1)
        self.assertEqual(r.path[3].entry, r.entry)

        self.assertEqual(len(aspace.pending_flush), 1)
        req = aspace.pending_flush[0]
        self.assertEqual(req.op, "map")
        self.assertEqual(req.va, self.VA)
        self.assertEqual(req.n_pages, 1)
        self.assertEqual(req.levels, (3,))
        taken = aspace.take_pending_flushes()
        self.assertEqual(taken, [req])
        self.assertEqual(aspace.pending_flush, [])
        self.assertFalse(aspace.has_pending_flush)

    def test_map_multiple_pages_share_tables_and_unmap_hole(self):
        arena = arena_with_pages(40)
        aspace = m.AddressSpace(arena)
        va0 = make_va(2, 3, 4, 0)
        flags = m.KBASE_REG_GPU_RD | m.KBASE_REG_SHARE_IN
        frames = aspace.map_page_range(va0, 3, flags)
        self.assertEqual(len(frames), 3)
        self.assertEqual(
            frames,
            [aspace.root_pa + PAGE, aspace.root_pa + 2 * PAGE, aspace.root_pa + 3 * PAGE],
        )
        r0 = aspace.walk(va0)
        r1 = aspace.walk(va0 + PAGE)
        r2 = aspace.walk(va0 + 2 * PAGE)
        self.assertEqual(r0.path[2].table_pa, r1.path[2].table_pa)
        self.assertEqual(r1.path[2].table_pa, r2.path[2].table_pa)
        self.assertEqual(r0.table_pa, r1.table_pa)
        self.assertEqual(r1.table_pa, r2.table_pa)
        for i, r in enumerate((r0, r1, r2)):
            self.assertTrue(r.valid)
            self.assertFalse(r.is_huge)
            self.assertEqual(r.leaf_pa, frames[i])
            self.assertEqual(r.flags, flags)
        table_pas = [step.table_pa for step in r0.path]
        for pa in table_pas[:3]:
            self.assertEqual(m.get_num_valid_entries(read_table(arena, pa)), 1)
        self.assertEqual(
            m.get_num_valid_entries(read_table(arena, r0.table_pa)), 3
        )
        leaf_table = read_table(arena, r0.table_pa)
        for i, frame in enumerate(frames):
            self.assertEqual(
                leaf_table[i] & ~m.VALID_ENTRY_MASK,
                m.encode_ate(frame, flags, 3, arena),
            )
        self.assertEqual(
            m.decode_ate(leaf_table[0], 3).flags,
            m.KBASE_REG_GPU_RD | m.KBASE_REG_SHARE_IN,
        )

        out = aspace.unmap(va0 + PAGE, 1)
        self.assertEqual(out, [frames[1]])
        self.assertIsNone(arena.owner(frames[1]))
        hole = aspace.walk(va0 + PAGE)
        self.assertFalse(hole.valid)
        self.assertEqual(hole.level, 3)
        self.assertEqual(hole.table_pa, r0.table_pa)
        self.assertEqual(hole.entry, m.ENTRY_IS_INVAL)
        self.assertEqual(m.get_num_valid_entries(read_table(arena, r0.table_pa)), 2)
        self.assertTrue(aspace.walk(va0).valid)
        self.assertTrue(aspace.walk(va0 + 2 * PAGE).valid)

        # A range containing the unmapped hole fails before any mutation.
        snap_alloc = arena.allocated_frames
        snap_pending = list(aspace.pending_flush)
        with self.assertRaises(m.MmuError):
            aspace.unmap(va0, 3)
        self.assertEqual(arena.allocated_frames, snap_alloc)
        self.assertEqual(aspace.pending_flush, snap_pending)
        self.assertFalse(aspace.walk(va0 + PAGE).valid)
        self.assertTrue(aspace.walk(va0).valid)

        self.assertEqual(aspace.unmap(va0, 1), [frames[0]])
        self.assertEqual(aspace.unmap(va0 + 2 * PAGE, 1), [frames[2]])
        r = aspace.walk(va0)
        self.assertFalse(r.valid)
        self.assertEqual(r.level, 0)
        self.assertEqual(r.table_pa, aspace.root_pa)
        self.assertEqual(m.get_num_valid_entries(read_table(arena, aspace.root_pa)), 0)
        self.assertEqual(arena.allocated_frames, (aspace.root_pa,))
        ops = [req.op for req in aspace.pending_flush]
        self.assertEqual(ops, ["map", "unmap", "unmap", "unmap"])


class HugePageTests(unittest.TestCase):
    HUGE_VA = 0x200000

    def test_explicit_2mb_huge_leaf_and_partial_unmap_rejected(self):
        arena = arena_with_pages(600)
        frames = arena.alloc_contiguous(
            512, alignment_pages=512, owner="driver-huge"
        )
        self.assertEqual(frames[0], BASE)
        self.assertEqual(len(frames), 512)
        aspace = m.AddressSpace(arena)
        flags = (
            m.KBASE_REG_GPU_RD
            | m.KBASE_REG_GPU_NX
            | m.KBASE_REG_SHARE_BOTH
            | m.KBASE_REG_MEMATTR_INDEX(4)
        )
        mapped = aspace.map_page_range(
            self.HUGE_VA, 512, flags, physical_frames=frames
        )
        self.assertEqual(mapped, frames)
        req = aspace.pending_flush[-1]
        self.assertEqual((req.op, req.va, req.n_pages, req.levels), ("map", self.HUGE_VA, 512, (2,)))
        self.assertEqual(arena.owner(frames[0]), "driver-huge")

        expected_entry = m.encode_ate(frames[0], flags, 2, arena)
        for probe in (self.HUGE_VA, self.HUGE_VA + m.HUGE_PAGE_SIZE - PAGE):
            r = aspace.walk(probe)
            with self.subTest(probe=hex(probe)):
                self.assertTrue(r.valid)
                self.assertTrue(r.is_leaf)
                self.assertTrue(r.is_huge)
                self.assertEqual(r.level, 2)
                self.assertEqual(r.leaf_pa, frames[0])
                self.assertEqual(r.entry, expected_entry)
                self.assertEqual(r.type, m.ENTRY_IS_ATE_L02)
                self.assertEqual(r.entry_type, 1)
                self.assertEqual(r.flags, flags)
                self.assertEqual(r.mmu_flags, m.get_mmu_flags(flags))
                self.assertEqual([s.index for s in r.path], [0, 0, 1])
                self.assertEqual(len(r.path), 3)
                self.assertEqual(
                    m.decode_ate(r.entry, 2).unused_bits, 0
                )
        path = aspace.walk(self.HUGE_VA).path
        self.assertEqual(path[0].table_pa, aspace.root_pa)
        self.assertEqual([m.get_num_valid_entries(read_table(arena, s.table_pa)) for s in path], [1, 1, 1])
        self.assertNotIn(path[-1].table_pa, set(s.table_pa for s in path[:-1]))

        snap_alloc = arena.allocated_frames
        snap_pending = list(aspace.pending_flush)
        for va, n in (
            (self.HUGE_VA, 1),
            (self.HUGE_VA, 511),
            (self.HUGE_VA + PAGE, 511),
            (self.HUGE_VA - PAGE, 513),
        ):
            with self.subTest(partial=(hex(va), n)):
                with self.assertRaises(m.MmuError):
                    aspace.unmap(va, n)
                self.assertEqual(arena.allocated_frames, snap_alloc)
                self.assertEqual(aspace.pending_flush, snap_pending)
                self.assertTrue(aspace.walk(self.HUGE_VA).is_huge)

        out = aspace.unmap(self.HUGE_VA, 512)
        self.assertEqual(out, frames)
        self.assertEqual(aspace.pending_flush[-1].levels, (2,))
        self.assertFalse(aspace.walk(self.HUGE_VA).valid)
        self.assertEqual(aspace.walk(self.HUGE_VA).level, 0)
        self.assertEqual(m.get_num_valid_entries(read_table(arena, aspace.root_pa)), 0)
        self.assertEqual(set(arena.allocated_frames), set(frames) | {aspace.root_pa})
        self.assertEqual(arena.owner(frames[0]), "driver-huge")

    def test_auto_2mb_huge_leaf_owns_and_frees_frames(self):
        base = 0x200000
        arena = arena_with_pages(1025, base=base)
        aspace = m.AddressSpace(arena)
        self.assertEqual(aspace.root_pa, base)
        flags = m.KBASE_REG_GPU_WR | m.KBASE_REG_MEMATTR_INDEX(1)
        mapped = aspace.map_page_range(0, 512, flags)
        self.assertEqual(len(mapped), 512)
        self.assertEqual(mapped[0], 0x400000)
        self.assertEqual(
            mapped,
            [0x400000 + i * PAGE for i in range(512)],
        )
        self.assertEqual(arena.owner(mapped[0]), "mmu:data:0x0")
        self.assertEqual(aspace.pending_flush[-1].levels, (2,))
        r = aspace.walk(0)
        self.assertTrue(r.is_huge)
        self.assertEqual(r.level, 2)
        self.assertEqual(r.leaf_pa, mapped[0])
        self.assertEqual(r.flags, flags)
        self.assertEqual(aspace.walk(m.HUGE_PAGE_SIZE - PAGE).leaf_pa, mapped[0])
        self.assertFalse(aspace.walk(m.HUGE_PAGE_SIZE).valid)

        out = aspace.unmap(0, 512)
        self.assertEqual(out, mapped)
        self.assertEqual(arena.allocated_frames, (aspace.root_pa,))
        for pa in mapped:
            self.assertIsNone(arena.owner(pa))

    def test_explicit_512_frames_non_huge_fallback(self):
        arena = arena_with_pages(600)
        aspace = m.AddressSpace(arena)
        frames = arena.alloc_frames(512, owner="driver-pages")
        self.assertEqual(frames[0], BASE + PAGE)
        self.assertNotEqual(frames[0] & (m.HUGE_PAGE_SIZE - 1), 0)
        flags = m.KBASE_REG_GPU_WR
        mapped = aspace.map_page_range(
            self.HUGE_VA, 512, flags, physical_frames=frames
        )
        self.assertEqual(mapped, frames)
        self.assertEqual(aspace.pending_flush[-1].levels, (3,))
        first = aspace.walk(self.HUGE_VA)
        last = aspace.walk(self.HUGE_VA + 511 * PAGE)
        self.assertTrue(first.valid)
        self.assertFalse(first.is_huge)
        self.assertEqual(first.level, 3)
        self.assertEqual(first.leaf_pa, frames[0])
        self.assertTrue(last.valid)
        self.assertFalse(last.is_huge)
        self.assertEqual(last.leaf_pa, frames[-1])
        self.assertEqual(first.table_pa, last.table_pa)
        table = read_table(arena, first.table_pa)
        self.assertEqual(m.get_num_valid_entries(table), 512)
        self.assertEqual(table[0], m.encode_ate(frames[0], flags, 3, arena))
        self.assertEqual(table[511], m.encode_ate(frames[511], flags, 3, arena))
        out = aspace.unmap(self.HUGE_VA, 512)
        self.assertEqual(out, frames)
        self.assertEqual(set(arena.allocated_frames), set(frames) | {aspace.root_pa})
        self.assertEqual(arena.owner(frames[0]), "driver-pages")


class AddressSpaceContainmentTests(unittest.TestCase):
    def test_rejections_are_atomic_and_leave_entries_unchanged(self):
        arena = arena_with_pages(16)
        aspace = m.AddressSpace(arena)
        va = make_va(1, 1, 1, 0)
        first_pa = aspace.map_page_range(va, 1, 0)[0]
        snap_alloc = arena.allocated_frames
        snap_mem = {pa: arena.read_frame(pa) for pa in snap_alloc}
        snap_pending = list(aspace.pending_flush)
        snap_tables = {pa: list(entries) for pa, entries in aspace._tables.items()}
        calls = [
            lambda: aspace.map_page_range(va, 1, 0),                     # overlap
            lambda: aspace.map_page_range(va - PAGE, 2, 0),              # overlap tail
            lambda: aspace.map_page_range(va, 2, 0),                     # overlap head
            lambda: aspace.map_page_range(va, 1, 1 << 5),                # bad flags
            lambda: aspace.map_page_range(va, 1, 1 << 64),               # bad flags
            lambda: aspace.map_page_range(0x1001, 1, 0),                 # unaligned VA
            lambda: aspace.map_page_range(1 << 48, 1, 0),                # VA out
            lambda: aspace.map_page_range((1 << 48) - PAGE, 2, 0),       # range out
            lambda: aspace.map_page_range(va, 0, 0),                     # n_pages 0
            lambda: aspace.map_page_range(va, -1, 0),                    # n_pages <0
            lambda: aspace.map_page_range(va, 1, 0, [BASE + 100 * PAGE]),  # PA outside
            lambda: aspace.map_page_range(va, 1, 0, [BASE + 1]),         # unaligned PA
            lambda: aspace.map_page_range(va, 2, 0, [BASE + 2 * PAGE]),  # wrong count
            lambda: aspace.map_page_range(va, 1, 0, [aspace.root_pa]),   # mmu-owned
            lambda: aspace.map_page_range(va, 1, 0, [first_pa]),         # auto data
            lambda: aspace.unmap(va, 1),                                 # mapped; skip below
        ]
        for i, call in enumerate(calls[:-1]):
            with self.subTest(case=i):
                with self.assertRaises(m.MmuError):
                    call()
                self.assertEqual(arena.allocated_frames, snap_alloc)
                self.assertEqual(
                    {pa: arena.read_frame(pa) for pa in snap_alloc}, snap_mem
                )
                self.assertEqual(aspace.pending_flush, snap_pending)
                self.assertEqual(
                    {pa: list(e) for pa, e in aspace._tables.items()}, snap_tables
                )
        self.assertTrue(aspace.walk(va).valid)
        self.assertEqual(aspace.walk(va).leaf_pa, first_pa)

    def test_guard_frame_atomic_and_arena_exhaustion_rollback(self):
        arena = arena_with_pages(8, guards=(1,), canary_byte=0x3C)
        guard = BASE + PAGE
        aspace = m.AddressSpace(arena)
        va = make_va(2, 2, 2, 0)
        mapped = aspace.map_page_range(va, 1, 0)
        self.assertEqual(mapped, [BASE + 2 * PAGE])
        self.assertNotIn(guard, arena.allocated_frames)
        self.assertEqual(arena.read_frame(guard), bytes([0x3C]) * PAGE)
        self.assertTrue(arena.check_canaries())
        snap_alloc = arena.allocated_frames
        snap_mem = {pa: arena.read_frame(pa) for pa in snap_alloc}
        snap_pending = list(aspace.pending_flush)
        with self.assertRaises(m.MmuError):
            aspace.map_page_range(va + 4 * PAGE, 1, 0, [guard])
        self.assertEqual(arena.allocated_frames, snap_alloc)
        self.assertEqual({pa: arena.read_frame(pa) for pa in snap_alloc}, snap_mem)
        self.assertEqual(aspace.pending_flush, snap_pending)
        self.assertEqual(arena.read_frame(guard), bytes([0x3C]) * PAGE)
        self.assertTrue(arena.check_canaries())
        # Two usable frames remain; a 3-page auto map fails and rolls back.
        with self.assertRaises(m.MmuError):
            aspace.map_page_range(va + 4 * PAGE, 3, 0)
        self.assertEqual(arena.allocated_frames, snap_alloc)
        self.assertEqual({pa: arena.read_frame(pa) for pa in snap_alloc}, snap_mem)
        self.assertEqual(aspace.pending_flush, snap_pending)
        self.assertFalse(aspace.walk(va + 4 * PAGE).valid)
        self.assertTrue(arena.check_canaries())

    def test_failed_table_allocation_rolls_back_auto_data_and_tables(self):
        for pages in (2, 3):
            arena = arena_with_pages(pages)
            aspace = m.AddressSpace(arena)
            root_before = arena.read_frame(aspace.root_pa)
            with self.subTest(pages=pages):
                with self.assertRaises(m.MmuError):
                    aspace.map_page_range(make_va(1, 1, 1, 0), 1, 0)
                self.assertEqual(arena.allocated_frames, (aspace.root_pa,))
                self.assertEqual(arena.read_frame(aspace.root_pa), root_before)
                self.assertEqual(aspace.pending_flush, [])
                self.assertFalse(aspace.walk(make_va(1, 1, 1, 0)).valid)
                self.assertEqual(
                    m.get_num_valid_entries(read_table(arena, aspace.root_pa)), 0
                )


class UnsupportedAteLevelTests(unittest.TestCase):
    def test_l0_and_l1_ate_rejected_by_walk(self):
        arena = arena_with_pages(16)
        aspace = m.AddressSpace(arena)
        pa = BASE + PAGE
        aspace._tables[aspace.root_pa][1] = m.encode_ate(
            pa, m.KBASE_REG_GPU_RD, 0, arena
        )
        with self.assertRaises(m.MmuError):
            aspace.walk(make_va(1, 0, 0, 0))

        arena2 = arena_with_pages(16)
        aspace2 = m.AddressSpace(arena2)
        l1_pa = aspace2._allocate_table(1)
        aspace2._tables[aspace2.root_pa][1] = m.encode_pte(
            l1_pa, arena2, level=0
        )
        aspace2._tables[l1_pa][2] = m.encode_ate(
            pa, m.KBASE_REG_GPU_WR, 1, arena2
        )
        with self.assertRaises(m.MmuError):
            aspace2.walk(make_va(1, 2, 0, 0))


class EdgeAndSourceContainmentTests(unittest.TestCase):
    def test_allowlist_merges_ranges_and_iterates_frames(self):
        allow = m.AllowList(
            [
                (BASE + 2 * PAGE, BASE + 4 * PAGE),
                (BASE, BASE + 2 * PAGE),
                (BASE + PAGE, BASE + 3 * PAGE),
            ]
        )
        self.assertEqual(allow.ranges, ((BASE, BASE + 4 * PAGE),))
        self.assertEqual(allow.num_frames, 4)
        self.assertEqual(
            list(allow.iter_frames()),
            [BASE + i * PAGE for i in range(4)],
        )
        self.assertIn(BASE + 3 * PAGE, allow)
        self.assertTrue(allow.contains_pa(BASE))
        self.assertFalse(allow.contains_pa(BASE + 4 * PAGE))
        self.assertFalse(allow.contains_pa(BASE + 1))

    def test_raw_count_field_reads_full_twelve_bits(self):
        pgd = [0] * 512
        pgd[0] = 0xF << 55
        pgd[1] = 0xF << 55
        pgd[2] = 0xF << 55
        self.assertEqual(m.get_num_valid_entries(pgd), 4095)

    def test_last_pa_and_last_va_page_are_boundary_valid(self):
        last_pa = (1 << 48) - PAGE
        last_allow = m.AllowList([(last_pa, 1 << 48)])
        self.assertTrue(last_allow.contains_pa(last_pa))
        self.assertFalse(last_allow.contains_pa(1 << 48))
        ate = m.encode_ate(last_pa, m.KBASE_REG_GPU_RD, 3, last_allow)
        self.assertEqual(m.decode_ate(ate, 3).pa, last_pa)
        self.assertEqual(m.pte_to_phy_addr(m.encode_pte(last_pa, last_allow)), last_pa)
        with self.assertRaises(m.MmuError):
            m.encode_ate(1 << 48, 0, 3, last_allow)

        arena = arena_with_pages(8)
        aspace = m.AddressSpace(arena)
        top_va = m.VA_LIMIT - PAGE
        frames = aspace.map_page_range(top_va, 1, m.KBASE_REG_GPU_WR)
        r = aspace.walk(top_va)
        self.assertTrue(r.valid)
        self.assertEqual([step.index for step in r.path], [511, 511, 511, 511])
        self.assertEqual(r.leaf_pa, frames[0])
        with self.assertRaises(m.MmuError):
            aspace.map_page_range(m.VA_LIMIT, 1, 0)
        with self.assertRaises(m.MmuError):
            aspace.map_page_range(top_va, 2, 0)
        self.assertEqual(aspace.unmap(top_va, 1), frames)
        self.assertTrue(aspace.has_pending_flush)
        aspace.clear_pending_flush()
        self.assertFalse(aspace.has_pending_flush)

    def test_mmu_module_has_no_device_access_primitives(self):
        source = (FRAMEWORK_DIR / "kbase_ng_sim" / "mmu.py").read_text()
        forbidden = (
            r"open\s*\(\s*['\"]/dev",
            r"/dev/",
            r"\bmmap\b",
            r"\bimport\s+mmap\b",
            r"\bos\.open\b",
            r"\bsubprocess\b",
            r"\bsocket\b",
            r"\bctypes\b",
            r"\brequests\.",
            r"\burllib\b",
        )
        for pattern in forbidden:
            with self.subTest(pattern=pattern):
                self.assertIsNone(re.search(pattern, source))
