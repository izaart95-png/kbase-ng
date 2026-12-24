"""Unit tests for the r44p1 CSF firmware image parser."""

from __future__ import annotations

import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
FRAMEWORK_DIR = TESTS_DIR.parent
REPO_ROOT = FRAMEWORK_DIR.parent
sys.path.insert(0, str(FRAMEWORK_DIR))

from kbase_ng_sim import firmware as fw  # noqa: E402

REAL_IMAGE = REPO_ROOT / "artifacts" / "mali_csffw.bin"
GOLDEN = TESTS_DIR / "golden" / "firmware_golden.json"


def entry(entry_type: int, payload: bytes, *, updatable: bool = False, optional: bool = False) -> bytes:
    size = 4 + len(payload)
    if size % 4:
        raise ValueError("payload must be 4-byte aligned")
    header = (
        (entry_type & 0xFF)
        | ((size & 0xFF) << 8)
        | ((1 if updatable else 0) << 30)
        | ((1 if optional else 0) << 31)
    )
    return struct.pack("<I", header) + payload


def pad4(b: bytes) -> bytes:
    return b + b"\0" * ((4 - len(b) % 4) % 4)


def iface_payload(
    flags: int,
    virtual_start: int,
    virtual_end: int,
    data_start: int,
    data_end: int,
    name: str = "",
    virtual_exe_start: int | None = None,
    *,
    exe_field: bool = True,
) -> bytes:
    if virtual_exe_start is None:
        virtual_exe_start = virtual_start
    payload = struct.pack("<5I", flags, virtual_start, virtual_end, data_start, data_end)
    payload += name.encode() + b"\0"
    if exe_field:
        payload += struct.pack("<I", virtual_exe_start)
    return pad4(payload)


def config_payload(address: int, min_v: int, max_v: int, name: str) -> bytes:
    return pad4(struct.pack("<3I", address, min_v, max_v) + name.encode() + b"\0")


def trace_payload(
    buf_type: int,
    addrs: tuple[int, int, int, int, int, int],
    name: str,
) -> bytes:
    return pad4(struct.pack("<7I", buf_type, *addrs) + name.encode() + b"\0")


def build_image(entries: list[bytes], *, magic: int = fw.FIRMWARE_HEADER_MAGIC,
                major: int = 0, minor: int = 3, version_hash: int = 0x02050000,
                end_override: int | None = None, tail: bytes = b"") -> bytes:
    entry_table = b"".join(entries)
    header_len = fw.FIRMWARE_HEADER_LENGTH
    end = header_len + len(entry_table) if end_override is None else end_override
    header = struct.pack("<I", magic) + bytes([minor, major, 0, 0])
    header += struct.pack("<I", version_hash) + b"\0" * 4
    header += struct.pack("<I", end)
    assert len(header) == header_len
    return header + entry_table + tail


def base_entries() -> list[bytes]:
    """A valid minimal image with one shared interface (zero-length data)."""
    return [
        entry(0, iface_payload(0xC000000B, 0x4000000, 0x4010000, 0, 0)),
    ]


class FirmwareParserTests(unittest.TestCase):
    def test_synthetic_minimal(self):
        data = build_image(base_entries(), tail=b"\0" * 0x100)
        image = fw.parse_firmware(data)
        self.assertEqual(image.header.magic, fw.FIRMWARE_HEADER_MAGIC)
        self.assertEqual(image.header.version_major, 0)
        self.assertEqual(image.header.version_minor, 3)
        self.assertEqual(len(image.interfaces), 1)
        self.assertIsNotNone(image.shared_interface)
        self.assertEqual(image.shared_interface.virtual_start, 0x4000000)
        self.assertEqual(image.shared_interface.num_pages, 16)
        self.assertEqual(image.shared_interface.virtual_exe_start, 0x4000000)
        self.assertTrue(image.shared_interface.protected is False)

    def test_synthetic_all_entry_types(self):
        def make_entries(meta_off: int, tl_off: int) -> list[bytes]:
            return [
                entry(0, iface_payload(0x9, 0x400000, 0x401000, 0x100, 0x180, "code",
                                       virtual_exe_start=0x400000)),
                entry(0, iface_payload(0xC000001B, 0x4000000, 0x4010000, 0x180, 0x1C0, "")),
                entry(1, config_payload(0x401000, 0, 7, "Test option"), optional=True),
                entry(1, config_payload(0x40245C, 0, 3, "Log verbosity"),
                      updatable=True, optional=True),
                entry(3, trace_payload(1, (0x401010, 0x401014, 0x401018, 0x40101C, 0x401020, 4),
                                       "firmware trace"), optional=True),
                entry(4, pad4(struct.pack("<2I", tl_off, 4) + b"timeline_header\0"), optional=True),
                entry(6, struct.pack("<2I", meta_off, 0), optional=True),
                entry(7, struct.pack("<3I", 0x401EB4, 0x40245C, 0), optional=True),
                entry(9, struct.pack("<2I", 1, 0x2030020), optional=True),
                entry(5, struct.pack("<4I", 0x3F4, 0x28, 1, 0x100), optional=True),
            ]

        probe = build_image(make_entries(0, 0))
        table_end = len(probe)
        meta_off = table_end + 0x10
        tl_off = table_end + 0x80
        tail = bytearray(0x100)
        sha = b"git_sha: " + b"0123456789abcdef0123456789abcdef01234567" + b" \0"
        tail[meta_off - table_end : meta_off - table_end + len(sha)] = sha
        tail[tl_off - table_end : tl_off - table_end + 4] = b"ABCD"
        image = fw.parse_firmware(build_image(make_entries(meta_off, tl_off), tail=bytes(tail)))

        self.assertEqual(len(image.interfaces), 2)
        self.assertEqual(image.interfaces[0].name, "code")
        self.assertEqual(image.interfaces[0].cache_mode, fw.CSF_FIRMWARE_CACHE_MODE_CACHED)
        self.assertEqual(image.interfaces[0].virtual_exe_start, 0x400000)
        self.assertIsNotNone(image.shared_interface)
        self.assertEqual(image.shared_interface.virtual_start, 0x4000000)

        self.assertEqual(len(image.configs), 2)
        self.assertEqual(image.configs[0].name, "Test option")
        self.assertFalse(image.configs[0].updatable)
        self.assertTrue(image.configs[1].updatable)
        self.assertEqual(image.configs[1].address, 0x40245C)

        self.assertEqual(len(image.trace_buffers), 1)
        tb = image.trace_buffers[0]
        self.assertEqual(tb.name, "firmware trace")
        self.assertEqual(tb.trace_enable_entry_count, 4)

        self.assertEqual(len(image.timeline_metadata), 1)
        tm = image.timeline_metadata[0]
        self.assertEqual(tm.name, "timeline_header")
        self.assertEqual(tm.data_size, 4)
        self.assertEqual(tm.data_sha256, hashlib.sha256(b"ABCD").hexdigest())

        self.assertIsNotNone(image.build_info)
        self.assertEqual(image.build_info.meta_start_addr, meta_off)
        self.assertEqual(
            image.build_info.git_sha, "0123456789abcdef0123456789abcdef01234567 "
        )

        self.assertEqual(len(image.func_call_lists), 1)
        self.assertEqual(image.func_call_lists[0].va_start, 0x401EB4)
        self.assertEqual(image.func_call_lists[0].va_end, 0x40245C)

        self.assertEqual(len(image.core_dumps), 1)
        self.assertEqual(image.core_dumps[0].version, 1)
        self.assertEqual(image.core_dumps[0].mcu_regs_addr, 0x2030020)

        self.assertEqual([u.entry.entry_type for u in image.unknown_entries], [5])

    def test_error_header_too_small(self):
        with self.assertRaises(fw.FirmwareError):
            fw.parse_firmware(b"\0" * 10)

    def test_error_bad_magic(self):
        with self.assertRaises(fw.FirmwareError) as cm:
            fw.parse_firmware(build_image(base_entries(), magic=0xDEADBEEF))
        self.assertEqual(cm.exception.code, -fw.EINVAL)

    def test_error_wrong_version(self):
        with self.assertRaises(fw.FirmwareError):
            fw.parse_firmware(build_image(base_entries(), minor=2))
        with self.assertRaises(fw.FirmwareError):
            fw.parse_firmware(build_image(base_entries(), major=1))

    def test_error_truncated_entry_table(self):
        data = build_image(base_entries(), tail=b"\0" * 0x20)
        with self.assertRaises(fw.FirmwareError):
            fw.parse_firmware(data[: fw.FIRMWARE_HEADER_LENGTH + 4])
        with self.assertRaises(fw.FirmwareError):
            fw.parse_firmware(build_image(base_entries(), end_override=0x10000))

    def test_error_size_too_small(self):
        bad = struct.pack("<I", 0x00000000)
        with self.assertRaises(fw.FirmwareError):
            fw.parse_firmware(build_image([bad]))

    def test_error_entry_crosses_entry_end(self):
        good = base_entries()[0]
        orig_header = struct.unpack("<I", good[:4])[0]
        bad = struct.pack("<I", orig_header + (4 << 8)) + good[4:]
        # size now claims 4 extra bytes past the table end
        data = build_image([bad])
        with self.assertRaises(fw.FirmwareError):
            fw.parse_firmware(data)

    def test_error_unknown_non_optional(self):
        entries = base_entries() + [entry(5, struct.pack("<I", 0), optional=False)]
        with self.assertRaises(fw.FirmwareError):
            fw.parse_firmware(build_image(entries))

    def test_error_no_shared_interface(self):
        entries = [entry(0, iface_payload(0x9, 0x400000, 0x401000, 0, 0))]
        with self.assertRaises(fw.FirmwareError) as cm:
            fw.parse_firmware(build_image(entries))
        self.assertIn("Shared interface", str(cm.exception))

    def test_error_interface_bad_ranges(self):
        cases = [
            # data_end < data_start
            (0x9, 0x400000, 0x401000, 0x200, 0x100),
            # virtual_end < virtual_start
            (0x9, 0x401000, 0x400000, 0x100, 0x200),
            # virtual addresses not page aligned
            (0x9, 0x400001, 0x401000, 0x100, 0x200),
            (0x9, 0x400000, 0x401001, 0x100, 0x200),
            # data_end > image size
            (0x9, 0x400000, 0x401000, 0x100, 0x10000),
            # unsupported flag bit
            (0x1 | (1 << 10), 0x400000, 0x401000, 0x100, 0x200),
        ]
        for flags, vs, ve, ds, de in cases:
            with self.subTest(flags=flags, vs=vs, ve=ve, ds=ds, de=de):
                entries = [
                    entry(0, iface_payload(flags, vs, ve, ds, de)),
                    entry(0, iface_payload(0xC000000B, 0x4000000, 0x4010000, 0x100, 0x200)),
                ]
                with self.assertRaises(fw.FirmwareError):
                    fw.parse_firmware(build_image(entries, tail=b"\0" * 0x300))

    def test_error_interface_name_missing_nul_or_exe(self):
        payload = struct.pack("<5I", 0x9, 0x400000, 0x401000, 0x100, 0x180)
        payload += b"no-nul-name!!!!!"  # 16 bytes, keeps payload 4-byte aligned
        with self.assertRaises(fw.FirmwareError):
            fw.parse_firmware(build_image([entry(0, payload)] + base_entries()[:1]))
        # NUL immediately at end, no room for virtual_exe_start
        payload = struct.pack("<5I", 0x9, 0x400000, 0x401000, 0x100, 0x180) + b"\0\0\0\0"
        with self.assertRaises(fw.FirmwareError):
            fw.parse_firmware(build_image([entry(0, payload)] + base_entries()[:1]))

    def test_error_core_dump_version(self):
        entries = base_entries() + [entry(9, struct.pack("<2I", 2, 0x2030020), optional=True)]
        with self.assertRaises(fw.FirmwareError) as cm:
            fw.parse_firmware(build_image(entries))
        self.assertEqual(cm.exception.code, -fw.EPERM)

    def test_error_timeline_out_of_bounds(self):
        entries = base_entries() + [
            entry(4, pad4(struct.pack("<2I", 0x1000, 4) + b"tl\0"), optional=True)
        ]
        with self.assertRaises(fw.FirmwareError):
            fw.parse_firmware(build_image(entries))

    def test_error_build_info_out_of_range(self):
        entries = base_entries() + [
            entry(6, struct.pack("<2I", 0x100000, 0), optional=True)
        ]
        with self.assertRaises(fw.FirmwareError):
            fw.parse_firmware(build_image(entries))

    def test_golden_file_shape(self):
        golden = json.loads(GOLDEN.read_text(encoding="utf-8"))
        self.assertEqual(golden["file_size"], 290816)
        self.assertEqual(golden["header"]["magic_hex"], "0xc3f13a6e")
        self.assertEqual(golden["header"]["version_major"], 0)
        self.assertEqual(golden["header"]["version_minor"], 3)
        self.assertEqual(golden["entry_count"], 26)
        self.assertEqual(len(golden["interfaces"]), 8)
        self.assertEqual(len(golden["configs"]), 5)
        self.assertEqual(len(golden["trace_buffers"]), 8)
        self.assertEqual(golden["build_info"]["git_sha"].rstrip(" +"), fw.TARGET_GIT_SHA)
        self.assertIsNotNone(golden["shared_interface"])

    @unittest.skipUnless(REAL_IMAGE.exists(), "real firmware artifact not present (CI)")
    def test_real_artifact_matches_golden(self):
        image = fw.parse_firmware(REAL_IMAGE.read_bytes())
        self.assertEqual(fw.validate_target_image(image), [])
        golden = json.loads(GOLDEN.read_text(encoding="utf-8"))
        self.assertEqual(image.summary(), golden)


if __name__ == "__main__":
    unittest.main()
