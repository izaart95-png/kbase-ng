"""Unit tests for the host-only MockPlatform and CsfBootModel."""

from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
FRAMEWORK_DIR = TESTS_DIR.parent
REPO_ROOT = FRAMEWORK_DIR.parent
sys.path.insert(0, str(FRAMEWORK_DIR))

from kbase_ng_sim import firmware as fw  # noqa: E402
from kbase_ng_sim import csf  # noqa: E402
from kbase_ng_sim.platform import (  # noqa: E402
    CSF_HW_DOORBELL_PAGE_OFFSET,
    CSF_HW_DOORBELL_PAGE_SIZE,
    CSF_KERNEL_DOORBELL_NR,
    CSF_NUM_DOORBELL,
    DEFAULT_FIRMWARE_NAME,
    MCU_CONTROL,
    MCU_CNTRL_AUTO,
    MCU_CNTRL_DISABLE,
    MCU_STATUS,
    MCU_STATUS_HALTED,
    MockClock,
    MockPlatform,
    PAGE_SIZE,
    PagePool,
    PagePoolError,
    PlatformError,
    doorbell_offset,
)
from kbase_ng_sim.csf import (  # noqa: E402
    CSF_MAX_FW_STOP_LOOPS,
    CapabilityParams,
    CsfBootModel,
    CsfBootTimeout,
    CsfCapabilityError,
    CsfDisableTimeout,
    CsfDoorbellError,
    CsfError,
    CsfPrerequisiteError,
    CsfVersionError,
    FaultProfile,
    GLB_ACK,
    GLB_DB_ACK,
    GLB_FEATURES,
    GLB_GROUP_NUM,
    GLB_INPUT_VA,
    GLB_INSTR_FEATURES,
    GLB_OUTPUT_VA,
    GLB_PRFCNT_SIZE,
    GLB_REQ,
    GLB_REQ_IDLE_ENABLE_MASK,
    GLB_REQ_PING_MASK,
    GLB_VERSION,
    GLB_VERSION_2_5_0,
    GLB_VERSION_3_1_0,
    GLB_VERSION_3_2_0,
    EVENT_BOOT_COMPLETE,
    EVENT_GLOBAL_REQUEST,
    ETIMEDOUT,
    decode_glb_version,
    encode_glb_version,
    boot_firmware,
    is_glb_version_supported,
)

REAL_IMAGE = REPO_ROOT / "artifacts" / "mali_csffw.bin"
SHARED_VA = 0x04000000
SHARED_PAGES = 16
POOL_START = 0x2000
POOL_PAGES = 0x80  # 128 PFNs, 126 allocatable with one guard page per end


def _pad4(data: bytes) -> bytes:
    return data + b"\0" * ((4 - len(data) % 4) % 4)


def _iface_payload(virtual_start: int, virtual_end: int, flags: int, name: str) -> bytes:
    payload = struct.pack("<5I", flags, virtual_start, virtual_end, 0, 0)
    payload += name.encode() + b"\0"
    payload += struct.pack("<I", virtual_start)
    return _pad4(payload)


def _entry(entry_type: int, payload: bytes) -> bytes:
    size = 4 + len(payload)
    header = (entry_type & 0xFF) | ((size & 0xFF) << 8)
    return struct.pack("<I", header) + payload


def build_firmware(interfaces: list[tuple[int, int, int, str]] | None = None) -> bytes:
    if interfaces is None:
        interfaces = [(SHARED_VA, SHARED_VA + SHARED_PAGES * PAGE_SIZE, 0xC000000B, "shared")]
    table = b"".join(_entry(0, _iface_payload(*iface)) for iface in interfaces)
    end = fw.FIRMWARE_HEADER_LENGTH + len(table)
    header = struct.pack("<I", fw.FIRMWARE_HEADER_MAGIC)
    header += bytes([fw.FIRMWARE_HEADER_VERSION_MINOR, fw.FIRMWARE_HEADER_VERSION_MAJOR, 0, 0])
    header += struct.pack("<I", 0x02050000) + b"\0" * 4
    header += struct.pack("<I", end)
    assert len(header) == fw.FIRMWARE_HEADER_LENGTH
    return header + table


SYNTHETIC_FW = build_firmware()
TWO_IFACE_FW = build_firmware(
    [
        (0x00400000, 0x00401000, 0x9, "code"),
        (SHARED_VA, SHARED_VA + SHARED_PAGES * PAGE_SIZE, 0xC000000B, "shared"),
    ]
)


def make_platform(pool_start: int = POOL_START, pool_pages: int = POOL_PAGES) -> MockPlatform:
    return MockPlatform(
        page_pool=PagePool([(pool_start, pool_start + pool_pages)], guard_pages=1)
    )


def boot_synthetic(platform: MockPlatform | None = None, fw_bytes: bytes = SYNTHETIC_FW, **kwargs) -> tuple[MockPlatform, CsfBootModel]:
    if platform is None:
        platform = make_platform()
    kwargs.setdefault("boot_timeout_ms", 100)
    model = boot_firmware(platform, fw_bytes, **kwargs)
    return platform, model


class ClockAndRegisterTests(unittest.TestCase):
    def test_clock_deterministic(self):
        clock = MockClock()
        self.assertEqual(clock.now_ms, 0)
        self.assertEqual(clock.advance(25), 25)
        self.assertEqual(clock.advance(0), 25)
        self.assertEqual(clock.now_ms, 25)
        with self.assertRaises(ValueError):
            clock.advance(-1)
        with self.assertRaises(ValueError):
            MockClock(-5)

    def test_register_read_write_and_logging(self):
        platform = MockPlatform()
        platform.write_reg(MCU_CONTROL, MCU_CNTRL_AUTO)
        self.assertEqual(platform.read_reg(MCU_CONTROL), MCU_CNTRL_AUTO)
        self.assertEqual(platform.read_reg("MCU_CONTROL"), MCU_CNTRL_AUTO)
        self.assertEqual(platform.read_reg("0x700"), MCU_CNTRL_AUTO)
        platform.write_reg(0x704, 0x2)
        self.assertEqual(platform.read_reg("MCU_STATUS"), 0x2)

        log = platform.access_log
        self.assertEqual([e.seq for e in log], list(range(1, len(log) + 1)))
        self.assertEqual(
            [(e.operation, e.offset, e.value, e.allowed) for e in log],
            [
                ("write", MCU_CONTROL, MCU_CNTRL_AUTO, True),
                ("read", MCU_CONTROL, MCU_CNTRL_AUTO, True),
                ("read", MCU_CONTROL, MCU_CNTRL_AUTO, True),
                ("read", MCU_CONTROL, MCU_CNTRL_AUTO, True),
                ("write", MCU_STATUS, 0x2, True),
                ("read", MCU_STATUS, 0x2, True),
            ],
        )
        self.assertEqual(log[0].symbol, "MCU_CONTROL")
        self.assertEqual(log[-1].symbol, "MCU_STATUS")

    def test_register_unmapped_rejected_and_logged(self):
        platform = MockPlatform()
        with self.assertRaises(PlatformError):
            platform.read_reg(0x1234)
        with self.assertRaises(PlatformError):
            platform.write_reg(0x1234, 0xFFFFFFFF)
        with self.assertRaises(PlatformError):
            platform.read_reg(0x701)  # unaligned
        with self.assertRaises(PlatformError):
            platform.read_reg("NOT_A_REGISTER")
        self.assertEqual(len(platform.access_log), 4)
        self.assertTrue(all(not e.allowed for e in platform.access_log[:3]))
        self.assertFalse(platform.access_log[0].allowed)
        self.assertEqual(platform.access_log[1].operation, "write")
        with self.assertRaises(PlatformError):
            platform.write_reg("MCU_CONTROL", "bad")  # type: ignore[arg-type]

        platform.map_range("EXTRA_BLOCK", 0x2000, 0x2010)
        platform.write_reg(0x2004, 0x55)
        self.assertEqual(platform.read_reg(0x2004), 0x55)
        with self.assertRaises(PlatformError):
            platform.write_reg(0x2010, 1)
        with self.assertRaises(PlatformError):
            platform.map_range("OVERLAP", 0x2008, 0x2020)
        with self.assertRaises(PlatformError):
            platform.map_register("MCU_CONTROL", 0x700)

    def test_register_fault_hooks_and_hw_write(self):
        platform = MockPlatform()
        seen = []

        def hook(plat, op, offset, value):
            seen.append((op, offset, value))
            if op == "read" and offset == MCU_CONTROL:
                return 0xCAFEBABE
            if op == "write" and offset == MCU_STATUS:
                raise PlatformError("injected write failure")
            return None

        platform.add_access_hook(hook)
        platform.write_reg(MCU_CONTROL, 7)
        self.assertEqual(platform.read_reg(MCU_CONTROL), 0xCAFEBABE)
        self.assertEqual(platform.peek_reg(MCU_CONTROL), 7)
        with self.assertRaises(PlatformError):
            platform.write_reg(MCU_STATUS, 1)
        self.assertFalse(platform.access_log[-1].allowed)
        platform.hw_write_reg(MCU_STATUS, MCU_STATUS_HALTED)
        self.assertEqual(platform.peek_reg(MCU_STATUS), MCU_STATUS_HALTED)
        self.assertEqual(platform.access_log[-1].operation, "hw_write")
        self.assertIn(("write", MCU_CONTROL, 7), seen)
        platform.remove_access_hook(hook)
        self.assertEqual(platform.read_reg(MCU_CONTROL), 7)

    def test_events_timeout_determinism_and_power_firmware_logs(self):
        platform = MockPlatform()
        self.assertFalse(platform.wait_event_timeout("irq", 50))
        self.assertEqual(platform.clock.now_ms, 50)
        platform.raise_event("irq")
        self.assertTrue(platform.wait_event_timeout("irq", 50))
        self.assertEqual(platform.clock.now_ms, 50)
        self.assertFalse(platform.wait_event_timeout("irq", 10))
        self.assertEqual(platform.clock.now_ms, 60)
        self.assertFalse(platform.wait_event_timeout("irq", 0))
        self.assertEqual(platform.clock.now_ms, 60)
        with self.assertRaises(PlatformError):
            platform.wait_event_timeout("irq", -1)
        self.assertEqual(platform.event_log[-1].result, False)

        platform.provide_firmware(DEFAULT_FIRMWARE_NAME, b"abc")
        self.assertEqual(platform.request_firmware(), b"abc")
        self.assertTrue(platform.firmware_log[-1].ok)
        self.assertEqual(platform.firmware_log[-1].size, 3)
        with self.assertRaises(PlatformError):
            platform.request_firmware("missing.bin")
        self.assertFalse(platform.firmware_log[-1].ok)

        self.assertFalse(platform.powered)
        platform.power_on()
        self.assertTrue(platform.powered)
        platform.power_off()
        self.assertFalse(platform.powered)
        self.assertEqual([e.action for e in platform.power_log], ["power_on", "power_off"])

    def test_doorbell_offset_constants(self):
        self.assertEqual(CSF_NUM_DOORBELL, 24)
        self.assertEqual(CSF_KERNEL_DOORBELL_NR, 0)
        self.assertEqual(CSF_HW_DOORBELL_PAGE_OFFSET, 0x80000)
        self.assertEqual(CSF_HW_DOORBELL_PAGE_SIZE, 0x10000)
        self.assertEqual(doorbell_offset(0), 0x80000)
        self.assertEqual(doorbell_offset(23), 0x80000 + 23 * 0x10000)
        with self.assertRaises(PlatformError):
            doorbell_offset(24)
        platform = MockPlatform()
        platform.write_reg(doorbell_offset(23), 1)
        self.assertEqual(platform.read_reg(doorbell_offset(23)), 1)


class PagePoolTests(unittest.TestCase):
    def test_allocate_track_free_and_guard_canaries(self):
        pool = PagePool([(0x100, 0x110)], guard_pages=1)  # 16 pages, 14 allocatable
        self.assertEqual(pool.canary_pfns, (0x100, 0x10F))
        self.assertTrue(pool.is_guard(0x100))
        self.assertTrue(pool.is_guard(0x10F))
        self.assertFalse(pool.contains(0x0FF))
        pages = pool.allocate(4, tag="test")
        self.assertEqual(pages, (0x101, 0x102, 0x103, 0x104))
        self.assertTrue(all(pool.is_allocated(p) for p in pages))
        self.assertEqual(pool.allocated[0x101], "test")
        with self.assertRaises(PagePoolError):
            pool.validate_pfn(0x100)
        with self.assertRaises(PagePoolError):
            pool.validate_pfn(0x110)
        self.assertEqual(pool.pfn_to_phys(0x101), 0x101 * 4096)
        self.assertEqual(pool.phys_to_pfn(0x101 * 4096), 0x101)
        with self.assertRaises(PagePoolError):
            pool.phys_to_pfn(123)
        pool.free(pages)
        self.assertEqual(pool.free_count, 14)
        self.assertEqual(pool.allocate(4), (0x101, 0x102, 0x103, 0x104))

    def test_exhaustion_refuses_out_of_range(self):
        pool = PagePool([(0x200, 0x208)], guard_pages=1)  # 6 allocatable: 0x201..0x206
        pool.allocate(3)
        pool.allocate(3)
        with self.assertRaises(PagePoolError):
            pool.allocate(1)
        with self.assertRaises(PagePoolError):
            pool.allocate(7)
        with self.assertRaises(PagePoolError):
            PagePool([(0x300, 0x302)], guard_pages=1)  # 2 pages < 3 needed
        with self.assertRaises(PagePoolError):
            PagePool([])
        with self.assertRaises(PagePoolError):
            PagePool([(0x400, 0x410), (0x40F, 0x420)])
        with self.assertRaises(PagePoolError):
            PagePool([(0x400, 0x410)], guard_pages=-1)

    def test_free_rejects_double_guard_and_out_of_range(self):
        pool = PagePool([(0x500, 0x510)], guard_pages=1)
        pages = pool.allocate(2)
        with self.assertRaises(PagePoolError):
            pool.free([0x500])
        with self.assertRaises(PagePoolError):
            pool.free([0x999])
        with self.assertRaises(PagePoolError):
            pool.free([])
        with self.assertRaises(PagePoolError):
            pool.free([pages[0], pages[0]])
        pool.free(pages)
        with self.assertRaises(PagePoolError):
            pool.free([pages[0]])


class GlbVersionTests(unittest.TestCase):
    def test_encode_decode_layout(self):
        self.assertEqual(encode_glb_version(3, 2, 0), 0x03020000)
        self.assertEqual(encode_glb_version(1, 1, 0), 0x01010000)
        self.assertEqual(encode_glb_version(0, 0, 0xABCD), 0x0000ABCD)
        self.assertEqual(encode_glb_version(0xFF, 0xFE, 0xFFFF), 0xFFFEFFFF)
        self.assertEqual(decode_glb_version(0x03020005), (3, 2, 5))
        self.assertEqual(decode_glb_version(GLB_VERSION_2_5_0), (2, 5, 0))
        self.assertEqual(decode_glb_version(encode_glb_version(4, 7, 9)), (4, 7, 9))
        with self.assertRaises(ValueError):
            encode_glb_version(0x100, 0, 0)
        with self.assertRaises(ValueError):
            encode_glb_version(0, 0x100, 0)
        with self.assertRaises(ValueError):
            encode_glb_version(0, 0, 0x10000)

    def test_acceptance_rules(self):
        self.assertTrue(is_glb_version_supported(encode_glb_version(3, 2, 0)))
        self.assertTrue(is_glb_version_supported(encode_glb_version(3, 2, 9)))
        self.assertTrue(is_glb_version_supported(encode_glb_version(3, 3, 0)))
        self.assertTrue(is_glb_version_supported(encode_glb_version(4, 0, 0)))
        self.assertFalse(is_glb_version_supported(0))
        self.assertFalse(is_glb_version_supported(encode_glb_version(2, 9, 9)))
        self.assertFalse(is_glb_version_supported(encode_glb_version(3, 1, 9)))
        self.assertEqual(GLB_VERSION_3_1_0, 0x03010000)
        self.assertEqual(GLB_VERSION_3_2_0, 0x03020000)


class BootHappyPathTests(unittest.TestCase):
    def test_happy_path_synthetic(self):
        platform = make_platform()
        order: list[str] = []

        def malloc_hook(pool, *args):  # not used; keep default allocator
            return pool.allocate(*args)

        def mapper(iface, pfns, va):
            order.append(f"map:0x{iface.virtual_start:x}")
            self.assertEqual(va, iface.virtual_start)
            self.assertEqual(len(pfns), iface.num_pages)
            for pfn in pfns:
                self.assertTrue(platform.page_pool.is_allocated(pfn))

        def mmu_loader(model):
            order.append("mmu")
            mcu_writes = [
                e for e in platform.access_log
                if e.operation == "write" and e.offset == MCU_CONTROL
            ]
            self.assertEqual(mcu_writes, [])
            return 0

        model = boot_firmware(
            platform,
            SYNTHETIC_FW,
            map_interface=mapper,
            mmu_loader=mmu_loader,
            boot_timeout_ms=100,
        )
        self.assertTrue(model.booted)
        self.assertTrue(model.enabled)
        self.assertTrue(model.firmware_parsed)
        self.assertTrue(model.shared_interface_mapped)
        self.assertTrue(model.mmu_tables_loaded)
        self.assertTrue(platform.powered)
        self.assertEqual([e.action for e in platform.power_log], ["power_on"])
        self.assertEqual(order, [f"map:0x{SHARED_VA:x}", "mmu"])

        self.assertEqual(model.glb_version, GLB_VERSION_3_2_0)
        self.assertEqual(model.glb_version_decoded, (3, 2, 0))
        self.assertEqual(model.glb_features, 0)
        self.assertEqual(model.group_num, 4)
        self.assertEqual(model.group_stride, 0x100)
        self.assertEqual(model.prfcnt_size, 0)
        self.assertEqual(model.instr_features, 0)
        self.assertIsNotNone(model.glb_input_va)
        self.assertIsNotNone(model.glb_output_va)
        self.assertGreaterEqual(model.glb_input_va, SHARED_VA)
        self.assertLess(model.glb_input_va, SHARED_VA + SHARED_PAGES * PAGE_SIZE)

        writes = [
            e for e in platform.access_log
            if e.operation == "write" and e.offset == MCU_CONTROL
        ]
        self.assertEqual(len(writes), 1)
        self.assertEqual(writes[0].value, MCU_CNTRL_AUTO)
        self.assertEqual(model.mcu_status, csf.MODEL_MCU_STATUS_RUNNING)
        self.assertEqual(len(platform.page_pool.allocated), SHARED_PAGES)
        self.assertEqual(len(model.mapped_interfaces), 1)
        self.assertTrue(
            any(e.name == EVENT_BOOT_COMPLETE and e.kind == "raise"
                for e in platform.event_log)
        )

    def test_custom_capabilities_exposed(self):
        params = CapabilityParams(
            glb_version=encode_glb_version(4, 1, 3),
            glb_features=0xA5A5,
            group_num=3,
            group_stride=0x80,
            prfcnt_size=0x1234,
            instr_features=0x55,
        )
        platform, model = boot_synthetic(params=params)
        self.assertEqual(model.glb_version_decoded, (4, 1, 3))
        self.assertEqual(model.glb_features, 0xA5A5)
        self.assertEqual(model.group_num, 3)
        self.assertEqual(model.group_stride, 0x80)
        self.assertEqual(model.prfcnt_size, 0x1234)
        self.assertEqual(model.instr_features, 0x55)
        self.assertEqual(model.read_shared_u32(GLB_PRFCNT_SIZE), 0x1234)

    @unittest.skipUnless(REAL_IMAGE.exists(), "artifacts/mali_csffw.bin not present")
    def test_real_artifact_parses_and_boots(self):
        data = REAL_IMAGE.read_bytes()
        image = fw.parse_firmware(data)
        self.assertEqual(len(image.entries), 26)
        self.assertIsNotNone(image.shared_interface)
        platform = MockPlatform()  # default explicit model pool covers 240 pages
        model = boot_firmware(platform, data, boot_timeout_ms=100)
        self.assertTrue(model.booted)
        self.assertEqual(model.glb_version_decoded, (3, 2, 0))
        self.assertEqual(model.shared_interface.num_pages, 12)
        self.assertEqual(len(model.mapped_interfaces), len(image.interfaces))
        self.assertTrue(all(e.allowed for e in platform.access_log))
        model.cleanup()
        platform.power_off()
        self.assertEqual(platform.page_pool.allocated, {})
        self.assertEqual([e.action for e in platform.power_log], ["power_on", "power_off"])


class PrerequisiteAndFailureTests(unittest.TestCase):
    def test_missing_shared_interface_rejected_before_mcu_enable(self):
        no_shared = build_firmware([(0x00400000, 0x00401000, 0x9, "code")])
        with self.assertRaises(fw.FirmwareError):
            fw.parse_firmware(no_shared)
        platform = make_platform()
        with self.assertRaises(fw.FirmwareError):
            boot_firmware(platform, no_shared, boot_timeout_ms=100)
        self.assertEqual(
            [e for e in platform.access_log if e.offset == MCU_CONTROL], []
        )
        self.assertEqual([e.action for e in platform.power_log], ["power_on", "power_off"])
        self.assertFalse(platform.powered)
        self.assertEqual(platform.page_pool.allocated, {})

    def test_enable_prerequisite_ordering(self):
        platform = make_platform()
        platform.power_on()
        model = CsfBootModel(platform, SYNTHETIC_FW)
        self.assertTrue(model.firmware_parsed)
        with self.assertRaises(CsfPrerequisiteError) as ctx:
            model.enable_mcu()
        self.assertIn("shared interface mapped", str(ctx.exception))
        self.assertIn("MMU tables loaded", str(ctx.exception))
        self.assertEqual(
            [e for e in platform.access_log if e.offset == MCU_CONTROL], []
        )

        model.map_interfaces()
        with self.assertRaises(CsfPrerequisiteError) as ctx:
            model.enable_mcu()
        self.assertIn("MMU tables loaded", str(ctx.exception))
        self.assertNotIn("platform powered", str(ctx.exception))
        self.assertEqual(
            [e for e in platform.access_log if e.offset == MCU_CONTROL], []
        )

        model.load_mmu_tables()
        self.assertTrue(model.enable_mcu())
        self.assertEqual(
            [e.value for e in platform.access_log
             if e.operation == "write" and e.offset == MCU_CONTROL],
            [MCU_CNTRL_AUTO],
        )
        # wait_for_boot succeeds because the boot event was raised.
        self.assertTrue(model.wait_for_boot(50))
        model.disable_mcu()
        model.cleanup()
        platform.power_off()

    def test_enable_rejected_without_power(self):
        platform = make_platform()
        model = CsfBootModel(platform, SYNTHETIC_FW)
        model.map_interfaces()
        model.load_mmu_tables()
        with self.assertRaises(CsfPrerequisiteError) as ctx:
            model.enable_mcu()
        self.assertIn("platform powered", str(ctx.exception))
        self.assertEqual(
            [e for e in platform.access_log if e.offset == MCU_CONTROL], []
        )

    def test_mmu_loader_failure_aborts_before_enable(self):
        platform = make_platform()
        with self.assertRaises(CsfError):
            boot_firmware(
                platform,
                SYNTHETIC_FW,
                mmu_loader=lambda model: -5,
                boot_timeout_ms=50,
            )
        self.assertEqual([e.action for e in platform.power_log], ["power_on", "power_off"])
        self.assertEqual(platform.page_pool.allocated, {})
        self.assertEqual(
            [e for e in platform.access_log if e.offset == MCU_CONTROL], []
        )

    def test_boot_timeout_fails_closed_and_powers_off(self):
        platform = make_platform()
        with self.assertRaises(CsfBootTimeout):
            boot_firmware(
                platform,
                SYNTHETIC_FW,
                faults=FaultProfile(no_boot_event=True),
                boot_timeout_ms=250,
            )
        self.assertEqual(platform.clock.now_ms, 250)
        self.assertEqual([e.action for e in platform.power_log], ["power_on", "power_off"])
        self.assertFalse(platform.powered)
        self.assertEqual(platform.page_pool.allocated, {})
        writes = [
            e.value for e in platform.access_log
            if e.operation == "write" and e.offset == MCU_CONTROL
        ]
        self.assertEqual(writes[0], MCU_CNTRL_AUTO)
        self.assertIn(MCU_CNTRL_DISABLE, writes)
        waits = [e for e in platform.event_log if e.name == EVENT_BOOT_COMPLETE]
        self.assertTrue(any(e.kind == "wait" and e.result is False for e in waits))

    def test_bad_glb_versions_rejected(self):
        versions = [
            (2, 0, 0),
            (2, 5, 0),
            (3, 1, 0),
            (3, 1, 9),
        ]
        for version in versions:
            with self.subTest(version=version):
                platform = make_platform()
                with self.assertRaises(CsfVersionError):
                    boot_firmware(
                        platform,
                        SYNTHETIC_FW,
                        faults=FaultProfile(bad_glb_version=version),
                        boot_timeout_ms=100,
                    )
                self.assertEqual(
                    [e.action for e in platform.power_log], ["power_on", "power_off"]
                )
                self.assertEqual(platform.page_pool.allocated, {})
                self.assertTrue(
                    any(
                        e.operation == "write"
                        and e.offset == MCU_CONTROL
                        and e.value == MCU_CNTRL_AUTO
                        for e in platform.access_log
                    )
                )

    def test_bad_glb_version_encoded_constant(self):
        platform = make_platform()
        with self.assertRaises(CsfVersionError):
            boot_firmware(
                platform,
                SYNTHETIC_FW,
                faults=FaultProfile(bad_glb_version=GLB_VERSION_3_1_0),
                boot_timeout_ms=100,
            )
        self.assertEqual(platform.page_pool.allocated, {})
        self.assertEqual([e.action for e in platform.power_log], ["power_on", "power_off"])

    def test_wrong_shared_interface_fault(self):
        platform = make_platform()
        mapped: list[int] = []

        def mapper(iface, pfns, va):
            mapped.append(va)

        with self.assertRaises(CsfError) as ctx:
            boot_firmware(
                platform,
                SYNTHETIC_FW,
                faults=FaultProfile(wrong_shared_interface=True),
                map_interface=mapper,
                boot_timeout_ms=100,
            )
        self.assertIn("shared interface mapped at", str(ctx.exception))
        self.assertEqual(mapped, [SHARED_VA + PAGE_SIZE])
        self.assertEqual(platform.page_pool.allocated, {})
        self.assertEqual([e.action for e in platform.power_log], ["power_on", "power_off"])
        self.assertEqual(
            [e for e in platform.access_log if e.offset == MCU_CONTROL], []
        )

    def test_partial_firmware_load_fault(self):
        platform = make_platform()
        mapped: list[int] = []

        def mapper(iface, pfns, va):
            mapped.append(iface.virtual_start)

        with self.assertRaises(CsfError) as ctx:
            boot_firmware(
                platform,
                TWO_IFACE_FW,
                faults=FaultProfile(partial_firmware_load=True),
                map_interface=mapper,
                boot_timeout_ms=100,
            )
        self.assertIn("partial firmware load", str(ctx.exception))
        self.assertEqual(len(mapped), 1)
        self.assertEqual(mapped[0], 0x00400000)
        self.assertEqual(platform.page_pool.allocated, {})
        self.assertEqual([e.action for e in platform.power_log], ["power_on", "power_off"])
        self.assertEqual(
            [e for e in platform.access_log if e.offset == MCU_CONTROL], []
        )

    def test_truncated_firmware_paired_power_off(self):
        platform = make_platform()
        with self.assertRaises(fw.FirmwareError):
            boot_firmware(platform, SYNTHETIC_FW[:24], boot_timeout_ms=100)
        self.assertEqual([e.action for e in platform.power_log], ["power_on", "power_off"])
        self.assertEqual(platform.page_pool.allocated, {})
        self.assertFalse(platform.powered)

    def test_boot_error_paths_always_paired_power_off(self):
        cases = [
            ("bad_magic", {"fw_bytes": b"not a firmware"}, fw.FirmwareError),
            ("truncated", {"fw_bytes": SYNTHETIC_FW[:30]}, fw.FirmwareError),
            (
                "no_boot_event",
                {"faults": FaultProfile(no_boot_event=True)},
                CsfBootTimeout,
            ),
            (
                "bad_version",
                {"faults": FaultProfile(bad_glb_version=(2, 0, 0))},
                CsfVersionError,
            ),
            (
                "wrong_shared",
                {"faults": FaultProfile(wrong_shared_interface=True)},
                CsfError,
            ),
            (
                "partial_load",
                {"faults": FaultProfile(partial_firmware_load=True), "fw_bytes": TWO_IFACE_FW},
                CsfError,
            ),
        ]
        for label, kwargs, exc_type in cases:
            with self.subTest(case=label):
                platform = make_platform()
                fw_bytes = kwargs.pop("fw_bytes", SYNTHETIC_FW)
                with self.assertRaises(exc_type):
                    boot_firmware(platform, fw_bytes, boot_timeout_ms=100, **kwargs)
                self.assertEqual(
                    [e.action for e in platform.power_log],
                    ["power_on", "power_off"],
                )
                self.assertFalse(platform.powered)
                self.assertEqual(platform.page_pool.allocated, {})


class DisableDoorbellGlobalTests(unittest.TestCase):
    def test_disable_stall_timeout_handling(self):
        platform, model = boot_synthetic(
            faults=FaultProfile(stall_mcu_disable=True)
        )
        self.assertTrue(model.booted)
        self.assertEqual(model.wait_mcu_status_value(MCU_CNTRL_DISABLE, max_loops=5), -1)
        self.assertEqual(model.last_mcu_stop_loops, 5)
        with self.assertRaises(CsfDisableTimeout):
            model.disable_mcu()
        self.assertEqual(model.last_mcu_stop_loops, CSF_MAX_FW_STOP_LOOPS)
        self.assertEqual(model.mcu_status, csf.MODEL_MCU_STATUS_RUNNING)
        control_writes = [
            e.value for e in platform.access_log
            if e.operation == "write" and e.offset == MCU_CONTROL
        ]
        self.assertEqual(control_writes, [MCU_CNTRL_AUTO, MCU_CNTRL_DISABLE])
        # No virtual time elapses in the stock busy-wait loop model.
        self.assertEqual(platform.clock.now_ms, 0)

    def test_disable_normal_and_wait_loop(self):
        platform, model = boot_synthetic()
        self.assertTrue(model.disable_mcu())
        self.assertFalse(model.enabled)
        self.assertFalse(model.booted)
        self.assertEqual(model.mcu_status, MCU_CNTRL_DISABLE)
        self.assertEqual(model.last_mcu_stop_loops, 1)
        control_writes = [
            e.value for e in platform.access_log
            if e.operation == "write" and e.offset == MCU_CONTROL
        ]
        self.assertEqual(control_writes, [MCU_CNTRL_AUTO, MCU_CNTRL_DISABLE])
        with self.assertRaises(CsfPrerequisiteError):
            model.disable_mcu()

    def test_doorbell_before_and_after_boot(self):
        platform = make_platform()
        platform.power_on()
        unbooted = CsfBootModel(platform, SYNTHETIC_FW)
        with self.assertRaises(CsfDoorbellError):
            unbooted.ring_doorbell(CSF_KERNEL_DOORBELL_NR)
        self.assertEqual(
            [e for e in platform.access_log if e.offset == doorbell_offset(0)], []
        )

        platform, model = boot_synthetic()
        self.assertTrue(model.ring_doorbell(CSF_KERNEL_DOORBELL_NR))
        doorbell_writes = [
            e for e in platform.access_log
            if e.operation == "write" and e.offset == doorbell_offset(0)
        ]
        self.assertEqual(len(doorbell_writes), 1)
        self.assertEqual(doorbell_writes[0].value, 1)
        self.assertEqual(model.doorbell_rings, [(0, 0)])
        out_off = model.glb_output_va - model.shared_interface.virtual_start
        self.assertEqual(model.read_shared_u32(out_off + GLB_DB_ACK), 1)
        with self.assertRaises(CsfDoorbellError):
            model.ring_doorbell(CSF_NUM_DOORBELL)
        self.assertTrue(model.ring_doorbell(23))

    def test_doorbell_no_ack_fault(self):
        platform, model = boot_synthetic(
            faults=FaultProfile(doorbell_no_ack=True)
        )
        self.assertFalse(model.ring_doorbell(CSF_KERNEL_DOORBELL_NR))
        out_off = model.glb_output_va - model.shared_interface.virtual_start
        in_off = model.glb_input_va - model.shared_interface.virtual_start
        self.assertEqual(model.read_shared_u32(out_off + GLB_DB_ACK), 0)
        self.assertEqual(model.set_global_request(GLB_REQ_PING_MASK), GLB_REQ_PING_MASK)
        self.assertEqual(model.read_shared_u32(in_off + GLB_REQ), GLB_REQ_PING_MASK)
        self.assertEqual(model.wait_for_global_request(GLB_REQ_PING_MASK, 75), -ETIMEDOUT)
        self.assertEqual(platform.clock.now_ms, 75)
        self.assertEqual(model.read_shared_u32(out_off + GLB_ACK), 0)

    def test_global_request_ack_and_timeout(self):
        platform, model = boot_synthetic()
        out_off = model.glb_output_va - model.shared_interface.virtual_start
        in_off = model.glb_input_va - model.shared_interface.virtual_start

        self.assertEqual(model.set_global_request(GLB_REQ_PING_MASK), GLB_REQ_PING_MASK)
        self.assertTrue(model.ring_doorbell(CSF_KERNEL_DOORBELL_NR))
        self.assertEqual(model.wait_for_global_request(GLB_REQ_PING_MASK, 50), 0)
        self.assertEqual(platform.clock.now_ms, 0)
        self.assertEqual(model.read_shared_u32(out_off + GLB_ACK), GLB_REQ_PING_MASK)
        self.assertEqual(model.read_shared_u32(in_off + GLB_REQ), GLB_REQ_PING_MASK)

        self.assertEqual(
            model.request_global(GLB_REQ_IDLE_ENABLE_MASK, 50), 0
        )
        self.assertEqual(model.read_shared_u32(in_off + GLB_REQ),
                         GLB_REQ_PING_MASK | GLB_REQ_IDLE_ENABLE_MASK)
        self.assertEqual(model.read_shared_u32(out_off + GLB_ACK),
                         GLB_REQ_PING_MASK | GLB_REQ_IDLE_ENABLE_MASK)
        self.assertEqual(platform.clock.now_ms, 0)

        # Without a doorbell ring, a new request times out deterministically.
        model.set_global_request(GLB_REQ_IDLE_ENABLE_MASK)
        self.assertEqual(model.wait_for_global_request(GLB_REQ_IDLE_ENABLE_MASK, 40),
                         -ETIMEDOUT)
        self.assertEqual(platform.clock.now_ms, 40)

        # request_global on the faulted model also times out.
        platform2, model2 = boot_synthetic(
            faults=FaultProfile(doorbell_no_ack=True)
        )
        self.assertEqual(model2.request_global(GLB_REQ_PING_MASK, 25), -ETIMEDOUT)
        self.assertEqual(platform2.clock.now_ms, 25)
        self.assertTrue(model2.doorbell_rings)

    def test_global_request_before_boot_rejected(self):
        platform = MockPlatform()
        model = CsfBootModel(platform, SYNTHETIC_FW)
        with self.assertRaises(CsfPrerequisiteError):
            model.set_global_request(GLB_REQ_PING_MASK)
        with self.assertRaises(CsfPrerequisiteError):
            model.wait_for_global_request(GLB_REQ_PING_MASK, 10)
        with self.assertRaises(CsfPrerequisiteError):
            model.wait_for_boot(10)


class FaultMatrixAndHygieneTests(unittest.TestCase):
    def test_fault_injection_matrix_all_profiles(self):
        cases = [
            "no_boot_event",
            "bad_glb_version_2x",
            "bad_glb_version_3_1",
            "stall_mcu_disable",
            "doorbell_no_ack",
            "wrong_shared_interface",
            "partial_firmware_load",
        ]
        for case in cases:
            with self.subTest(fault=case):
                platform = make_platform()
                if case == "no_boot_event":
                    with self.assertRaises(CsfBootTimeout):
                        boot_firmware(
                            platform, SYNTHETIC_FW,
                            faults=FaultProfile(no_boot_event=True),
                            boot_timeout_ms=30,
                        )
                    self.assertEqual(
                        [e.action for e in platform.power_log],
                        ["power_on", "power_off"],
                    )
                elif case == "bad_glb_version_2x":
                    with self.assertRaises(CsfVersionError):
                        boot_firmware(
                            platform, SYNTHETIC_FW,
                            faults=FaultProfile(bad_glb_version=GLB_VERSION_2_5_0),
                            boot_timeout_ms=30,
                        )
                    self.assertEqual(
                        [e.action for e in platform.power_log],
                        ["power_on", "power_off"],
                    )
                elif case == "bad_glb_version_3_1":
                    with self.assertRaises(CsfVersionError):
                        boot_firmware(
                            platform, SYNTHETIC_FW,
                            faults=FaultProfile(bad_glb_version=GLB_VERSION_3_1_0),
                            boot_timeout_ms=30,
                        )
                    self.assertEqual(
                        [e.action for e in platform.power_log],
                        ["power_on", "power_off"],
                    )
                elif case == "stall_mcu_disable":
                    model = boot_firmware(
                        platform, SYNTHETIC_FW,
                        faults=FaultProfile(stall_mcu_disable=True),
                        boot_timeout_ms=30,
                    )
                    with self.assertRaises(CsfDisableTimeout):
                        model.disable_mcu()
                    self.assertEqual(model.last_mcu_stop_loops, CSF_MAX_FW_STOP_LOOPS)
                    model.cleanup()
                    platform.power_off()
                    self.assertEqual(
                        [e.action for e in platform.power_log],
                        ["power_on", "power_off"],
                    )
                elif case == "doorbell_no_ack":
                    model = boot_firmware(
                        platform, SYNTHETIC_FW,
                        faults=FaultProfile(doorbell_no_ack=True),
                        boot_timeout_ms=30,
                    )
                    self.assertFalse(model.ring_doorbell(0))
                    self.assertEqual(model.request_global(GLB_REQ_PING_MASK, 20), -ETIMEDOUT)
                    model.cleanup()
                    platform.power_off()
                    self.assertEqual(
                        [e.action for e in platform.power_log],
                        ["power_on", "power_off"],
                    )
                elif case == "wrong_shared_interface":
                    with self.assertRaises(CsfError):
                        boot_firmware(
                            platform, SYNTHETIC_FW,
                            faults=FaultProfile(wrong_shared_interface=True),
                            boot_timeout_ms=30,
                        )
                    self.assertEqual(
                        [e.action for e in platform.power_log],
                        ["power_on", "power_off"],
                    )
                elif case == "partial_firmware_load":
                    with self.assertRaises(CsfError):
                        boot_firmware(
                            platform, TWO_IFACE_FW,
                            faults=FaultProfile(partial_firmware_load=True),
                            boot_timeout_ms=30,
                        )
                    self.assertEqual(
                        [e.action for e in platform.power_log],
                        ["power_on", "power_off"],
                    )
                self.assertEqual(platform.page_pool.allocated, {})

    def test_no_unmapped_mmio_writes_happy_path(self):
        platform, model = boot_synthetic()
        self.assertTrue(model.ring_doorbell(CSF_KERNEL_DOORBELL_NR))
        self.assertEqual(model.request_global(GLB_REQ_PING_MASK, 20), 0)
        self.assertTrue(model.disable_mcu())
        for entry in platform.access_log:
            self.assertTrue(entry.allowed, entry)
            self.assertTrue(platform.is_mapped(entry.offset), entry)
            if entry.operation in ("write", "hw_write"):
                self.assertIn(entry.offset, (MCU_CONTROL, MCU_STATUS, doorbell_offset(0)))
        self.assertEqual(
            [e for e in platform.access_log if not e.allowed], []
        )
        # An unmapped write is rejected and recorded.
        with self.assertRaises(PlatformError):
            platform.write_reg(0xDEADBEE0, 0x1234)
        self.assertFalse(platform.access_log[-1].allowed)
        self.assertEqual(platform.access_log[-1].operation, "write")
        self.assertEqual(platform.access_log[-1].offset, 0xDEADBEE0)

    def test_source_scan_no_device_or_process_access(self):
        forbidden = ["/dev/mali", "mmap", "ctypes", "subprocess", "os.open"]
        platform_src = (FRAMEWORK_DIR / "kbase_ng_sim" / "platform.py").read_text()
        csf_src = (FRAMEWORK_DIR / "kbase_ng_sim" / "csf.py").read_text()
        for name, text in (("platform.py", platform_src), ("csf.py", csf_src)):
            low = text.lower()
            for token in forbidden:
                self.assertNotIn(token, low, f"{name} contains forbidden token {token!r}")
            self.assertNotIn("/dev/", low, f"{name} references /dev")
            self.assertNotIn(".env", low, f"{name} references .env")
            self.assertNotIn("import mmu", low, f"{name} imports mmu")
            self.assertNotIn("from .mmu", low, f"{name} imports mmu")
            self.assertNotIn("from kbase_ng_sim.mmu", low, f"{name} imports mmu")


if __name__ == "__main__":
    unittest.main()
