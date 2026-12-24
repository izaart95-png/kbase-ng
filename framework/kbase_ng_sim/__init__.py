"""Kbase-NG host-side simulation framework.

Zero-risk host model for the reimplemented Mali-G615 (MT6878) kbase driver.
Nothing in this package touches device MMIO, DMA, firmware loading, or any
other hardware interface; it is pure Python and safe to run on the phone,
on a workstation, or in CI.

Modules:
    firmware     r44p1 CSF firmware image parser (mirrors stock parser checks)
    mmu          AArch64 MMU ATE encoder/decoder, page-table model, PA allow-list
    platform     mock platform (pages, registers, IRQ/event, clock)
    csf          CSF MCU boot/interface state machine
    orchestrator D19 freeze/reboot/DMSW orchestration state machine
    safety       static source gates and repository hygiene checks
"""

__version__ = "0.1.0"
