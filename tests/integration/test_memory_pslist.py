"""Integration test for get_memory_pslist against the real Rocba memory image.

Runs Volatility 3 (windows.info + windows.pslist) over the 18 GB Rocba raw
capture via SiftMemoryBackend. Two assertion layers:
  Layer 1 (architectural): properties true regardless of the specific image.
  Layer 2 (rocba ground truth): facts known from this capture — Win10 19041,
    captured 2020-11-16, with Teams/OneDrive/iCloudDrive among the live
    processes. iCloudDrive.exe is the standout: it runs in memory but is NOT in
    the HKCU/HKLM autostarts on disk — a different persistence vector, which the
    correlator agent (next commit) will flag.

Skips cleanly if the image is not present. NOTE: a cold symbol-cache run can
take minutes (Volatility downloads the kernel PDB to ~/.volatility3/symbols/);
the backend's 600 s pslist timeout covers it.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from ojuri.mcp_server.backends.base import set_memory_backend
from ojuri.mcp_server.backends.sift.memory_pslist import SiftMemoryBackend
from ojuri.mcp_server.primitives.memory_pslist import (
    GetMemoryPslistInput,
    get_memory_pslist,
)

MEMORY_IMAGE = Path("/cases/rocba/Rocba-Memory/Rocba-Memory.raw")


def test_real_rocba_memory_pslist() -> None:
    if not MEMORY_IMAGE.is_file():
        pytest.skip(f"rocba memory image not present: {MEMORY_IMAGE}")

    set_memory_backend(SiftMemoryBackend())
    payload = GetMemoryPslistInput(memory_image_path=str(MEMORY_IMAGE))
    result = asyncio.run(get_memory_pslist(payload))

    # Layer 1 — architectural invariants.
    assert result.primitive_name == "get_memory_pslist"
    assert result.memory_image_path == str(MEMORY_IMAGE)
    assert result.total_processes == len(result.processes)
    assert result.capture_time_utc is not None
    assert result.os_build is not None
    for p in result.processes:
        assert isinstance(p.pid, int) and p.pid >= 0
        assert isinstance(p.ppid, int)
        assert p.image_file_name
    print(
        f"\nOK [L1]: {result.total_processes} processes, "
        f"capture={result.capture_time_utc}, os_build={result.os_build}, "
        f"invariants hold"
    )

    # Layer 2 — rocba ground truth.
    assert result.total_processes > 50
    assert result.capture_time_utc.startswith("2020-11-16")
    assert result.os_build == "10.0.19041"

    names = {p.image_file_name for p in result.processes}
    # NOTE on truncation: the kernel EPROCESS.ImageFileName buffer is 15 bytes,
    # so Volatility's ImageFileName is truncated to ~14 chars. 'Teams.exe' and
    # 'OneDrive.exe' are short enough to survive intact; 'iCloudDrive.exe' (15
    # chars) is truncated to 'iCloudDrive.ex'. The correlator agent must account
    # for this when matching memory process names to full on-disk paths.
    assert "Teams.exe" in names
    assert "OneDrive.exe" in names
    # Runs in memory but NOT in HKCU/HKLM autostarts on disk — a different
    # persistence vector (the correlator agent will surface this discrepancy).
    # Truncated from 'iCloudDrive.exe' by the 15-byte EPROCESS name buffer.
    assert "iCloudDrive.ex" in names

    # Ground-truth visibility: top 20 processes by create_time.
    timed = [p for p in result.processes if p.create_time_utc]
    timed.sort(key=lambda p: p.create_time_utc or "")
    print("=" * 78)
    print("GROUND TRUTH — top 20 processes by create_time:")
    print("=" * 78)
    print(f"  {'CREATE TIME (UTC)':<28} {'PID':>6} {'PPID':>6}  IMAGE")
    print("-" * 78)
    for p in timed[:20]:
        print(f"  {p.create_time_utc:<28} {p.pid:>6} {p.ppid:>6}  {p.image_file_name}")
    print("-" * 78)
    for marker in ("Teams.exe", "OneDrive.exe", "iCloudDrive.ex"):
        hits = [p for p in result.processes if p.image_file_name == marker]
        for p in hits:
            print(
                f"  CONFIRMED {marker}: pid={p.pid} ppid={p.ppid} "
                f"create={p.create_time_utc} exit={p.exit_time_utc}"
            )
    print("=" * 78)
