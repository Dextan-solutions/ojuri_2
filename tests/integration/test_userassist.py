"""Integration test for get_userassist.

Runs the real rip.pl 'userassist' subprocess against the rocba_test fredr
NTUSER.DAT.

Two assertion layers:
  Layer 1 (architectural): properties that must hold regardless of hive.
  Layer 2 (fixture-specific): rocba_test fredr ground truth. This is
    empirical — we do not assume any specific entries. total_entries >= 0
    (zero is itself a valid finding: UserAssist absent or disabled).
    The entries are printed so the ground truth is visible (run with -s).
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from ojuri.mcp_server.backends.base import set_backend
from ojuri.mcp_server.backends.sift.registry import SiftRegistryBackend
from ojuri.mcp_server.primitives.userassist import (
    GetUserassistInput,
    get_userassist,
)

FREDR_NTUSER = Path("/evidence/rocba_test/Users/fredr/NTUSER.DAT")

pytestmark = pytest.mark.skipif(
    not FREDR_NTUSER.is_file(),
    reason=f"rocba_test fredr NTUSER.DAT not present at {FREDR_NTUSER}",
)


def test_userassist_against_fredr_ntuser() -> None:
    set_backend(SiftRegistryBackend())

    payload = GetUserassistInput(ntuser_hive_path=str(FREDR_NTUSER))
    result = asyncio.run(get_userassist(payload))

    # ----- Layer 1: architectural -----
    assert result.primitive_name == "get_userassist", result.primitive_name
    assert result.ntuser_hive_path == str(FREDR_NTUSER), result.ntuser_hive_path
    assert result.total_entries == len(result.entries), (
        f"total_entries {result.total_entries} != len(entries) {len(result.entries)}"
    )
    for e in result.entries:
        assert e.username == "fredr", f"username wrong: {e.username!r}"
        assert e.hive_source == str(FREDR_NTUSER), e.hive_source
        assert e.program_name and isinstance(e.program_name, str)
        assert e.run_count is None or isinstance(e.run_count, int)
        # The 'userassist' plugin does not emit focus time.
        assert e.focus_time_ms is None

    # Deterministic ordering.
    sort_key = lambda e: (e.program_name.lower(), e.last_executed_utc or "")
    assert result.entries == sorted(result.entries, key=sort_key), "entries not sorted"

    # ----- Layer 2: rocba_test fredr ground truth (empirical) -----
    assert result.total_entries >= 0  # zero is itself a finding

    print("\n" + "=" * 70)
    print("get_userassist ground truth — fredr NTUSER.DAT")
    print(f"total_entries = {result.total_entries}")
    print("=" * 70)
    for e in result.entries:
        print(
            f"  {e.program_name!r} run_count={e.run_count} "
            f"last_executed_utc={e.last_executed_utc!r}"
        )
    if not result.entries:
        print("  (no timestamped UserAssist execution records — itself a finding)")
    print("=" * 70)
