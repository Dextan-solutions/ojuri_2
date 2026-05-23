"""Integration test for get_browser_artifacts against real rocba_test evidence.

Parses fredr's Edge profile History database via the stdlib sqlite3 backend.
Two assertion layers:
  Layer 1 (architectural): properties true regardless of the specific image.
  Layer 2 (image-specific): prints the first 10 real visits and all downloads
    as ground truth for an analyst to eyeball.

Skips cleanly if the evidence mount / profile is not present.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from ojuri.mcp_server.backends.base import set_browser_backend
from ojuri.mcp_server.backends.sift.browser_artifacts import SiftBrowserBackend
from ojuri.mcp_server.primitives.browser_artifacts import (
    GetBrowserArtefactsInput,
    get_browser_artifacts,
)

PROFILE_DIR = Path(
    "/evidence/rocba_test/Users/fredr/AppData/Local/Microsoft/Edge/"
    "User Data/Default"
)


def test_real_rocba_browser_artifacts() -> None:
    if not (PROFILE_DIR / "History").is_file():
        pytest.skip(f"rocba Edge profile not present: {PROFILE_DIR}")

    set_browser_backend(SiftBrowserBackend())
    payload = GetBrowserArtefactsInput(profile_path=str(PROFILE_DIR))
    result = asyncio.run(get_browser_artifacts(payload))

    # Layer 1 — architectural invariants.
    assert result.primitive_name == "get_browser_artifacts"
    assert result.profile_path == str(PROFILE_DIR)
    assert result.browser == "edge"
    assert result.total_visits == len(result.visits)
    assert result.total_downloads == len(result.downloads)
    assert result.total_visits <= 500  # capped
    for v in result.visits:
        assert v.url
        assert v.browser == "edge"
        assert v.profile_path == str(PROFILE_DIR)
    for d in result.downloads:
        assert d.target_path
        assert d.browser == "edge"
    for s in result.skipped:
        assert s.database_path and s.error_class and s.message
    print(f"\nOK [L1]: {result.total_visits} visits, "
          f"{result.total_downloads} downloads, "
          f"{len(result.skipped)} skipped, invariants hold")

    # Layer 2 — ground truth from the real profile.
    print("=" * 70)
    print("GROUND TRUTH — first 10 visits from fredr's Edge profile:")
    print("=" * 70)
    for v in result.visits[:10]:
        print(f"  {v.last_visit_utc}  (x{v.visit_count})  {v.url}")
        if v.title:
            print(f"      title: {v.title}")
    print("-" * 70)
    print(f"GROUND TRUTH — all {result.total_downloads} downloads:")
    print("-" * 70)
    for d in result.downloads:
        print(f"  {d.start_time_utc}  state={d.state}  "
              f"{d.received_bytes}/{d.total_bytes} bytes")
        print(f"      target: {d.target_path}")
        print(f"      source: {d.source_url}")
    print("=" * 70)
