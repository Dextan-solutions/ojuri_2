"""Integration test for get_scheduled_tasks against real rocba_test evidence.

Parses every on-disk task XML under the real Windows/System32/Tasks tree via
the stdlib ElementTree backend. Two assertion layers:
  Layer 1 (architectural): properties true regardless of the specific image.
  Layer 2 (image-specific): a real Windows install ships 100+ default tasks;
    we also print the first 10 parsed tasks as ground truth.

Skips cleanly if the evidence mount is not present.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import pytest

from ojuri.mcp_server.backends.base import set_scheduled_tasks_backend
from ojuri.mcp_server.backends.sift.scheduled_tasks import SiftScheduledTasksBackend
from ojuri.mcp_server.primitives.scheduled_tasks import (
    GetScheduledTasksInput,
    get_scheduled_tasks,
)

TASKS_DIR = Path("/evidence/rocba_test/Windows/System32/Tasks")


def test_real_rocba_scheduled_tasks() -> None:
    if not TASKS_DIR.is_dir():
        pytest.skip(f"rocba evidence not present: {TASKS_DIR}")

    set_scheduled_tasks_backend(SiftScheduledTasksBackend())
    payload = GetScheduledTasksInput(tasks_directory_path=str(TASKS_DIR))
    result = asyncio.run(get_scheduled_tasks(payload))

    # Layer 1 — architectural invariants.
    assert result.primitive_name == "get_scheduled_tasks"
    assert result.total_tasks == len(result.tasks)
    assert result.tasks_directory == str(TASKS_DIR)
    # Deterministic ordering by task name.
    assert result.tasks == sorted(result.tasks, key=lambda t: t.task_name.lower())
    for t in result.tasks:
        assert t.task_name.startswith("\\")
        assert t.file_path.startswith(str(TASKS_DIR))
    for s in result.skipped:
        assert s.file_path and s.error_class and s.message
    print(f"\nOK [L1]: {result.total_tasks} tasks parsed, "
          f"{len(result.skipped)} skipped, invariants hold")

    # Layer 2 — real Windows ships 100+ default scheduled tasks.
    assert result.total_tasks > 100, \
        f"expected >100 tasks on a real Windows image, got {result.total_tasks}"

    # Ground truth: first 10 parsed tasks.
    print("=" * 70)
    print("GROUND TRUTH — first 10 scheduled tasks from rocba_test:")
    print("=" * 70)
    for t in result.tasks[:10]:
        print(f"  {t.task_name}")
        print(f"      actions  : {t.actions}")
        print(f"      triggers : {t.triggers}")
        print(f"      run-as   : {t.principal_user}  level={t.principal_run_level}")
        print(f"      modified : {t.last_modified}  enabled={t.enabled}")
    print("=" * 70)
