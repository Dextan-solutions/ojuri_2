"""Unit tests for get_scheduled_tasks: input validation, schemas, and parser.

No subprocess; no fixture file required. The input validator mirrors
get_prefetch_entries (including the '$' NTFS-name allowance). The parser uses
the stdlib xml.etree.ElementTree against inline task-XML fixtures and tolerates
malformed XML by skipping rather than raising.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from ojuri.mcp_server.backends.sift.scheduled_tasks import SiftScheduledTasksBackend
from ojuri.mcp_server.primitives.scheduled_tasks import (
    GetScheduledTasksInput,
    GetScheduledTasksOutput,
    ScheduledTask,
)

TASKS_PATH = "/evidence/rocba_test/Windows/System32/Tasks"

# A simple single-trigger, single-action task with a full RegistrationInfo and
# Principal block (UTF-16 declaration mirrors real on-disk tasks; ET honours it
# but we pass a str here so the declaration is informational).
SIMPLE_TASK_XML = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Date>2020-10-26T23:12:23</Date>
    <Author>Microsoft Corporation</Author>
    <Description>Keeps things up to date.</Description>
    <URI>\\GoogleUpdateTaskMachineCore</URI>
  </RegistrationInfo>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <Enabled>true</Enabled>
  </Settings>
  <Triggers>
    <LogonTrigger />
  </Triggers>
  <Actions Context="Author">
    <Exec>
      <Command>C:\\Program Files\\Google\\GoogleUpdate.exe</Command>
      <Arguments>/c</Arguments>
    </Exec>
  </Actions>
</Task>
"""

MULTI_TRIGGER_XML = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers>
    <LogonTrigger />
    <BootTrigger />
    <CalendarTrigger>
      <StartBoundary>2020-10-26T23:12:23</StartBoundary>
    </CalendarTrigger>
    <IdleTrigger />
  </Triggers>
  <Actions>
    <Exec><Command>C:\\Windows\\System32\\cmd.exe</Command></Exec>
  </Actions>
</Task>
"""

MULTI_ACTION_XML = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><BootTrigger /></Triggers>
  <Actions>
    <Exec><Command>C:\\a.exe</Command><Arguments>-x</Arguments></Exec>
    <Exec><Command>C:\\b.exe</Command></Exec>
  </Actions>
</Task>
"""

GROUP_PRINCIPAL_XML = """<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Principals>
    <Principal id="Author">
      <GroupId>S-1-5-32-545</GroupId>
      <RunLevel>LeastPrivilege</RunLevel>
    </Principal>
  </Principals>
  <Triggers><LogonTrigger /></Triggers>
  <Actions><Exec><Command>C:\\evil.exe</Command></Exec></Actions>
</Task>
"""

MALFORMED_XML = "<?xml version='1.0'?><Task><Triggers><LogonTrigger></Task>"


def _write(tmp_path: Path, name: str, content: str) -> Path:
    # Real Windows task XML is UTF-16 with a BOM and an `encoding="UTF-16"`
    # declaration; write the fixtures the same way so ElementTree's encoding
    # check matches the declaration (and exercises the real decode path).
    p = tmp_path / name
    p.write_text(content, encoding="utf-16")
    return p


def _backend() -> SiftScheduledTasksBackend:
    return SiftScheduledTasksBackend.__new__(SiftScheduledTasksBackend)


# ---- Input validation -----------------------------------------------------


def test_valid_path_accepted() -> None:
    inp = GetScheduledTasksInput(tasks_directory_path=TASKS_PATH)
    assert inp.tasks_directory_path == TASKS_PATH


def test_shell_metachar_rejected() -> None:
    with pytest.raises(ValidationError):
        GetScheduledTasksInput(tasks_directory_path="/evidence/x; rm -rf //Tasks")


def test_dollar_sign_in_ntfs_name_accepted() -> None:
    inp = GetScheduledTasksInput(tasks_directory_path="/evidence/rocba_test/$Extend/Tasks")
    assert inp.tasks_directory_path == "/evidence/rocba_test/$Extend/Tasks"


def test_command_substitution_rejected() -> None:
    with pytest.raises(ValidationError):
        GetScheduledTasksInput(tasks_directory_path="/evidence/$(whoami)/Tasks")


def test_parameter_expansion_rejected() -> None:
    with pytest.raises(ValidationError):
        GetScheduledTasksInput(tasks_directory_path="/evidence/${HOME}/Tasks")


def test_path_traversal_rejected() -> None:
    with pytest.raises(ValidationError):
        GetScheduledTasksInput(tasks_directory_path="/evidence/../../etc/Tasks")


def test_relative_path_rejected() -> None:
    with pytest.raises(ValidationError):
        GetScheduledTasksInput(tasks_directory_path="evidence/rocba_test/Tasks")


# ---- Schemas --------------------------------------------------------------


def test_schema_scheduledtask_required_fields() -> None:
    task = ScheduledTask(task_name="\\Foo", file_path="/evidence/x/Foo")
    # All descriptive fields are optional; defaults applied.
    assert task.actions == []
    assert task.triggers == []
    assert task.enabled is None
    assert task.principal_user is None
    # task_name and file_path are required.
    with pytest.raises(ValidationError):
        ScheduledTask(file_path="/evidence/x/Foo")
    with pytest.raises(ValidationError):
        ScheduledTask(task_name="\\Foo")


def test_schema_primitive_name_literal() -> None:
    out = GetScheduledTasksOutput(
        total_tasks=0, tasks=[], skipped=[], tasks_directory=TASKS_PATH
    )
    assert out.primitive_name == "get_scheduled_tasks"
    with pytest.raises(ValidationError):
        GetScheduledTasksOutput(
            primitive_name="something_else",
            total_tasks=0,
            tasks=[],
            skipped=[],
            tasks_directory=TASKS_PATH,
        )


# ---- Parser ---------------------------------------------------------------


def test_parser_extracts_basic_task(tmp_path: Path) -> None:
    f = _write(tmp_path, "GoogleUpdateTaskMachineCore", SIMPLE_TASK_XML)
    task = _backend()._parse_one(f, tmp_path)
    assert task.task_name == "\\GoogleUpdateTaskMachineCore"
    assert task.file_path == str(f)
    assert task.actions == ["C:\\Program Files\\Google\\GoogleUpdate.exe /c"]
    assert task.triggers == ["Logon"]
    assert task.principal_user == "S-1-5-18"
    assert task.principal_run_level == "HighestAvailable"
    assert task.last_modified == "2020-10-26T23:12:23"
    assert task.author == "Microsoft Corporation"
    assert task.description == "Keeps things up to date."
    assert task.enabled is True


def test_parser_handles_multiple_triggers(tmp_path: Path) -> None:
    f = _write(tmp_path, "MultiTrigger", MULTI_TRIGGER_XML)
    task = _backend()._parse_one(f, tmp_path)
    assert task.triggers == ["Logon", "Boot", "Schedule", "Idle"]
    # No Settings block ⇒ defaults to enabled.
    assert task.enabled is True


def test_parser_handles_multiple_actions(tmp_path: Path) -> None:
    f = _write(tmp_path, "MultiAction", MULTI_ACTION_XML)
    task = _backend()._parse_one(f, tmp_path)
    assert task.actions == ["C:\\a.exe -x", "C:\\b.exe"]


def test_parser_extracts_principal_user_groupid(tmp_path: Path) -> None:
    f = _write(tmp_path, "GroupTask", GROUP_PRINCIPAL_XML)
    task = _backend()._parse_one(f, tmp_path)
    # Falls back to GroupId when UserId is absent.
    assert task.principal_user == "S-1-5-32-545"
    assert task.principal_run_level == "LeastPrivilege"


def test_parser_derives_nested_task_name(tmp_path: Path) -> None:
    sub = tmp_path / "Microsoft" / "Windows" / "WindowsUpdate"
    sub.mkdir(parents=True)
    f = _write(sub, "Scheduled Start", SIMPLE_TASK_XML)
    task = _backend()._parse_one(f, tmp_path)
    assert task.task_name == "\\Microsoft\\Windows\\WindowsUpdate\\Scheduled Start"


def test_parser_tolerates_malformed_xml(tmp_path: Path) -> None:
    import asyncio

    good = _write(tmp_path, "Good", SIMPLE_TASK_XML)
    bad = _write(tmp_path, "Bad", MALFORMED_XML)
    assert good.exists() and bad.exists()

    tasks, skipped = asyncio.run(_backend().get_scheduled_tasks(tmp_path))
    # The good task parses; the malformed one is recorded, not raised.
    assert [t.task_name for t in tasks] == ["\\Good"]
    assert len(skipped) == 1
    assert skipped[0].file_path == str(bad)
    assert skipped[0].error_class and skipped[0].message


def test_get_scheduled_tasks_sorted_by_name(tmp_path: Path) -> None:
    import asyncio

    _write(tmp_path, "Zeta", SIMPLE_TASK_XML)
    _write(tmp_path, "alpha", SIMPLE_TASK_XML)
    tasks, _ = asyncio.run(_backend().get_scheduled_tasks(tmp_path))
    assert [t.task_name for t in tasks] == ["\\alpha", "\\Zeta"]


def test_get_scheduled_tasks_missing_dir_raises(tmp_path: Path) -> None:
    import asyncio

    with pytest.raises(FileNotFoundError):
        asyncio.run(_backend().get_scheduled_tasks(tmp_path / "does_not_exist"))
