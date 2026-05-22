"""get_scheduled_tasks primitive — enumerates Windows Scheduled Tasks.

Asks: 'What scheduled tasks are registered on this system, what do they run,
and as whom?'

Scheduled Tasks are a primary attacker persistence vector — frequently
*stealthier* than Run keys, because a task can fire on logon/boot/idle/schedule
with an arbitrary command and run as SYSTEM. On disk each task is an XML
document under ``Windows/System32/Tasks/<TaskName>`` (no extension), optionally
nested in subfolders (``Tasks/Microsoft/Windows/...``). This primitive parses
those XML files with the Python stdlib (``xml.etree.ElementTree``) — no
subprocess, no external tool (backend Strategy E: pure-Python XML parse, the
discovery walk of Strategy D extended with parsing).

Tolerant of malformed/unparseable XML: a single bad file is recorded in
``skipped`` and the sweep continues, mirroring ``get_prefetch_entries``.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from ojuri.mcp_server.backends.base import get_scheduled_tasks_backend

logger = logging.getLogger("ojuri.primitives.scheduled_tasks")


class GetScheduledTasksInput(BaseModel):
    """Input schema for get_scheduled_tasks."""

    tasks_directory_path: str = Field(
        ...,
        description=(
            "Absolute path to the Scheduled Tasks directory "
            "(typically <evidence>/Windows/System32/Tasks). The path comes "
            "from list_evidence_artefacts discovery. Read-only; never written."
        ),
    )

    @field_validator("tasks_directory_path")
    @classmethod
    def path_must_be_safe(cls, v: str) -> str:
        # '$' is intentionally NOT rejected: it is a legitimate NTFS metadata
        # naming convention, matching the other path-input primitives. Shell
        # substitution forms ('$(' and '${') are rejected explicitly below.
        dangerous = (";", "|", "&", "`", "(", ")", "\n", "\r")
        if any(d in v for d in dangerous):
            raise ValueError(f"path contains dangerous characters: {v!r}")
        if "$(" in v or "${" in v:
            raise ValueError(f"path contains shell substitution: {v!r}")
        if ".." in v:
            raise ValueError(f"path traversal detected: {v!r}")
        if not v.startswith("/"):
            raise ValueError(f"path must be absolute: {v!r}")
        return v


class ScheduledTask(BaseModel):
    """One enumerated Windows scheduled task."""

    task_name: str = Field(
        ...,
        description=(
            "Full task path, e.g. '\\Microsoft\\Windows\\WindowsUpdate\\"
            "Scheduled Start', derived from the file's location under Tasks/."
        ),
    )
    file_path: str = Field(..., description="Absolute path to the task XML on the evidence mount.")
    enabled: bool | None = Field(
        None, description="Settings/Enabled (default True if the element is absent)."
    )
    actions: list[str] = Field(
        default_factory=list,
        description="Each Actions/Exec command (with arguments appended); most tasks have one.",
    )
    triggers: list[str] = Field(
        default_factory=list,
        description="Human-readable trigger types: 'Logon', 'Boot', 'Schedule', 'Idle', etc.",
    )
    principal_user: str | None = Field(
        None, description="RunAs principal — Principals/Principal/UserId or GroupId (user/SID)."
    )
    principal_run_level: str | None = Field(
        None, description="RunLevel — 'LeastPrivilege' or 'HighestAvailable'."
    )
    last_modified: str | None = Field(
        None, description="RegistrationInfo/Date in ISO format, or None if absent."
    )
    author: str | None = Field(None, description="RegistrationInfo/Author, or None.")
    description: str | None = Field(None, description="RegistrationInfo/Description, or None.")


class SkippedTask(BaseModel):
    """One task file that could not be parsed."""

    file_path: str = Field(..., description="Absolute path of the file that failed to parse.")
    error_class: str = Field(..., description="Exception class name raised by the parser.")
    message: str = Field(..., description="Exception message text.")


class GetScheduledTasksOutput(BaseModel):
    """Output schema for get_scheduled_tasks."""

    primitive_name: Literal["get_scheduled_tasks"] = "get_scheduled_tasks"
    total_tasks: int = Field(..., description="Number of task files successfully parsed.")
    tasks: list[ScheduledTask] = Field(..., description="One record per parsed task, sorted by name.")
    skipped: list[SkippedTask] = Field(
        default_factory=list,
        description="One record per task file that failed to parse; the rest still parsed.",
    )
    tasks_directory: str = Field(..., description="The Tasks directory that was walked (echoed input).")


async def get_scheduled_tasks(payload: GetScheduledTasksInput) -> GetScheduledTasksOutput:
    backend = get_scheduled_tasks_backend()
    path = Path(payload.tasks_directory_path)
    logger.info("get_scheduled_tasks tasks_directory_path=%s", path)
    tasks, skipped = await backend.get_scheduled_tasks(path)
    return GetScheduledTasksOutput(
        total_tasks=len(tasks),
        tasks=tasks,
        skipped=skipped,
        tasks_directory=str(path),
    )
