"""SIFT backend implementation for scheduled-task enumeration.

Pure-Python, read-only walk of a Windows ``System32/Tasks`` directory, parsing
each on-disk task XML with the stdlib ``xml.etree.ElementTree``. No subprocess,
no external tool (backend Strategy E: pure-Python XML parse — the Strategy-D
filesystem walk extended with parsing).

Task XML uses the namespace
``http://schemas.microsoft.com/windows/2004/02/mit/task`` and is typically
UTF-16 encoded with a BOM; ElementTree honours the XML declaration's encoding,
so no manual decoding is needed.

Tolerant of partial results: a file that is not valid task XML (parse error,
unexpected root, OSError) is recorded in ``skipped`` and the walk continues —
mirroring ``get_prefetch_entries``.
"""

from __future__ import annotations

import asyncio
import logging
import os
from pathlib import Path
from xml.etree import ElementTree as ET

from ojuri.mcp_server.backends.base import ScheduledTasksBackend

logger = logging.getLogger("ojuri.backends.sift.scheduled_tasks")

# Task XML namespace. All elements live under it.
_NS = "{http://schemas.microsoft.com/windows/2004/02/mit/task}"

# Map raw <Triggers> child tags to short human-readable trigger types.
_TRIGGER_LABELS = {
    "LogonTrigger": "Logon",
    "BootTrigger": "Boot",
    "CalendarTrigger": "Schedule",
    "TimeTrigger": "Time",
    "IdleTrigger": "Idle",
    "EventTrigger": "Event",
    "RegistrationTrigger": "Registration",
    "SessionStateChangeTrigger": "SessionStateChange",
    "WnfStateChangeTrigger": "WnfStateChange",
}


class SiftScheduledTasksBackend(ScheduledTasksBackend):
    """stdlib-ElementTree scheduled-task parser."""

    async def get_scheduled_tasks(self, directory_path: Path) -> tuple[list, list]:
        from ojuri.mcp_server.primitives.scheduled_tasks import (
            ScheduledTask,
            SkippedTask,
        )

        if not directory_path.exists():
            raise FileNotFoundError(f"tasks_directory_path not found: {directory_path}")
        if not directory_path.is_dir():
            raise NotADirectoryError(
                f"tasks_directory_path is not a directory: {directory_path}"
            )

        files = self._walk_files(directory_path)
        if not files:
            logger.warning("No task files found under %s", directory_path)
            return [], []

        tasks: list[ScheduledTask] = []
        skipped: list[SkippedTask] = []
        for f in files:
            try:
                task = await asyncio.to_thread(self._parse_one, f, directory_path)
                tasks.append(task)
                logger.info("Parsed task: %s actions=%d triggers=%s",
                            task.task_name, len(task.actions), task.triggers)
            except Exception as e:
                # A single malformed XML (or a stray non-task file) must not
                # abort the sweep. Record it and continue.
                skipped.append(SkippedTask(
                    file_path=str(f),
                    error_class=type(e).__name__,
                    message=str(e),
                ))
                logger.warning("Skipped unparseable task %s: %s: %s",
                               f, type(e).__name__, e)

        tasks.sort(key=lambda t: t.task_name.lower())
        skipped.sort(key=lambda s: s.file_path.lower())
        return tasks, skipped

    # -- filesystem walk ----------------------------------------------------
    @staticmethod
    def _walk_files(root: Path) -> list[Path]:
        """Return every regular file under root (tasks have no extension)."""
        out: list[Path] = []
        for dirpath, _dirnames, filenames in os.walk(root):
            for name in filenames:
                p = Path(dirpath) / name
                try:
                    if p.is_file():
                        out.append(p)
                except OSError as e:
                    logger.warning("skipping unstattable task file %s: %s", p, e)
        return sorted(out)

    # -- per-file parse -----------------------------------------------------
    @classmethod
    def _parse_one(cls, file_path: Path, root: Path):
        from ojuri.mcp_server.primitives.scheduled_tasks import ScheduledTask

        tree = ET.parse(str(file_path))
        task_el = tree.getroot()
        if not task_el.tag.endswith("}Task") and task_el.tag != "Task":
            raise ValueError(f"not a Task XML (root tag: {task_el.tag})")

        task_name = cls._task_name_from_path(file_path, root)

        reg = task_el.find(f"{_NS}RegistrationInfo")
        last_modified = cls._text(reg, "Date")
        author = cls._text(reg, "Author")
        description = cls._text(reg, "Description")

        principal_user, principal_run_level = cls._parse_principal(task_el)
        triggers = cls._parse_triggers(task_el)
        actions = cls._parse_actions(task_el)
        enabled = cls._parse_enabled(task_el)

        return ScheduledTask(
            task_name=task_name,
            file_path=str(file_path),
            enabled=enabled,
            actions=actions,
            triggers=triggers,
            principal_user=principal_user,
            principal_run_level=principal_run_level,
            last_modified=last_modified,
            author=author,
            description=description,
        )

    @staticmethod
    def _task_name_from_path(file_path: Path, root: Path) -> str:
        """'\\Microsoft\\Windows\\WindowsUpdate\\Scheduled Start' from the
        file's path relative to the Tasks root."""
        try:
            rel = file_path.relative_to(root)
        except ValueError:
            rel = Path(file_path.name)
        return "\\" + "\\".join(rel.parts)

    @staticmethod
    def _text(parent, child_local: str) -> str | None:
        if parent is None:
            return None
        el = parent.find(f"{_NS}{child_local}")
        if el is None or el.text is None:
            return None
        text = el.text.strip()
        return text or None

    @classmethod
    def _parse_principal(cls, task_el) -> tuple[str | None, str | None]:
        principals = task_el.find(f"{_NS}Principals")
        if principals is None:
            return None, None
        principal = principals.find(f"{_NS}Principal")
        if principal is None:
            return None, None
        user = cls._text(principal, "UserId") or cls._text(principal, "GroupId")
        run_level = cls._text(principal, "RunLevel")
        return user, run_level

    @classmethod
    def _parse_triggers(cls, task_el) -> list[str]:
        triggers_el = task_el.find(f"{_NS}Triggers")
        if triggers_el is None:
            return []
        out: list[str] = []
        for child in triggers_el:
            local = child.tag.split("}")[-1]
            out.append(_TRIGGER_LABELS.get(local, local))
        return out

    @classmethod
    def _parse_actions(cls, task_el) -> list[str]:
        actions_el = task_el.find(f"{_NS}Actions")
        if actions_el is None:
            return []
        out: list[str] = []
        for exec_el in actions_el.findall(f"{_NS}Exec"):
            command = cls._text(exec_el, "Command")
            if command is None:
                continue
            arguments = cls._text(exec_el, "Arguments")
            out.append(f"{command} {arguments}" if arguments else command)
        return out

    @classmethod
    def _parse_enabled(cls, task_el) -> bool | None:
        settings = task_el.find(f"{_NS}Settings")
        if settings is None:
            # No Settings block at all: the OS default is enabled.
            return True
        val = cls._text(settings, "Enabled")
        if val is None:
            # Settings present but no explicit Enabled element ⇒ default True.
            return True
        return val.strip().lower() == "true"
