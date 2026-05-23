"""get_memory_pslist primitive — process list from a Windows memory image.

Asks: 'Which processes were actually RUNNING when this machine's memory was
captured — with their parent, start time, and whether they had already exited?'

This is Ojuri's FIRST memory primitive and the foundation for the correlator
agent. Disk artefacts (registry autostarts, scheduled tasks, UserAssist) tell
you what was *configured* or what *ran at some point*; a memory image tells you
what was *live at capture time*. Correlating the two is where discrepancies
surface: a process running in memory but absent from every on-disk persistence
key indicates a non-standard persistence vector (a service, a scheduled task,
or a transient/injected payload) — exactly the signal the correlator agent
(next commit) is built to detect.

The source is a raw memory image (``.raw``/``.mem``/``.dmp``) parsed by
**Volatility 3** via subprocess (backend Strategy A — subprocess + parse —
reused, but a NEW tool family: the source is Volatility, not RegRipper). The
backend runs two Volatility plugins per call: ``windows.info`` (capture time and
OS build) and ``windows.pslist`` (the process rows). See
``ojuri/mcp_server/backends/sift/memory_pslist.py``.

Path-validation note: unlike the disk primitives, the memory-image path is
**not** restricted to the ``/evidence/`` mount. Memory images have no canonical
on-disk location in Ojuri's discovery model and live wherever they were
captured (e.g. ``/cases/<id>/<name>-Memory/<name>.raw``). The validator still
rejects shell metacharacters, ``$(``/``${`` substitution, ``..`` traversal, and
relative paths — it is the same safety contract as the other primitives, minus
the evidence-prefix whitelist.
"""

from __future__ import annotations

import logging
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from ojuri.mcp_server.backends.base import get_memory_backend

logger = logging.getLogger("ojuri.primitives.memory_pslist")


class GetMemoryPslistInput(BaseModel):
    """Input schema for get_memory_pslist."""

    memory_image_path: str = Field(
        ...,
        description=(
            "Absolute path to a Windows memory image (.raw, .mem, .dmp). Unlike "
            "the disk primitives this is NOT restricted to the /evidence/ mount: "
            "memory images live outside it (e.g. /cases/<id>/<name>-Memory/"
            "<name>.raw). Read-only; never written. Volatility's first run for an "
            "image downloads symbol tables to ~/.volatility3/symbols/ (slow once)."
        ),
    )

    @field_validator("memory_image_path")
    @classmethod
    def path_must_be_safe(cls, v: str) -> str:
        # Same shell-safety contract as the other path-input primitives, with
        # one deliberate difference: NO /evidence/ prefix whitelist. Memory
        # images have no canonical discovery location and live under /cases/,
        # /mnt/, etc. '$' is allowed (legitimate NTFS naming); the '$(' / '${'
        # substitution forms are rejected explicitly below.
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


class Process(BaseModel):
    """One process from windows.pslist.

    Citable by the correlator agent: every field that grounds a discrepancy
    claim (image name, pid/ppid, create/exit time) is typed and present.
    """

    pid: int = Field(..., description="Process ID.")
    ppid: int = Field(..., description="Parent process ID.")
    image_file_name: str = Field(
        ...,
        description=(
            "Image name from the kernel EPROCESS.ImageFileName buffer (e.g. "
            "'Teams.exe'). IMPORTANT: that buffer is a fixed 15 bytes, so long "
            "names are TRUNCATED — 'iCloudDrive.exe' appears as 'iCloudDrive.ex'. "
            "Correlation against full on-disk paths must allow for this."
        ),
    )
    thread_count: int | None = Field(
        None, description="Thread count, or None if Volatility emitted '-'/'N/A'."
    )
    handle_count: int | None = Field(
        None,
        description=(
            "Open handle count. Frequently '-' or 'N/A' in pslist output "
            "(handle tables not always walked) — mapped to None in that case."
        ),
    )
    session_id: int | None = Field(
        None, description="Session ID, or None (kernel/system processes show 'N/A')."
    )
    wow64: bool = Field(
        ..., description="True if a 32-bit process running under WoW64 on 64-bit Windows."
    )
    create_time_utc: str | None = Field(
        None,
        description=(
            "Process start time in ISO-8601 UTC, converted from Volatility's "
            "'YYYY-MM-DD HH:MM:SS.ffffff UTC'. None if 'N/A'."
        ),
    )
    exit_time_utc: str | None = Field(
        None,
        description=(
            "Process exit time in ISO-8601 UTC if the process had already exited "
            "at capture; None if still running (Volatility 'N/A')."
        ),
    )


class GetMemoryPslistOutput(BaseModel):
    """Output schema for get_memory_pslist."""

    primitive_name: Literal["get_memory_pslist"] = "get_memory_pslist"
    memory_image_path: str = Field(..., description="Echoed input image path.")
    total_processes: int = Field(..., description="Number of process rows returned.")
    processes: list[Process] = Field(
        ..., description="All processes from windows.pslist, sorted by pid."
    )
    capture_time_utc: str | None = Field(
        None,
        description=(
            "Memory-capture time in ISO-8601 UTC, from windows.info SystemTime. "
            "None if windows.info could not be run/parsed."
        ),
    )
    os_build: str | None = Field(
        None,
        description=(
            "OS build as 'NtMajor.NtMinor.Build' (e.g. '10.0.19041'), from "
            "windows.info. None if windows.info could not be run/parsed."
        ),
    )


async def get_memory_pslist(payload: GetMemoryPslistInput) -> GetMemoryPslistOutput:
    backend = get_memory_backend()
    logger.info("get_memory_pslist memory_image_path=%s", payload.memory_image_path)
    return await backend.get_memory_pslist(payload.memory_image_path)
