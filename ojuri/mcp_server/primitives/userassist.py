"""get_userassist primitive — per-user (HKCU) program-execution evidence.

Asks: 'What programs did THIS user account actually RUN via Explorer?'

Companion to get_user_autostarts. That primitive answers what is *configured*
to autostart for a user (the HKCU Run/RunOnce/RunOnceEx keys); this primitive
answers what the user *actually executed* — every program launched from the
Explorer shell (Start menu, double-click) is recorded under
HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist, with
a run count and a last-execution timestamp. The two are highly complementary:
a configured autostart corroborated by a UserAssist run record is far stronger
evidence than either alone.

The value names under UserAssist are ROT13-encoded; the RegRipper 'userassist'
plugin decodes them. This primitive ingests a single NTUSER.DAT hive (path
supplied by list_evidence_artefacts discovery) and returns that user's
execution records.

Coverage in v0: the timestamped UserAssist Count entries (program name, run
count, last-execution time). The 'userassist' plugin (v.20170204) does not
emit per-entry focus time, so focus_time_ms is always None for this backend;
the field exists so the schema can carry it when a focus-time-aware backend is
added. Value names with no recorded timestamp (e.g. UEME_CTLSESSION counters)
are not returned — they are session bookkeeping, not program executions.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from ojuri.mcp_server.backends.base import get_registry_backend

logger = logging.getLogger("ojuri.primitives.userassist")


class GetUserassistInput(BaseModel):
    """Input schema for get_userassist."""

    ntuser_hive_path: str = Field(
        ...,
        description="Absolute path to a single user's NTUSER.DAT hive inside the "
        "mounted evidence. Obtain this from list_evidence_artefacts "
        "(user_profiles[].ntuser_dat). Call this primitive once per user.",
    )

    @field_validator("ntuser_hive_path")
    @classmethod
    def path_must_be_safe(cls, v: str) -> str:
        # Reject shell metacharacters and traversal patterns.
        # '$' is intentionally NOT in this list: it is a legitimate NTFS
        # metadata-file naming convention ($MFT, $LogFile, $Bitmap). Shell
        # substitution forms ('$(' and '${') are rejected explicitly below.
        dangerous = (";", "|", "&", "`", "(", ")", "\n", "\r")
        if any(d in v for d in dangerous):
            raise ValueError(f"path contains dangerous characters: {v!r}")
        if "$(" in v or "${" in v:
            raise ValueError(f"path contains shell substitution: {v!r}")
        if ".." in v:
            raise ValueError(f"path traversal detected: {v!r}")
        return v


class UserassistEntry(BaseModel):
    """One UserAssist execution record. Returned in lists from the primitive."""

    program_name: str = Field(
        ...,
        description="The program the user ran, as decoded by RegRipper from the "
        "ROT13-encoded UserAssist value name (e.g. an executable path or a "
        "shell GUID reference).",
    )
    run_count: int | None = Field(
        None,
        description="Number of times the user launched this program via Explorer, "
        "as reported by RegRipper. None if RegRipper did not emit a count.",
    )
    focus_time_ms: int | None = Field(
        None,
        description="Foreground focus time in milliseconds. Always None for the "
        "RegRipper 'userassist' backend, which does not emit focus time; the "
        "field exists for backends that can supply it.",
    )
    last_executed_utc: str | None = Field(
        None,
        description="Last-execution timestamp as reported by RegRipper "
        "(RFC-3339-style 'YYYY-MM-DD HH:MM:SSZ'). None for value names that "
        "carried no timestamp.",
    )
    hive_source: str = Field(..., description="Absolute path of the NTUSER.DAT hive this entry was read from.")
    username: str | None = Field(
        None,
        description="Profile owner, derived from the NTUSER.DAT path's parent "
        "directory name (e.g. .../Users/fredr/NTUSER.DAT -> 'fredr'). "
        "None if it could not be derived.",
    )


class GetUserassistOutput(BaseModel):
    """Output schema for get_userassist."""

    primitive_name: Literal["get_userassist"] = "get_userassist"
    total_entries: int = Field(..., description="Number of UserAssist execution records found.")
    entries: list[UserassistEntry] = Field(
        ..., description="All UserAssist execution records, sorted by (program_name, last_executed_utc)."
    )
    ntuser_hive_path: str = Field(..., description="The NTUSER.DAT path this result was produced from.")


async def get_userassist(payload: GetUserassistInput) -> GetUserassistOutput:
    """Return all UserAssist execution records from the given NTUSER.DAT hive."""
    backend = get_registry_backend()
    hive = Path(payload.ntuser_hive_path)
    logger.info("get_userassist ntuser=%s", hive)
    entries = await backend.get_userassist(hive)
    return GetUserassistOutput(
        total_entries=len(entries),
        entries=entries,
        ntuser_hive_path=payload.ntuser_hive_path,
    )
