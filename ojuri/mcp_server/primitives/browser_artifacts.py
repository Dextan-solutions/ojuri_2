"""get_browser_artifacts primitive — parses Chrome/Edge on-disk artefacts.

Asks: 'Where did this user browse, what did they download, and which cloud
accounts/services did they reach from this browser profile?'

This is first-class evidence for IP-theft and data-exfiltration cases (the
Rocba demo): visited URLs place a user at cloud-storage and webmail consoles;
the downloads table records files pulled to disk with their originating URL.
On disk a Chromium profile keeps this in an SQLite database named ``History``
(no extension) inside the profile's ``Default`` folder:

    Users/<user>/AppData/Local/Microsoft/Edge/User Data/Default/History
    Users/<user>/AppData/Local/Google/Chrome/User Data/Default/History

This primitive reads that database with the Python stdlib ``sqlite3`` — no
subprocess, no compiled bindings (backend Strategy F: pure-Python SQLite
query). It is tolerant of locked or corrupted databases: a database that
cannot be opened or queried is recorded in ``skipped`` and the rest of the
profile still returns, mirroring ``get_prefetch_entries`` / ``get_scheduled_tasks``.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from ojuri.mcp_server.backends.base import get_browser_backend

logger = logging.getLogger("ojuri.primitives.browser_artifacts")


class GetBrowserArtefactsInput(BaseModel):
    """Input schema for get_browser_artifacts."""

    profile_path: str = Field(
        ...,
        description=(
            "Absolute path to one Chrome/Edge profile 'Default' folder "
            "(e.g. <evidence>/Users/<user>/AppData/Local/Microsoft/Edge/"
            "User Data/Default). The path comes from list_evidence_artefacts "
            "discovery (browser_profiles[].profile_path). Read-only; never written."
        ),
    )

    @field_validator("profile_path")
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


class BrowserProfile(BaseModel):
    """One discovered Chrome/Edge profile (emitted by discovery)."""

    browser: Literal["chrome", "edge"] = Field(
        ..., description="Which browser this profile belongs to."
    )
    username: str = Field(
        ..., description="Owning Windows user, from the Users/<username>/ path segment."
    )
    profile_path: str = Field(
        ..., description="Absolute path to the profile 'Default' folder."
    )


class BrowserVisit(BaseModel):
    """One row from the History `urls` table — a visited URL."""

    url: str = Field(..., description="The visited URL.")
    title: str | None = Field(None, description="Page title, or None if not recorded.")
    visit_count: int | None = Field(
        None, description="Number of times this URL was visited (urls.visit_count)."
    )
    last_visit_utc: str | None = Field(
        None,
        description=(
            "Last visit time in ISO-8601 UTC, converted from the Chrome WebKit "
            "timestamp (urls.last_visit_time). None if the timestamp is 0/absent."
        ),
    )
    browser: str = Field(..., description="'chrome' or 'edge' (detected from path).")
    profile_path: str = Field(..., description="Profile this visit came from.")


class BrowserDownload(BaseModel):
    """One row from the History `downloads` table — a file fetched to disk."""

    target_path: str = Field(..., description="Saved file path (downloads.target_path).")
    source_url: str = Field(
        ...,
        description=(
            "Originating URL the file was fetched from — the final entry of the "
            "downloads_url_chains redirect chain, falling back to the tab URL."
        ),
    )
    received_bytes: int | None = Field(None, description="Bytes received.")
    total_bytes: int | None = Field(None, description="Total expected bytes.")
    start_time_utc: str | None = Field(
        None, description="Download start time in ISO-8601 UTC, or None."
    )
    end_time_utc: str | None = Field(
        None, description="Download end time in ISO-8601 UTC, or None."
    )
    state: int | None = Field(
        None,
        description=(
            "Chromium download_item.h state (1=complete, 0=in-progress, "
            "2=cancelled, 3=interrupted, 4=interrupted)."
        ),
    )
    browser: str = Field(..., description="'chrome' or 'edge' (detected from path).")
    profile_path: str = Field(..., description="Profile this download came from.")


class SkippedDatabase(BaseModel):
    """One SQLite database that could not be opened or queried."""

    database_path: str = Field(..., description="Absolute path of the database that failed.")
    error_class: str = Field(..., description="Exception class name raised.")
    message: str = Field(..., description="Exception message text.")


class GetBrowserArtefactsOutput(BaseModel):
    """Output schema for get_browser_artifacts."""

    primitive_name: Literal["get_browser_artifacts"] = "get_browser_artifacts"
    profile_path: str = Field(..., description="Echoed input profile path.")
    browser: str = Field(..., description="'chrome' or 'edge', detected from the path.")
    total_visits: int = Field(..., description="Number of visit records returned.")
    visits: list[BrowserVisit] = Field(
        ..., description="Visited URLs, newest first, capped at 500 (history can be huge)."
    )
    total_downloads: int = Field(..., description="Number of download records returned.")
    downloads: list[BrowserDownload] = Field(
        ..., description="All downloads recorded in the profile."
    )
    skipped: list[SkippedDatabase] = Field(
        default_factory=list,
        description="One record per database that could not be read; the rest still returned.",
    )


async def get_browser_artifacts(
    payload: GetBrowserArtefactsInput,
) -> GetBrowserArtefactsOutput:
    backend = get_browser_backend()
    path = Path(payload.profile_path)
    logger.info("get_browser_artifacts profile_path=%s", path)
    return await backend.get_browser_artifacts(path)
