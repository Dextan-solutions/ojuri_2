"""SIFT backend implementation for Chrome/Edge browser-artefact parsing.

Pure-Python, read-only parse of a Chromium ``History`` SQLite database using
the stdlib ``sqlite3`` module — no subprocess, no compiled bindings (backend
Strategy F: pure-Python SQLite query).

Forensic handling of the live-browser problem:
  * The source evidence is mounted read-only, so we cannot (and must not) open
    the database in place with write/journal access. We **copy the database to
    a private temp file first**, then open the copy in SQLite read-only URI
    mode (``file:...?mode=ro&immutable=1``). Copy-then-open also sidesteps the
    exclusive WAL locks Chrome/Edge hold while running and is the standard
    forensic practice for SQLite artefacts. The original is never touched.
  * Each database open/query is wrapped in try/except: a locked or corrupted
    database is recorded in ``skipped`` and the rest of the result still
    returns, mirroring ``get_prefetch_entries`` / ``get_scheduled_tasks``.

Chrome/Edge store timestamps as microseconds since 1601-01-01 UTC (the WebKit
epoch). We convert to ISO-8601 UTC; a 0 timestamp (never visited / unset) maps
to None rather than 1601-01-01.
"""

from __future__ import annotations

import asyncio
import logging
import os
import shutil
import sqlite3
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from ojuri.mcp_server.backends.base import BrowserBackend

logger = logging.getLogger("ojuri.backends.sift.browser_artifacts")

# Top-N most-recent visits to return; the urls table can hold tens of
# thousands of rows on a real profile.
_VISIT_LIMIT = 500

# WebKit epoch (1601-01-01) to Unix epoch (1970-01-01) in microseconds.
_WEBKIT_TO_UNIX_US = 11644473600 * 1_000_000


def _chrome_ts_to_iso(ts: int | None) -> str | None:
    """Convert a Chrome WebKit microsecond timestamp to ISO-8601 UTC.

    Returns None for a missing or zero timestamp (Chromium uses 0 for
    "never"/unset rather than a real 1601-01-01 instant).
    """
    if ts is None or ts <= 0:
        return None
    try:
        unix_us = int(ts) - _WEBKIT_TO_UNIX_US
        dt = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=unix_us)
        return dt.isoformat()
    except (ValueError, OverflowError, OSError):
        # Out-of-range/garbage timestamp: surface no time rather than crash.
        return None


def _detect_browser(profile_path: Path) -> str:
    """'edge' or 'chrome' inferred from the profile path.

    Edge lives under '.../Microsoft/Edge/...'; Chrome under '.../Google/Chrome/...'.
    Edge is checked first because the literal 'Edge' is unambiguous.
    """
    p = str(profile_path).lower()
    if "edge" in p or "microsoft edge" in p:
        return "edge"
    if "chrome" in p or "google" in p:
        return "chrome"
    # Unknown layout: default to chrome (Chromium schema is identical anyway).
    return "chrome"


def _username_from_path(profile_path: Path) -> str:
    """Derive the owning user from a '.../Users/<username>/AppData/...' path."""
    parts = profile_path.parts
    for i, part in enumerate(parts):
        if part.lower() == "users" and i + 1 < len(parts):
            return parts[i + 1]
    return "unknown"


class SiftBrowserBackend(BrowserBackend):
    """stdlib-sqlite3 Chrome/Edge artefact parser (Strategy F)."""

    async def get_browser_artifacts(self, profile_path: Path):
        from ojuri.mcp_server.primitives.browser_artifacts import (
            GetBrowserArtefactsOutput,
        )

        if not profile_path.exists():
            raise FileNotFoundError(f"profile_path not found: {profile_path}")
        if not profile_path.is_dir():
            raise NotADirectoryError(f"profile_path is not a directory: {profile_path}")

        browser = _detect_browser(profile_path)
        username = _username_from_path(profile_path)
        logger.info(
            "get_browser_artifacts profile=%s browser=%s user=%s",
            profile_path, browser, username,
        )

        visits, downloads, skipped = await asyncio.to_thread(
            self._read_history, profile_path, browser, username
        )

        return GetBrowserArtefactsOutput(
            profile_path=str(profile_path),
            browser=browser,
            total_visits=len(visits),
            visits=visits,
            total_downloads=len(downloads),
            downloads=downloads,
            skipped=skipped,
        )

    # -- per-database parse (runs in a worker thread) -----------------------
    def _read_history(self, profile_path: Path, browser: str, username: str):
        from ojuri.mcp_server.primitives.browser_artifacts import (
            BrowserDownload,
            BrowserVisit,
            SkippedDatabase,
        )

        visits: list[BrowserVisit] = []
        downloads: list[BrowserDownload] = []
        skipped: list[SkippedDatabase] = []

        history_db = profile_path / "History"
        if not history_db.is_file():
            skipped.append(SkippedDatabase(
                database_path=str(history_db),
                error_class="FileNotFoundError",
                message="History database not present in profile Default folder",
            ))
            return visits, downloads, skipped

        tmp_dir = tempfile.mkdtemp(prefix="ojuri_browser_")
        tmp_db = os.path.join(tmp_dir, "History")
        conn: sqlite3.Connection | None = None
        try:
            # Copy-then-open: never touch the read-only evidence original.
            shutil.copy2(str(history_db), tmp_db)
            uri = f"file:{tmp_db}?mode=ro&immutable=1"
            conn = sqlite3.connect(uri, uri=True)
            conn.row_factory = sqlite3.Row

            visits = self._query_visits(conn, browser, str(profile_path), BrowserVisit)
            downloads = self._query_downloads(
                conn, browser, str(profile_path), BrowserDownload
            )
        except Exception as e:
            # Locked / corrupted / unreadable database: record and move on.
            skipped.append(SkippedDatabase(
                database_path=str(history_db),
                error_class=type(e).__name__,
                message=str(e),
            ))
            logger.warning("Skipped unreadable history db %s: %s: %s",
                           history_db, type(e).__name__, e)
        finally:
            if conn is not None:
                conn.close()
            try:
                shutil.rmtree(tmp_dir, ignore_errors=True)
            except OSError:
                pass

        return visits, downloads, skipped

    @staticmethod
    def _query_visits(conn, browser: str, profile_path: str, BrowserVisit) -> list:
        cur = conn.execute(
            "SELECT url, title, visit_count, last_visit_time "
            "FROM urls ORDER BY last_visit_time DESC LIMIT ?",
            (_VISIT_LIMIT,),
        )
        out = []
        for row in cur:
            out.append(BrowserVisit(
                url=row["url"] or "",
                title=row["title"] or None,
                visit_count=row["visit_count"],
                last_visit_utc=_chrome_ts_to_iso(row["last_visit_time"]),
                browser=browser,
                profile_path=profile_path,
            ))
        return out

    @staticmethod
    def _query_downloads(conn, browser: str, profile_path: str, BrowserDownload) -> list:
        # The originating URL lives in downloads_url_chains (one row per redirect
        # hop); the final hop (max chain_index) is the actual fetch URL. Fall
        # back to tab_url when no chain is recorded.
        cur = conn.execute(
            "SELECT id, target_path, current_path, received_bytes, total_bytes, "
            "       start_time, end_time, state, tab_url "
            "FROM downloads ORDER BY start_time DESC"
        )
        rows = cur.fetchall()
        out = []
        for row in rows:
            source_url = SiftBrowserBackend._final_chain_url(conn, row["id"])
            if not source_url:
                source_url = row["tab_url"] or ""
            out.append(BrowserDownload(
                target_path=row["target_path"] or row["current_path"] or "",
                source_url=source_url,
                received_bytes=row["received_bytes"],
                total_bytes=row["total_bytes"],
                start_time_utc=_chrome_ts_to_iso(row["start_time"]),
                end_time_utc=_chrome_ts_to_iso(row["end_time"]),
                state=row["state"],
                browser=browser,
                profile_path=profile_path,
            ))
        return out

    @staticmethod
    def _final_chain_url(conn, download_id: int) -> str:
        """Final (highest chain_index) URL of a download's redirect chain.

        Tolerant of the table being absent on very old schemas.
        """
        try:
            cur = conn.execute(
                "SELECT url FROM downloads_url_chains WHERE id = ? "
                "ORDER BY chain_index DESC LIMIT 1",
                (download_id,),
            )
            row = cur.fetchone()
            return (row["url"] or "") if row else ""
        except sqlite3.Error:
            return ""
