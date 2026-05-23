"""SIFT backend for get_memory_pslist — Volatility 3 process listing.

Backend Strategy A (subprocess + parse), reused but with a NEW tool family: the
source binary is **Volatility 3** (``vol``), not RegRipper. The mechanism is the
same — spawn a court-vetted CLI tool and parse its text output into typed
records — but the ecosystem is different, so this lives in its own backend class
(``SiftMemoryBackend``) behind the same trust boundary.

Two subprocess calls per primitive invocation:

  1. ``vol -s <symbols> -f <image> windows.info`` — capture time + OS build.
  2. ``vol -s <symbols> -f <image> windows.pslist`` — the process rows.

windows.info is best-effort: if it fails entirely we still attempt pslist and
return ``capture_time_utc=None``/``os_build=None``. pslist is tolerant of a
mid-stream Volatility crash — if some rows were emitted before a non-zero exit
we log a warning and return what parsed; only a hard failure with **no** rows
raises ``BackendError``.

Volatility-symbol-cache lifecycle: Volatility downloads kernel symbol tables
(PDB → JSON) to ``~/.volatility3/symbols/`` on first contact with a given
kernel build. That first run is slow (network + parse), hence the 600 s pslist
timeout; subsequent runs against the same build hit the cache and are fast. The
symbol directory is configurable via ``OJURI_VOLATILITY_SYMBOLS``.
"""

from __future__ import annotations

import asyncio
import logging
import os
import shutil
import time
from datetime import datetime, timezone
from pathlib import Path

from ojuri.mcp_server.backends.base import BackendError, MemoryBackend

logger = logging.getLogger("ojuri.backends.sift.memory_pslist")

# windows.info downloads symbols on a cold build too, but pslist walks every
# EPROCESS so it carries the longer ceiling.
INFO_TIMEOUT_SECONDS = 300
PSLIST_TIMEOUT_SECONDS = 600

# Preferred vol location on SIFT; falls back to PATH lookup.
_PREFERRED_VOL = "/usr/local/bin/vol"
_DEFAULT_SYMBOLS = str(Path.home() / ".volatility3" / "symbols")

# Tokens Volatility uses for "no value" in a column.
_NULL_TOKENS = {"-", "n/a", ""}


def _find_vol_binary() -> str:
    """Locate the Volatility 3 ``vol`` binary.

    Prefers /usr/local/bin/vol (the SIFT install), else the first ``vol`` on
    PATH. Raises BackendError if neither is present.
    """
    if os.path.isfile(_PREFERRED_VOL) and os.access(_PREFERRED_VOL, os.X_OK):
        return _PREFERRED_VOL
    found = shutil.which("vol")
    if found:
        return found
    raise BackendError(
        "Volatility 3 'vol' binary not found at /usr/local/bin/vol or on PATH. "
        "Install Volatility 3 to use get_memory_pslist."
    )


def _symbols_dir() -> str:
    """Symbol cache directory: OJURI_VOLATILITY_SYMBOLS override, else default."""
    return os.environ.get("OJURI_VOLATILITY_SYMBOLS", _DEFAULT_SYMBOLS)


def _int_or_none(token: str | None) -> int | None:
    """Parse an int column, mapping Volatility '-'/'N/A'/'' to None."""
    if token is None:
        return None
    t = token.strip()
    if t.lower() in _NULL_TOKENS:
        return None
    try:
        return int(t)
    except ValueError:
        return None


def _vol_ts_to_iso(token: str | None) -> str | None:
    """Convert a Volatility timestamp to ISO-8601 UTC.

    Input looks like '2020-11-11 08:13:00.000000 UTC' (microseconds optional).
    'N/A'/'-'/'' (e.g. ExitTime of a still-running process) map to None.
    """
    if token is None:
        return None
    t = token.strip()
    if t.lower() in _NULL_TOKENS:
        return None
    # Drop the trailing ' UTC' / 'UTC' marker if present.
    if t.upper().endswith("UTC"):
        t = t[: -3].strip()
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S"):
        try:
            dt = datetime.strptime(t, fmt).replace(tzinfo=timezone.utc)
            return dt.isoformat()
        except ValueError:
            continue
    return None


def _parse_windows_info(raw: str) -> tuple[str | None, str | None]:
    """Parse ``windows.info`` output into (capture_time_utc, os_build).

    The plugin prints a tab-separated 'Variable\\tValue' table. We pull
    SystemTime for the capture time and assemble the build string from
    NtMajorVersion / NtMinorVersion plus the build component of 'Major/Minor'
    (e.g. '15.19041' -> build '19041', giving '10.0.19041').

    Any field that is absent yields None for the value(s) it feeds; a totally
    unparseable blob yields (None, None).
    """
    fields: dict[str, str] = {}
    for line in raw.splitlines():
        if "\t" not in line:
            continue
        key, _, value = line.partition("\t")
        key = key.strip()
        value = value.strip()
        if key and key != "Variable":
            fields[key] = value

    capture_time = _vol_ts_to_iso(fields.get("SystemTime")) or _normalise_info_time(
        fields.get("SystemTime")
    )

    os_build: str | None = None
    nt_major = fields.get("NtMajorVersion")
    nt_minor = fields.get("NtMinorVersion")
    major_minor = fields.get("Major/Minor", "")
    build = major_minor.split(".")[-1].strip() if major_minor else ""
    if nt_major and nt_minor and build:
        os_build = f"{nt_major}.{nt_minor}.{build}"

    return capture_time, os_build


def _normalise_info_time(token: str | None) -> str | None:
    """SystemTime in windows.info is '2020-11-16 02:32:38+00:00' (offset, no
    'UTC' suffix), unlike pslist timestamps. Parse that form to ISO-8601."""
    if not token:
        return None
    t = token.strip()
    try:
        return datetime.fromisoformat(t).isoformat()
    except ValueError:
        return None


def _parse_pslist(raw: str):
    """Parse ``windows.pslist`` TSV output into a list of Process records.

    Columns (Volatility 3): PID, PPID, ImageFileName, Offset(V), Threads,
    Handles, SessionId, Wow64, CreateTime, ExitTime, [File output]. The header
    line and any line that does not parse cleanly are skipped — a malformed row
    never aborts the parse.
    """
    from ojuri.mcp_server.primitives.memory_pslist import Process

    processes: list[Process] = []
    for line in raw.splitlines():
        if not line.strip():
            continue
        # Skip the column header.
        if line.startswith("PID\t") or (
            line.split("\t")[0].strip() == "PID" and "ImageFileName" in line
        ):
            continue
        cols = line.split("\t")
        if len(cols) < 10:
            continue
        try:
            pid = int(cols[0].strip())
            ppid = int(cols[1].strip())
        except ValueError:
            # Not a real data row (e.g. progress noise) — skip tolerantly.
            continue
        try:
            processes.append(Process(
                pid=pid,
                ppid=ppid,
                image_file_name=cols[2].strip(),
                thread_count=_int_or_none(cols[4]),
                handle_count=_int_or_none(cols[5]),
                session_id=_int_or_none(cols[6]),
                wow64=cols[7].strip().lower() == "true",
                create_time_utc=_vol_ts_to_iso(cols[8]),
                exit_time_utc=_vol_ts_to_iso(cols[9]),
            ))
        except (ValueError, IndexError) as e:
            logger.warning("skipping malformed pslist row %r: %s", line, e)
            continue
    return processes


class SiftMemoryBackend(MemoryBackend):
    """Volatility-3 subprocess backend (Strategy A, Volatility tool family)."""

    def __init__(self) -> None:
        self.vol_path = _find_vol_binary()
        self.symbols_dir = _symbols_dir()
        logger.info(
            "SiftMemoryBackend initialized. vol=%s symbols=%s",
            self.vol_path, self.symbols_dir,
        )

    async def get_memory_pslist(self, memory_image_path: str):
        from ojuri.mcp_server.primitives.memory_pslist import GetMemoryPslistOutput

        image = Path(memory_image_path)
        if not image.is_file():
            raise FileNotFoundError(f"memory image not found: {memory_image_path}")

        # 1) windows.info — best-effort; never aborts the primitive.
        capture_time_utc: str | None = None
        os_build: str | None = None
        try:
            rc, info_out, info_err = await self._run_vol(
                "windows.info", str(image), INFO_TIMEOUT_SECONDS
            )
            if rc != 0:
                logger.warning(
                    "windows.info exit=%d; continuing without capture metadata. stderr=%s",
                    rc, info_err[:300],
                )
            capture_time_utc, os_build = _parse_windows_info(info_out)
        except BackendError as e:
            logger.warning("windows.info failed entirely (%s); pslist will still run", e)

        # 2) windows.pslist — the substantive result.
        rc, ps_out, ps_err = await self._run_vol(
            "windows.pslist", str(image), PSLIST_TIMEOUT_SECONDS
        )
        processes = _parse_pslist(ps_out)
        if rc != 0:
            if not processes:
                raise BackendError(
                    f"windows.pslist failed (exit={rc}) with no parseable output. "
                    f"stderr={ps_err[:500]}"
                )
            logger.warning(
                "windows.pslist exit=%d but %d rows parsed before failure; "
                "returning partial result. stderr=%s",
                rc, len(processes), ps_err[:300],
            )

        processes.sort(key=lambda p: p.pid)

        return GetMemoryPslistOutput(
            memory_image_path=str(image),
            total_processes=len(processes),
            processes=processes,
            capture_time_utc=capture_time_utc,
            os_build=os_build,
        )

    async def _run_vol(
        self, plugin: str, image_path: str, timeout: int
    ) -> tuple[int, str, str]:
        """Invoke ``vol -s <symbols> -f <image> <plugin>``.

        Returns (returncode, stdout_text, stderr_text). Raises BackendError only
        if the process cannot be spawned or times out — a non-zero exit is
        returned to the caller, which decides tolerance per plugin.
        """
        cmd = [
            self.vol_path,
            "-s", self.symbols_dir,
            "-f", image_path,
            plugin,
        ]
        start = time.monotonic()
        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env={"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": str(Path.home())},
            )
            try:
                stdout, stderr = await asyncio.wait_for(
                    proc.communicate(), timeout=timeout
                )
            except asyncio.TimeoutError:
                proc.kill()
                await proc.wait()
                raise BackendError(
                    f"vol timed out after {timeout}s: plugin={plugin} image={image_path}"
                )
            duration_ms = int((time.monotonic() - start) * 1000)
            logger.info(
                "vol invocation plugin=%s image=%s duration_ms=%d exit_code=%d",
                plugin, image_path, duration_ms, proc.returncode,
            )
            return (
                proc.returncode if proc.returncode is not None else -1,
                stdout.decode("utf-8", errors="replace"),
                stderr.decode("utf-8", errors="replace"),
            )
        except FileNotFoundError as e:
            raise BackendError(f"vol binary not found: {e}") from e
