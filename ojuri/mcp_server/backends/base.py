"""Abstract backend interface for Ojuri.

Concrete backends (SIFT, memory, cloud) implement this interface. The MCP server's
primitives are backend-agnostic; they call into whichever backend is registered at
startup via the factory function in this module.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    # Import only for type hints; avoid runtime cycle with primitives module.
    from ojuri.mcp_server.primitives.registry_autostarts import AutostartEntry
    from ojuri.mcp_server.primitives.user_autostarts import UserAutostartEntry
    from ojuri.mcp_server.primitives.userassist import UserassistEntry
    from ojuri.mcp_server.primitives.prefetch_entries import (
        PrefetchEntry,
        SkippedPrefetch,
    )
    from ojuri.mcp_server.primitives.mft_timeline import MftEntry
    from ojuri.mcp_server.primitives.list_evidence_artefacts import (
        DiscoveredEvidence,
    )
    from ojuri.mcp_server.primitives.scheduled_tasks import (
        ScheduledTask,
        SkippedTask,
    )
    from ojuri.mcp_server.primitives.browser_artifacts import (
        GetBrowserArtefactsOutput,
    )
    from ojuri.mcp_server.primitives.memory_pslist import (
        GetMemoryPslistOutput,
        Process,
    )


class RegistryBackend(ABC):
    """Abstract registry-query interface. Every backend that supports registry
    queries (SIFT, memory image analysis, cloud audit logs adapted to registry-like
    shape) must implement these methods."""

    @abstractmethod
    async def get_registry_autostarts(
        self, software_hive_path: Path, system_hive_path: Path | None = None
    ) -> list["AutostartEntry"]:
        """Return all autostart entries from the given hive(s).

        Args:
            software_hive_path: path to the SOFTWARE hive (required; contains
                Run/RunOnceEx keys).
            system_hive_path: optional path to the SYSTEM hive (contains service
                auto-start config). If None, service autostarts are not included
                in the result.

        Returns:
            list of AutostartEntry, sorted by (mechanism, name) for determinism.

        Raises:
            FileNotFoundError if a required hive path does not exist.
            BackendError if the backend's tool invocation fails irrecoverably.
        """
        raise NotImplementedError

    @abstractmethod
    async def get_user_autostarts(
        self, ntuser_hive_path: Path
    ) -> list["UserAutostartEntry"]:
        """Return per-user (HKCU) autostart entries from a single NTUSER.DAT hive.

        Args:
            ntuser_hive_path: path to one user's NTUSER.DAT (contains the
                HKCU Run/RunOnce/RunOnceEx keys). The path comes from
                list_evidence_artefacts discovery; call once per user.

        Returns:
            list of UserAutostartEntry, sorted by (mechanism, name) for
            determinism. An empty list is a valid result (no per-user
            persistence configured) and is itself a finding.

        Raises:
            FileNotFoundError if ntuser_hive_path does not exist.
            BackendError if the backend's tool invocation fails irrecoverably.
        """
        raise NotImplementedError

    @abstractmethod
    async def get_userassist(
        self, ntuser_hive_path: Path
    ) -> list["UserassistEntry"]:
        """Return per-user (HKCU) UserAssist execution records from a single
        NTUSER.DAT hive.

        Args:
            ntuser_hive_path: path to one user's NTUSER.DAT (contains the
                HKCU UserAssist key recording programs the user launched via
                Explorer). The path comes from list_evidence_artefacts
                discovery; call once per user.

        Returns:
            list of UserassistEntry, sorted by (program_name, last_executed_utc)
            for determinism. An empty list is a valid result (UserAssist absent
            or disabled) and is itself a finding.

        Raises:
            FileNotFoundError if ntuser_hive_path does not exist.
            BackendError if the backend's tool invocation fails irrecoverably.
        """
        raise NotImplementedError


class BackendError(Exception):
    """Raised when a backend operation fails irrecoverably (tool missing, subprocess
    error, output unparseable). Distinct from validation errors which are raised by
    the primitive layer before the backend is even called."""


# Factory function — primitives import this and call it to get the active backend.
# Tests monkeypatch this function to inject mock backends.

_active_backend: RegistryBackend | None = None


def set_backend(backend: RegistryBackend) -> None:
    """Register a backend as the active one. Called at MCP server startup."""
    global _active_backend
    _active_backend = backend


def get_registry_backend() -> RegistryBackend:
    """Return the currently registered registry backend. Raises if none is set."""
    if _active_backend is None:
        raise BackendError(
            "No backend registered. Call set_backend() at server startup."
        )
    return _active_backend


# ---- Prefetch backend -----------------------------------------------------


class PrefetchBackend(ABC):
    """Abstract prefetch-query interface. Implementations parse Windows Prefetch
    (.pf) files and return typed PrefetchEntry records."""

    @abstractmethod
    async def get_prefetch_entries(
        self, prefetch_path: Path
    ) -> tuple[list["PrefetchEntry"], list["SkippedPrefetch"]]:
        """Parse Prefetch files at prefetch_path.

        Args:
            prefetch_path: either a single .pf file OR a directory of .pf files.

        Returns:
            (entries, skipped). entries is a list of PrefetchEntry sorted by
            (executable_name, last_run_time desc). skipped is one SkippedPrefetch
            per .pf file that failed to parse — a single bad file never aborts
            the sweep.

        Raises:
            FileNotFoundError if prefetch_path does not exist.
        """
        raise NotImplementedError


_active_prefetch_backend: PrefetchBackend | None = None


def set_prefetch_backend(backend: PrefetchBackend) -> None:
    global _active_prefetch_backend
    _active_prefetch_backend = backend


def get_prefetch_backend() -> PrefetchBackend:
    if _active_prefetch_backend is None:
        raise BackendError(
            "No prefetch backend registered. Call set_prefetch_backend() at server startup."
        )
    return _active_prefetch_backend


# ---- MFT backend ----------------------------------------------------------


class MftBackend(ABC):
    """Abstract MFT-query interface."""

    @abstractmethod
    async def get_mft_timeline(
        self,
        mft_path: Path,
        start_time: str | None,
        end_time: str | None,
        max_entries: int,
    ) -> list["MftEntry"]:
        """Parse an $MFT file and return entries within an optional time window.

        Args:
            mft_path: Path to the $MFT file.
            start_time: ISO-8601 UTC lower bound (inclusive). None = no lower bound.
            end_time: ISO-8601 UTC upper bound (inclusive). None = no upper bound.
            max_entries: Maximum entries to return (cap 10000).

        Returns:
            list of MftEntry, sorted by last_modified descending.

        Raises:
            FileNotFoundError if mft_path doesn't exist.
            BackendError on parse failure.
        """
        raise NotImplementedError


_active_mft_backend: MftBackend | None = None


def set_mft_backend(backend: MftBackend) -> None:
    global _active_mft_backend
    _active_mft_backend = backend


def get_mft_backend() -> MftBackend:
    if _active_mft_backend is None:
        raise BackendError("No MFT backend registered. Call set_mft_backend() at server startup.")
    return _active_mft_backend


# ---- Evidence-discovery backend ------------------------------------------


class EvidenceDiscoveryBackend(ABC):
    """Abstract evidence-discovery interface. Implementations perform a
    read-only filesystem walk of a mounted evidence root and return the
    canonical forensic artefact locations. No subprocess."""

    @abstractmethod
    async def list_evidence_artefacts(
        self, evidence_root: Path
    ) -> "DiscoveredEvidence":
        """Walk evidence_root and return categorized artefact paths.

        Args:
            evidence_root: absolute path to a mounted evidence volume root.

        Returns:
            DiscoveredEvidence with user profiles, system hives, prefetch
            directories, MFT files, and summary counts.

        Raises:
            FileNotFoundError if evidence_root does not exist.
            NotADirectoryError if evidence_root is not a directory.
        """
        raise NotImplementedError


_active_evidence_backend: EvidenceDiscoveryBackend | None = None


def set_evidence_backend(backend: EvidenceDiscoveryBackend) -> None:
    global _active_evidence_backend
    _active_evidence_backend = backend


def get_evidence_backend() -> EvidenceDiscoveryBackend:
    if _active_evidence_backend is None:
        raise BackendError(
            "No evidence-discovery backend registered. "
            "Call set_evidence_backend() at server startup."
        )
    return _active_evidence_backend


# ---- Scheduled-tasks backend ---------------------------------------------


class ScheduledTasksBackend(ABC):
    """Abstract scheduled-task interface. Implementations parse on-disk
    Windows Scheduled Task XML files and return typed ScheduledTask records.
    No subprocess (stdlib XML parse)."""

    @abstractmethod
    async def get_scheduled_tasks(
        self, directory_path: Path
    ) -> tuple[list["ScheduledTask"], list["SkippedTask"]]:
        """Walk a Tasks directory and parse each task XML.

        Args:
            directory_path: absolute path to the Windows/System32/Tasks
                directory (or a subtree of it). Task files have no extension
                and may be nested in subfolders.

        Returns:
            (tasks, skipped). tasks is a list of ScheduledTask sorted by
            task_name. skipped is one SkippedTask per file that failed to
            parse — a single malformed file never aborts the sweep.

        Raises:
            FileNotFoundError if directory_path does not exist.
            NotADirectoryError if directory_path is not a directory.
        """
        raise NotImplementedError


_active_scheduled_tasks_backend: ScheduledTasksBackend | None = None


def set_scheduled_tasks_backend(backend: ScheduledTasksBackend) -> None:
    global _active_scheduled_tasks_backend
    _active_scheduled_tasks_backend = backend


def get_scheduled_tasks_backend() -> ScheduledTasksBackend:
    if _active_scheduled_tasks_backend is None:
        raise BackendError(
            "No scheduled-tasks backend registered. "
            "Call set_scheduled_tasks_backend() at server startup."
        )
    return _active_scheduled_tasks_backend


# ---- Browser-artefacts backend -------------------------------------------


class BrowserBackend(ABC):
    """Abstract Chrome/Edge artefact interface. Implementations read the
    on-disk Chromium ``History`` SQLite database and return typed visit and
    download records. Pure-Python stdlib ``sqlite3`` — no subprocess."""

    @abstractmethod
    async def get_browser_artifacts(
        self, profile_path: Path
    ) -> "GetBrowserArtefactsOutput":
        """Parse the History database in one Chrome/Edge profile.

        Args:
            profile_path: absolute path to a Chrome/Edge profile 'Default'
                folder, from list_evidence_artefacts discovery. The browser
                (chrome/edge) and owning user are derived from the path.

        Returns:
            GetBrowserArtefactsOutput with visits (top 500 by last-visit),
            downloads, and a skipped list. A database that is locked or
            corrupted is recorded in skipped — it never aborts the result.

        Raises:
            FileNotFoundError if profile_path does not exist.
            NotADirectoryError if profile_path is not a directory.
        """
        raise NotImplementedError


_active_browser_backend: BrowserBackend | None = None


def set_browser_backend(backend: BrowserBackend) -> None:
    global _active_browser_backend
    _active_browser_backend = backend


def get_browser_backend() -> BrowserBackend:
    if _active_browser_backend is None:
        raise BackendError(
            "No browser backend registered. "
            "Call set_browser_backend() at server startup."
        )
    return _active_browser_backend


# ---- Memory backend -------------------------------------------------------


class MemoryBackend(ABC):
    """Abstract memory-image interface. Implementations parse a Windows memory
    image (via Volatility 3) and return typed process records. Subprocess to
    the ``vol`` binary (Strategy A — reused, distinct tool family)."""

    @abstractmethod
    async def get_memory_pslist(
        self, memory_image_path: str
    ) -> "GetMemoryPslistOutput":
        """Return the running process list from a Windows memory image.

        Args:
            memory_image_path: absolute path to a memory image (.raw/.mem/.dmp).
                Not restricted to the /evidence/ mount — memory images live
                outside it (e.g. /cases/<id>/<name>-Memory/<name>.raw).

        Returns:
            GetMemoryPslistOutput with one Process per windows.pslist row plus
            capture_time_utc and os_build from windows.info. An empty process
            list is a valid (if unusual) result.

        Raises:
            FileNotFoundError if memory_image_path does not exist.
            BackendError if the vol binary is missing or pslist fails outright.
        """
        raise NotImplementedError


_active_memory_backend: MemoryBackend | None = None


def set_memory_backend(backend: MemoryBackend) -> None:
    global _active_memory_backend
    _active_memory_backend = backend


def get_memory_backend() -> MemoryBackend:
    if _active_memory_backend is None:
        raise BackendError(
            "No memory backend registered. "
            "Call set_memory_backend() at server startup."
        )
    return _active_memory_backend
