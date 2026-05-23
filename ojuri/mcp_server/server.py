"""Ojuri MCP Server entry point.

This server exposes typed forensic primitives over the MCP stdio transport.
For Week 1: hello_world. Week 2: get_registry_autostarts and more.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from mcp.server import Server
from mcp.server.stdio import stdio_server
from mcp import types

from ojuri.mcp_server.audit import init_audit_logger, get_audit_logger
from ojuri.mcp_server.backends.base import (
    set_backend,
    set_prefetch_backend,
    set_mft_backend,
    set_evidence_backend,
    set_scheduled_tasks_backend,
    set_browser_backend,
    set_memory_backend,
)
from ojuri.mcp_server.backends.sift.registry import SiftRegistryBackend
from ojuri.mcp_server.backends.sift.prefetch import SiftPrefetchBackend
from ojuri.mcp_server.backends.sift.mft import SiftMftBackend
from ojuri.mcp_server.backends.sift.evidence import SiftEvidenceDiscoveryBackend
from ojuri.mcp_server.backends.sift.scheduled_tasks import SiftScheduledTasksBackend
from ojuri.mcp_server.backends.sift.browser_artifacts import SiftBrowserBackend
from ojuri.mcp_server.backends.sift.memory_pslist import SiftMemoryBackend
from ojuri.mcp_server.primitives.hello_world import (
    HelloWorldInput,
    hello_world,
)
from ojuri.mcp_server.primitives.registry_autostarts import (
    GetRegistryAutostartsInput,
    get_registry_autostarts,
)
from ojuri.mcp_server.primitives.user_autostarts import (
    GetUserAutostartsInput,
    get_user_autostarts,
)
from ojuri.mcp_server.primitives.userassist import (
    GetUserassistInput,
    get_userassist,
)
from ojuri.mcp_server.primitives.prefetch_entries import (
    GetPrefetchEntriesInput,
    get_prefetch_entries,
)
from ojuri.mcp_server.primitives.mft_timeline import (
    GetMftTimelineInput,
    get_mft_timeline,
)
from ojuri.mcp_server.primitives.list_evidence_artefacts import (
    GetEvidenceArtefactsInput,
    list_evidence_artefacts,
)
from ojuri.mcp_server.primitives.scheduled_tasks import (
    GetScheduledTasksInput,
    get_scheduled_tasks,
)
from ojuri.mcp_server.primitives.browser_artifacts import (
    GetBrowserArtefactsInput,
    get_browser_artifacts,
)
from ojuri.mcp_server.primitives.memory_pslist import (
    GetMemoryPslistInput,
    get_memory_pslist,
)

logger = logging.getLogger("ojuri.mcp_server")
logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(name)s] %(message)s")

SERVER_NAME = "ojuri"
SERVER_VERSION = "0.1.0"

app = Server(SERVER_NAME)


@app.list_tools()
async def list_tools() -> list[types.Tool]:
    """Declare which primitives this server exposes."""
    return [
        types.Tool(
            name="get_hello_world",
            description=(
                "Returns a typed greeting. Stand-in for real forensic primitives; "
                "used to verify the MCP server is reachable and functioning."
            ),
            inputSchema=HelloWorldInput.model_json_schema(),
        ),
        types.Tool(
            name="get_registry_autostarts",
            description=(
                "Returns all autostart entries from the Windows registry, covering Run keys, "
                "RunOnceEx, and Service DLL autostarts. Used to detect malware persistence. "
                "Requires the path to a SOFTWARE hive; optionally a SYSTEM hive for service autostarts. "
                "Returns one record per autostart entry with the program path, mechanism type, "
                "hive source, and the LastWrite time of the registry key."
            ),
            inputSchema=GetRegistryAutostartsInput.model_json_schema(),
        ),
        types.Tool(
            name="get_user_autostarts",
            description=(
                "Parses per-user (HKCU) login persistence from an NTUSER.DAT hive "
                "(Run/RunOnce/RunOnceEx keys). The user's NTUSER.DAT path comes from "
                "list_evidence_artefacts. Call this primitive once per user when "
                "investigating user-account-scoped persistence."
            ),
            inputSchema=GetUserAutostartsInput.model_json_schema(),
        ),
        types.Tool(
            name="get_userassist",
            description=(
                "Returns HKCU UserAssist entries — programs the user actually executed via "
                "Explorer (Start menu, double-click), with run counts and last execution times. "
                "Per-user evidence of execution. Complements get_user_autostarts (configured "
                "persistence). Input is a single user's NTUSER.DAT path from "
                "list_evidence_artefacts; call once per user. An empty result (UserAssist absent "
                "or disabled) is itself a finding."
            ),
            inputSchema=GetUserassistInput.model_json_schema(),
        ),
        types.Tool(
            name="get_scheduled_tasks",
            description=(
                "Enumerates Windows Scheduled Tasks from the on-disk task XML files "
                "under Windows\\\\System32\\\\Tasks. Scheduled tasks are a PRIMARY attacker "
                "persistence vector and are frequently MORE stealthy than Run keys — a task "
                "can fire on logon/boot/idle/schedule and run an arbitrary command as SYSTEM. "
                "Returns one record per task: full task name, exec command(s), trigger types "
                "(Logon/Boot/Schedule/Idle/...), the run-as principal and run level, the "
                "registration/last-modified date, author, and description. Input is the Tasks "
                "directory path from list_evidence_artefacts. Malformed task XML is recorded in "
                "`skipped` rather than aborting. Pure-Python (stdlib XML); no subprocess."
            ),
            inputSchema=GetScheduledTasksInput.model_json_schema(),
        ),
        types.Tool(
            name="get_browser_artifacts",
            description=(
                "Parses Chrome/Edge browser artefacts from a profile's on-disk "
                "History SQLite database: visited URLs (with titles, visit counts, "
                "and last-visit times) and downloads (saved file path, originating "
                "source URL, byte counts, start/end times, completion state). "
                "PRIMARY evidence for IP-theft and data-exfiltration cases — where "
                "the user browsed, which cloud/webmail accounts they reached, and "
                "what files they pulled to disk. Input is a profile 'Default' folder "
                "path from list_evidence_artefacts (browser_profiles[].profile_path); "
                "the browser (chrome/edge) and owning user are detected from the path. "
                "Visits are capped at the 500 most recent; all downloads are returned. "
                "Timestamps are converted from the Chrome WebKit epoch to ISO-8601 UTC. "
                "A locked or corrupted database is recorded in `skipped` rather than "
                "aborting. Pure-Python (stdlib sqlite3); no subprocess."
            ),
            inputSchema=GetBrowserArtefactsInput.model_json_schema(),
        ),
        types.Tool(
            name="get_memory_pslist",
            description=(
                "Returns the running process list from a Windows memory image "
                "via Volatility 3. Provides runtime evidence to correlate with "
                "disk-persistence findings: a process running in memory but not "
                "configured on disk may indicate a non-standard persistence "
                "vector or a transient payload. Input is the memory image path "
                "(e.g. .raw, .mem, .dmp). Volatility's first run for an image "
                "downloads symbol tables to ~/.volatility3/symbols/ -- slow "
                "once, fast after."
            ),
            inputSchema=GetMemoryPslistInput.model_json_schema(),
        ),
        types.Tool(
            name="get_prefetch_entries",
            description=(
                "Returns Windows Prefetch entries showing what programs ran on the system, "
                "when, how often, and what files they touched. Input is either a path to a "
                "single .pf file or a directory containing .pf files (typically C:\\\\Windows\\\\Prefetch). "
                "Each entry includes the executable name, run count, up to 8 execution timestamps, "
                "the volume the executable ran from, and the list of files the prefetcher recorded."
            ),
            inputSchema=GetPrefetchEntriesInput.model_json_schema(),
        ),
        types.Tool(
            name="get_mft_timeline",
            description=(
                "Returns NTFS filesystem timeline entries from a parsed $MFT file. "
                "Each entry includes file/directory name, parent path, size, all "
                "MAC(b) timestamps from Standard Information, and ADS flags. "
                "Use optional start_time and end_time (ISO-8601 UTC) to narrow to a "
                "window of interest. Results sorted by LastModified descending; "
                "max_entries caps result count (default 1000, max 10000)."
            ),
            inputSchema=GetMftTimelineInput.model_json_schema(),
        ),
        types.Tool(
            name="list_evidence_artefacts",
            description=(
                "Walks an evidence mount root and returns the canonical forensic "
                "artifact locations: user profiles with their NTUSER.DAT and "
                "UsrClass.dat hives, system hives (SOFTWARE, SYSTEM, etc.) under "
                "Windows/System32/config/, Prefetch directory, and the $MFT file. "
                "This is the discovery primitive — the agent MUST call this first "
                "on any new case before invoking other registry/MFT/prefetch primitives, "
                "which require paths from this output. Read-only; no subprocess."
            ),
            inputSchema=GetEvidenceArtefactsInput.model_json_schema(),
        ),
    ]


@app.call_tool()
async def call_tool(name: str, arguments: dict[str, Any]) -> list[types.TextContent]:
    """Dispatch a tool call to the appropriate primitive."""
    logger.info("tool call: %s arguments=%s", name, arguments)

    if name == "get_hello_world":
        payload = HelloWorldInput(**arguments)
        result = await hello_world(payload)
        get_audit_logger().record(
            tool_name="get_hello_world",
            input_payload=payload.model_dump(),
            output_payload=result.model_dump(),
        )
        return [types.TextContent(type="text", text=result.model_dump_json(indent=2))]

    if name == "get_registry_autostarts":
        payload = GetRegistryAutostartsInput(**arguments)
        result = await get_registry_autostarts(payload)
        get_audit_logger().record(
            tool_name="get_registry_autostarts",
            input_payload=payload.model_dump(),
            output_payload=result.model_dump(),
        )
        return [types.TextContent(type="text", text=result.model_dump_json(indent=2))]

    if name == "get_user_autostarts":
        payload = GetUserAutostartsInput(**arguments)
        result = await get_user_autostarts(payload)
        get_audit_logger().record(
            tool_name="get_user_autostarts",
            input_payload=payload.model_dump(),
            output_payload=result.model_dump(),
        )
        return [types.TextContent(type="text", text=result.model_dump_json(indent=2))]

    if name == "get_userassist":
        payload = GetUserassistInput(**arguments)
        result = await get_userassist(payload)
        get_audit_logger().record(
            tool_name="get_userassist",
            input_payload=payload.model_dump(),
            output_payload=result.model_dump(),
        )
        return [types.TextContent(type="text", text=result.model_dump_json(indent=2))]

    if name == "get_scheduled_tasks":
        payload = GetScheduledTasksInput(**arguments)
        result = await get_scheduled_tasks(payload)
        get_audit_logger().record(
            tool_name="get_scheduled_tasks",
            input_payload=payload.model_dump(),
            output_payload=result.model_dump(),
        )
        return [types.TextContent(type="text", text=result.model_dump_json(indent=2))]

    if name == "get_browser_artifacts":
        payload = GetBrowserArtefactsInput(**arguments)
        result = await get_browser_artifacts(payload)
        get_audit_logger().record(
            tool_name="get_browser_artifacts",
            input_payload=payload.model_dump(),
            output_payload=result.model_dump(),
        )
        return [types.TextContent(type="text", text=result.model_dump_json(indent=2))]

    if name == "get_memory_pslist":
        payload = GetMemoryPslistInput(**arguments)
        result = await get_memory_pslist(payload)
        get_audit_logger().record(
            tool_name="get_memory_pslist",
            input_payload=payload.model_dump(),
            output_payload=result.model_dump(),
        )
        return [types.TextContent(type="text", text=result.model_dump_json(indent=2))]

    if name == "get_prefetch_entries":
        payload = GetPrefetchEntriesInput(**arguments)
        result = await get_prefetch_entries(payload)
        get_audit_logger().record(
            tool_name="get_prefetch_entries",
            input_payload=payload.model_dump(),
            output_payload=result.model_dump(),
        )
        return [types.TextContent(type="text", text=result.model_dump_json(indent=2))]

    if name == "get_mft_timeline":
        payload = GetMftTimelineInput(**arguments)
        result = await get_mft_timeline(payload)
        get_audit_logger().record(
            tool_name="get_mft_timeline",
            input_payload=payload.model_dump(),
            output_payload=result.model_dump(),
        )
        return [types.TextContent(type="text", text=result.model_dump_json(indent=2))]

    if name == "list_evidence_artefacts":
        payload = GetEvidenceArtefactsInput(**arguments)
        result = await list_evidence_artefacts(payload)
        get_audit_logger().record(
            tool_name="list_evidence_artefacts",
            input_payload=payload.model_dump(),
            output_payload=result.model_dump(),
        )
        return [types.TextContent(type="text", text=result.model_dump_json(indent=2))]

    raise ValueError(f"Unknown tool: {name}")


async def main() -> None:
    """Run the server over stdio transport. Initialize backends before serving."""
    logger.info("Starting Ojuri MCP server %s v%s", SERVER_NAME, SERVER_VERSION)
    # Initialize the SIFT backend and register it as the active one.
    set_backend(SiftRegistryBackend())
    logger.info("SIFT backend registered.")
    set_prefetch_backend(SiftPrefetchBackend())
    logger.info("SIFT prefetch backend registered.")
    set_mft_backend(SiftMftBackend())
    logger.info("SIFT MFT backend registered.")
    set_evidence_backend(SiftEvidenceDiscoveryBackend())
    logger.info("SIFT evidence discovery backend registered.")
    set_scheduled_tasks_backend(SiftScheduledTasksBackend())
    logger.info("SIFT scheduled-tasks backend registered.")
    set_browser_backend(SiftBrowserBackend())
    logger.info("SIFT browser-artefacts backend registered.")
    set_memory_backend(SiftMemoryBackend())
    logger.info("SIFT memory backend registered.")
    init_audit_logger()
    logger.info("Audit logger initialised.")
    async with stdio_server() as (read_stream, write_stream):
        await app.run(
            read_stream,
            write_stream,
            app.create_initialization_options(),
        )


if __name__ == "__main__":
    asyncio.run(main())
