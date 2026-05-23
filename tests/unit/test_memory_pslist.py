"""Unit tests for get_memory_pslist: input validation, schema constraints, and
the Volatility-output parsers (windows.pslist + windows.info).

No subprocess and no real memory image required. The parsers are exercised on
synthetic Volatility 3 TSV output. The input validator mirrors the other
path-input primitives but — crucially — is NOT restricted to /evidence/, since
memory images live outside the evidence mount (e.g. /cases/<id>/Memory/).
"""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from ojuri.mcp_server.backends.sift.memory_pslist import (
    _int_or_none,
    _parse_pslist,
    _parse_windows_info,
    _vol_ts_to_iso,
)
from ojuri.mcp_server.primitives.memory_pslist import (
    GetMemoryPslistInput,
    GetMemoryPslistOutput,
    Process,
)

# A typical pslist header + a few rows covering the column shapes we must handle:
# 'N/A' SessionId (System), '-' Handles, a Wow64=True row, and an exited process.
_PSLIST = (
    "PID\tPPID\tImageFileName\tOffset(V)\tThreads\tHandles\tSessionId\tWow64\t"
    "CreateTime\tExitTime\tFile output\n"
    "\n"
    "4\t0\tSystem\t0xb78cf30b30c0\t197\t-\tN/A\tFalse\t"
    "2020-11-11 08:13:00.000000 UTC\tN/A\tDisabled\n"
    "664\t528\tcsrss.exe\t0xb78cfa03b180\t10\t-\t0\tFalse\t"
    "2020-11-11 08:13:13.000000 UTC\tN/A\tDisabled\n"
    "5000\t800\tiCloudDrive.exe\t0xb78cffff0000\t12\t450\t1\tTrue\t"
    "2020-11-15 00:00:00.000000 UTC\tN/A\tDisabled\n"
    "3624\t800\tchrome.exe\t0xb78cfeee0000\t0\t-\t1\tFalse\t"
    "2020-11-14 04:30:00.000000 UTC\t2020-11-14 04:47:51.000000 UTC\tDisabled\n"
)

_WINDOWS_INFO = (
    "Volatility 3 Framework 2.27.0\n"
    "\n"
    "Variable\tValue\n"
    "\n"
    "Kernel Base\t0xf8025d600000\n"
    "Is64Bit\tTrue\n"
    "Major/Minor\t15.19041\n"
    "SystemTime\t2020-11-16 02:32:38+00:00\n"
    "NtMajorVersion\t10\n"
    "NtMinorVersion\t0\n"
)


# ---- Input validation (memory path NOT restricted to /evidence/) ----------


def test_cases_path_accepted() -> None:
    # The whole point: a /cases/ memory image is valid input.
    p = "/cases/rocba/Rocba-Memory/Rocba-Memory.raw"
    assert GetMemoryPslistInput(memory_image_path=p).memory_image_path == p


def test_shell_metachar_rejected() -> None:
    with pytest.raises(ValidationError):
        GetMemoryPslistInput(memory_image_path="/cases/x; rm -rf //mem.raw")


def test_command_substitution_rejected() -> None:
    with pytest.raises(ValidationError):
        GetMemoryPslistInput(memory_image_path="/cases/$(whoami)/mem.raw")


def test_path_traversal_rejected() -> None:
    with pytest.raises(ValidationError):
        GetMemoryPslistInput(memory_image_path="/cases/../../etc/mem.raw")


def test_relative_path_rejected() -> None:
    with pytest.raises(ValidationError):
        GetMemoryPslistInput(memory_image_path="cases/rocba/mem.raw")


# ---- Schema constraints ---------------------------------------------------


def test_process_required_and_optional_fields() -> None:
    p = Process(pid=4, ppid=0, image_file_name="System", wow64=False)
    assert p.thread_count is None
    assert p.handle_count is None
    assert p.session_id is None
    assert p.create_time_utc is None
    assert p.exit_time_utc is None
    with pytest.raises(ValidationError):
        Process(ppid=0, image_file_name="System", wow64=False)  # pid required


def test_output_primitive_name_literal() -> None:
    out = GetMemoryPslistOutput(
        memory_image_path="/cases/rocba/mem.raw",
        total_processes=0,
        processes=[],
    )
    assert out.primitive_name == "get_memory_pslist"
    with pytest.raises(ValidationError):
        GetMemoryPslistOutput(
            primitive_name="something_else",
            memory_image_path="/cases/rocba/mem.raw",
            total_processes=0,
            processes=[],
        )


# ---- pslist parser --------------------------------------------------------


def test_parser_basic() -> None:
    procs = _parse_pslist(_PSLIST)
    assert len(procs) == 4  # header + blank line skipped
    system = next(p for p in procs if p.pid == 4)
    assert system.ppid == 0
    assert system.image_file_name == "System"
    assert system.thread_count == 197
    assert system.create_time_utc == "2020-11-11T08:13:00+00:00"


def test_parser_handles_dash_handle() -> None:
    procs = _parse_pslist(_PSLIST)
    system = next(p for p in procs if p.pid == 4)
    # Handles column was '-' -> None.
    assert system.handle_count is None
    icloud = next(p for p in procs if p.pid == 5000)
    # iCloudDrive has a real handle count.
    assert icloud.handle_count == 450


def test_parser_handles_exit_time() -> None:
    procs = _parse_pslist(_PSLIST)
    # Still-running process: ExitTime 'N/A' -> None.
    csrss = next(p for p in procs if p.pid == 664)
    assert csrss.exit_time_utc is None
    # Exited process: ExitTime present -> parsed.
    chrome = next(p for p in procs if p.pid == 3624)
    assert chrome.exit_time_utc == "2020-11-14T04:47:51+00:00"


def test_parser_wow64_bool() -> None:
    procs = _parse_pslist(_PSLIST)
    assert next(p for p in procs if p.pid == 5000).wow64 is True  # 'True'
    assert next(p for p in procs if p.pid == 4).wow64 is False  # 'False'


def test_parser_malformed_line_tolerance() -> None:
    # A garbage line and a too-short line are dropped; valid rows still parse.
    malformed = _PSLIST + "this is not a row\n" + "1\t2\tonly-three-cols\n"
    procs = _parse_pslist(malformed)
    assert len(procs) == 4
    assert {p.pid for p in procs} == {4, 664, 5000, 3624}


def test_int_or_none_tokens() -> None:
    assert _int_or_none("0") == 0
    assert _int_or_none("450") == 450
    assert _int_or_none("-") is None
    assert _int_or_none("N/A") is None
    assert _int_or_none("") is None
    assert _int_or_none(None) is None
    assert _int_or_none("garbage") is None


def test_vol_ts_to_iso() -> None:
    assert _vol_ts_to_iso("2020-11-11 08:13:00.000000 UTC") == "2020-11-11T08:13:00+00:00"
    assert _vol_ts_to_iso("N/A") is None
    assert _vol_ts_to_iso("-") is None
    assert _vol_ts_to_iso(None) is None


# ---- windows.info parser --------------------------------------------------


def test_capture_time_parsed() -> None:
    capture_time, _ = _parse_windows_info(_WINDOWS_INFO)
    assert capture_time is not None
    assert capture_time.startswith("2020-11-16")


def test_os_build_parsed() -> None:
    _, os_build = _parse_windows_info(_WINDOWS_INFO)
    assert os_build == "10.0.19041"


def test_missing_windows_info_returns_none() -> None:
    capture_time, os_build = _parse_windows_info("garbage with no tab-separated fields")
    assert capture_time is None
    assert os_build is None
