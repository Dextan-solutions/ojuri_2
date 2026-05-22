"""Unit tests for get_userassist input validation, schemas, and parser.

No subprocess invocation; no fixture file required. The input validator
mirrors get_user_autostarts (including the '$' NTFS-name fix); the parser
extracts timestamped "<program> (<count>)" records from RegRipper 'userassist'
output and skips session-bookkeeping / malformed lines.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from ojuri.mcp_server.backends.sift.registry import SiftRegistryBackend
from ojuri.mcp_server.primitives.userassist import (
    GetUserassistInput,
    UserassistEntry,
)

NTUSER_PATH = "/evidence/rocba_test/Users/fredr/NTUSER.DAT"

# Real-shaped RegRipper 'userassist' (v.20170204) output. Per UserAssist GUID
# subkey it prints timestamp groups, each followed by indented
# "<decoded name> (<run count>)" lines, then a "no time stamps" block of
# session counters that carry no execution time.
CANNED_USERASSIST_OUTPUT = """Launching userassist v.20170204
UserAssist
Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist
LastWrite Time 2020-11-09 22:30:14Z

{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}
2020-11-09 22:30:14Z
  C:\\Users\\fredr\\Downloads\\evil.exe (4)
  C:\\Windows\\System32\\cmd.exe (12)
2020-10-01 08:15:00Z
  C:\\Program Files\\Internet Explorer\\iexplore.exe (2)

Value names with no time stamps:
  UEME_CTLSESSION
  UEME_CTLCUACount:ctor

{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}
2020-11-08 19:00:00Z
  Microsoft.Windows.Explorer (7)

Value names with no time stamps:
"""


# ---- Input validation -----------------------------------------------------


def test_valid_path_accepted() -> None:
    inp = GetUserassistInput(ntuser_hive_path=NTUSER_PATH)
    assert inp.ntuser_hive_path == NTUSER_PATH


def test_shell_metachar_rejected() -> None:
    with pytest.raises(ValidationError):
        GetUserassistInput(ntuser_hive_path="/evidence/x; rm -rf //NTUSER.DAT")


def test_dollar_sign_in_ntfs_name_accepted() -> None:
    # '$' is a legitimate NTFS metadata-file naming convention; the same fix
    # applied to the other primitives must apply here.
    inp = GetUserassistInput(ntuser_hive_path="/evidence/rocba_test/$Extend/NTUSER.DAT")
    assert inp.ntuser_hive_path == "/evidence/rocba_test/$Extend/NTUSER.DAT"


def test_command_substitution_rejected() -> None:
    with pytest.raises(ValidationError):
        GetUserassistInput(ntuser_hive_path="/evidence/$(whoami)/NTUSER.DAT")


def test_parameter_expansion_rejected() -> None:
    with pytest.raises(ValidationError):
        GetUserassistInput(ntuser_hive_path="/evidence/${HOME}/NTUSER.DAT")


def test_path_traversal_rejected() -> None:
    with pytest.raises(ValidationError):
        GetUserassistInput(ntuser_hive_path="/evidence/../../etc/NTUSER.DAT")


# ---- Schemas --------------------------------------------------------------


def test_schema_userassistentry_required_fields() -> None:
    entry = UserassistEntry(
        program_name="C:\\Windows\\System32\\cmd.exe",
        hive_source=NTUSER_PATH,
    )
    # run_count, focus_time_ms, last_executed_utc and username are optional.
    assert entry.run_count is None
    assert entry.focus_time_ms is None
    assert entry.last_executed_utc is None
    assert entry.username is None
    # program_name and hive_source are required.
    with pytest.raises(ValidationError):
        UserassistEntry(hive_source=NTUSER_PATH)
    with pytest.raises(ValidationError):
        UserassistEntry(program_name="cmd.exe")


# ---- Parser ---------------------------------------------------------------


def test_parser_extracts_timestamped_records() -> None:
    backend = SiftRegistryBackend.__new__(SiftRegistryBackend)
    entries = backend._parse_userassist_output(
        CANNED_USERASSIST_OUTPUT, Path(NTUSER_PATH), "fredr"
    )
    by_name = {e.program_name: e for e in entries}
    assert set(by_name) == {
        "C:\\Users\\fredr\\Downloads\\evil.exe",
        "C:\\Windows\\System32\\cmd.exe",
        "C:\\Program Files\\Internet Explorer\\iexplore.exe",
        "Microsoft.Windows.Explorer",
    }
    # Run counts and the timestamp of the group they sit under.
    assert by_name["C:\\Users\\fredr\\Downloads\\evil.exe"].run_count == 4
    assert by_name["C:\\Users\\fredr\\Downloads\\evil.exe"].last_executed_utc == "2020-11-09 22:30:14Z"
    assert by_name["C:\\Windows\\System32\\cmd.exe"].run_count == 12
    assert by_name["C:\\Windows\\System32\\cmd.exe"].last_executed_utc == "2020-11-09 22:30:14Z"
    assert by_name["C:\\Program Files\\Internet Explorer\\iexplore.exe"].last_executed_utc == "2020-10-01 08:15:00Z"
    assert by_name["Microsoft.Windows.Explorer"].run_count == 7
    # focus time is never emitted by the 'userassist' plugin.
    for e in entries:
        assert e.focus_time_ms is None
        assert e.username == "fredr"
        assert e.hive_source == NTUSER_PATH


def test_parser_skips_malformed_lines() -> None:
    backend = SiftRegistryBackend.__new__(SiftRegistryBackend)
    raw = (
        "Launching userassist v.20170204\n"
        "UserAssist\n"
        "LastWrite Time 2020-11-09 22:30:14Z\n"   # has a date but is not a bare TS line
        "2020-11-09 22:30:14Z\n"
        "  C:\\good\\program.exe (3)\n"            # parseable -> kept
        "  this line has no run count\n"           # no "(N)" -> skipped
        "  another (notanumber)\n"                 # parens but not digits -> skipped
        "Value names with no time stamps:\n"
        "  UEME_CTLSESSION\n"                       # bookkeeping, no count -> skipped
        "garbage trailing line\n"
    )
    entries = backend._parse_userassist_output(raw, Path(NTUSER_PATH), "fredr")
    assert len(entries) == 1
    assert entries[0].program_name == "C:\\good\\program.exe"
    assert entries[0].run_count == 3
    assert entries[0].last_executed_utc == "2020-11-09 22:30:14Z"


def test_parser_empty_output_returns_nothing() -> None:
    backend = SiftRegistryBackend.__new__(SiftRegistryBackend)
    assert backend._parse_userassist_output("", Path(NTUSER_PATH), "fredr") == []


if __name__ == "__main__":
    test_valid_path_accepted()
    test_shell_metachar_rejected()
    test_dollar_sign_in_ntfs_name_accepted()
    test_command_substitution_rejected()
    test_parameter_expansion_rejected()
    test_path_traversal_rejected()
    test_schema_userassistentry_required_fields()
    test_parser_extracts_timestamped_records()
    test_parser_skips_malformed_lines()
    test_parser_empty_output_returns_nothing()
    print("All unit tests passed.")
