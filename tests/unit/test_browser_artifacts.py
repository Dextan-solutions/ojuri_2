"""Unit tests for get_browser_artifacts: input validation, schemas, helpers,
timestamp conversion, and a synthetic SQLite parse.

No subprocess and no real evidence fixture required. The input validator
mirrors get_scheduled_tasks (including the '$' NTFS-name allowance). The parse
test builds an on-disk SQLite database with the real Chromium urls/downloads/
downloads_url_chains schema and runs it through the backend, exercising the
copy-then-open read path and the WebKit-timestamp conversion.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from pydantic import ValidationError

from ojuri.mcp_server.backends.sift.browser_artifacts import (
    SiftBrowserBackend,
    _chrome_ts_to_iso,
    _detect_browser,
    _username_from_path,
)
from ojuri.mcp_server.primitives.browser_artifacts import (
    BrowserVisit,
    GetBrowserArtefactsInput,
    GetBrowserArtefactsOutput,
)

PROFILE_PATH = (
    "/evidence/rocba_test/Users/fredr/AppData/Local/Microsoft/Edge/"
    "User Data/Default"
)

# Chrome WebKit timestamp for 2020-11-02T00:00:00Z:
#   unix_us = 1604275200_000000; + 11644473600_000000 (epoch offset).
_TS_2020_11_02 = 1604275200_000000 + 11644473600_000000


def _backend() -> SiftBrowserBackend:
    return SiftBrowserBackend.__new__(SiftBrowserBackend)


# ---- Input validation -----------------------------------------------------


def test_valid_path_accepted() -> None:
    inp = GetBrowserArtefactsInput(profile_path=PROFILE_PATH)
    assert inp.profile_path == PROFILE_PATH


def test_shell_metachar_rejected() -> None:
    with pytest.raises(ValidationError):
        GetBrowserArtefactsInput(profile_path="/evidence/x; rm -rf //Default")


def test_dollar_sign_in_ntfs_name_accepted() -> None:
    inp = GetBrowserArtefactsInput(profile_path="/evidence/rocba_test/$Extend/Default")
    assert inp.profile_path == "/evidence/rocba_test/$Extend/Default"


def test_command_substitution_rejected() -> None:
    with pytest.raises(ValidationError):
        GetBrowserArtefactsInput(profile_path="/evidence/$(whoami)/Default")


def test_parameter_expansion_rejected() -> None:
    with pytest.raises(ValidationError):
        GetBrowserArtefactsInput(profile_path="/evidence/${HOME}/Default")


def test_path_traversal_rejected() -> None:
    with pytest.raises(ValidationError):
        GetBrowserArtefactsInput(profile_path="/evidence/../../etc/Default")


def test_relative_path_rejected() -> None:
    with pytest.raises(ValidationError):
        GetBrowserArtefactsInput(profile_path="evidence/rocba_test/Default")


# ---- Schemas --------------------------------------------------------------


def test_schema_primitive_name_literal() -> None:
    out = GetBrowserArtefactsOutput(
        profile_path=PROFILE_PATH,
        browser="edge",
        total_visits=0,
        visits=[],
        total_downloads=0,
        downloads=[],
        skipped=[],
    )
    assert out.primitive_name == "get_browser_artifacts"
    with pytest.raises(ValidationError):
        GetBrowserArtefactsOutput(
            primitive_name="something_else",
            profile_path=PROFILE_PATH,
            browser="edge",
            total_visits=0,
            visits=[],
            total_downloads=0,
            downloads=[],
        )


def test_schema_visit_optional_fields() -> None:
    v = BrowserVisit(url="https://example.com", browser="chrome", profile_path=PROFILE_PATH)
    assert v.title is None
    assert v.visit_count is None
    assert v.last_visit_utc is None
    with pytest.raises(ValidationError):
        BrowserVisit(browser="chrome", profile_path=PROFILE_PATH)  # url required


# ---- Timestamp conversion -------------------------------------------------


def test_chrome_ts_epoch() -> None:
    # The WebKit→Unix offset itself maps to the Unix epoch.
    assert _chrome_ts_to_iso(11644473600_000000) == "1970-01-01T00:00:00+00:00"


def test_chrome_ts_known_value() -> None:
    assert _chrome_ts_to_iso(_TS_2020_11_02) == "2020-11-02T00:00:00+00:00"


def test_chrome_ts_zero_and_none_are_none() -> None:
    assert _chrome_ts_to_iso(0) is None
    assert _chrome_ts_to_iso(None) is None
    assert _chrome_ts_to_iso(-5) is None


# ---- Path-derived helpers -------------------------------------------------


def test_detect_browser_edge() -> None:
    assert _detect_browser(Path(PROFILE_PATH)) == "edge"


def test_detect_browser_chrome() -> None:
    chrome = "/evidence/rocba_test/Users/fredr/AppData/Local/Google/Chrome/User Data/Default"
    assert _detect_browser(Path(chrome)) == "chrome"


def test_username_from_path() -> None:
    assert _username_from_path(Path(PROFILE_PATH)) == "fredr"


def test_username_from_path_unknown() -> None:
    assert _username_from_path(Path("/evidence/no/match/here")) == "unknown"


# ---- Synthetic SQLite parse -----------------------------------------------


def _build_history_db(default_dir: Path) -> None:
    """Create a Chromium-schema History database with two URLs, one download,
    and a two-hop redirect chain for that download."""
    default_dir.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(str(default_dir / "History"))
    db.executescript(
        """
        CREATE TABLE urls(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR,
            visit_count INTEGER DEFAULT 0 NOT NULL, typed_count INTEGER DEFAULT 0 NOT NULL,
            last_visit_time INTEGER NOT NULL, hidden INTEGER DEFAULT 0 NOT NULL);
        CREATE TABLE downloads(id INTEGER PRIMARY KEY, guid VARCHAR, current_path LONGVARCHAR,
            target_path LONGVARCHAR, start_time INTEGER, received_bytes INTEGER,
            total_bytes INTEGER, state INTEGER, end_time INTEGER, tab_url VARCHAR);
        CREATE TABLE downloads_url_chains(id INTEGER, chain_index INTEGER, url LONGVARCHAR);
        """
    )
    db.executemany(
        "INSERT INTO urls(url,title,visit_count,typed_count,last_visit_time,hidden) "
        "VALUES (?,?,?,?,?,0)",
        [
            ("https://drive.google.com/", "Google Drive", 9, 0, _TS_2020_11_02),
            ("https://old.example/", "Old", 1, 0, 0),  # 0 ts -> None
        ],
    )
    db.execute(
        "INSERT INTO downloads(id,guid,current_path,target_path,start_time,"
        "received_bytes,total_bytes,state,end_time,tab_url) "
        "VALUES (1,'g',?,?,?,100,100,1,?,?)",
        (
            "C:\\dl\\secret.zip",
            "C:\\dl\\secret.zip",
            _TS_2020_11_02,
            _TS_2020_11_02,
            "https://www.dropbox.com/page",
        ),
    )
    db.executemany(
        "INSERT INTO downloads_url_chains(id,chain_index,url) VALUES (?,?,?)",
        [
            (1, 0, "https://www.dropbox.com/page"),
            (1, 1, "https://dl-web.dropbox.com/secret.zip"),  # final hop = source
        ],
    )
    db.commit()
    db.close()


def test_synthetic_history_parse(tmp_path: Path) -> None:
    default_dir = tmp_path / "Default"
    _build_history_db(default_dir)

    visits, downloads, skipped = _backend()._read_history(default_dir, "edge", "fredr")

    assert skipped == []
    # Newest-first ordering: the 2020 visit precedes the 0-timestamp one.
    assert [v.url for v in visits] == [
        "https://drive.google.com/",
        "https://old.example/",
    ]
    assert visits[0].title == "Google Drive"
    assert visits[0].visit_count == 9
    assert visits[0].last_visit_utc == "2020-11-02T00:00:00+00:00"
    assert visits[1].last_visit_utc is None  # 0 timestamp -> None
    assert all(v.browser == "edge" for v in visits)

    assert len(downloads) == 1
    d = downloads[0]
    assert d.target_path == "C:\\dl\\secret.zip"
    # source_url is the FINAL redirect hop, not the originating tab URL.
    assert d.source_url == "https://dl-web.dropbox.com/secret.zip"
    assert d.received_bytes == 100
    assert d.total_bytes == 100
    assert d.state == 1
    assert d.start_time_utc == "2020-11-02T00:00:00+00:00"
    assert d.browser == "edge"


def test_missing_history_db_is_skipped(tmp_path: Path) -> None:
    default_dir = tmp_path / "Default"
    default_dir.mkdir()
    visits, downloads, skipped = _backend()._read_history(default_dir, "chrome", "x")
    assert visits == [] and downloads == []
    assert len(skipped) == 1
    assert skipped[0].error_class == "FileNotFoundError"


def test_corrupted_db_is_skipped(tmp_path: Path) -> None:
    default_dir = tmp_path / "Default"
    default_dir.mkdir()
    # A non-SQLite file named History: open/query must be recorded, not raised.
    (default_dir / "History").write_bytes(b"this is not a sqlite database")
    visits, downloads, skipped = _backend()._read_history(default_dir, "edge", "x")
    assert visits == [] and downloads == []
    assert len(skipped) == 1
    assert skipped[0].database_path.endswith("History")
    assert skipped[0].error_class and skipped[0].message


def test_download_falls_back_to_tab_url_without_chain(tmp_path: Path) -> None:
    default_dir = tmp_path / "Default"
    default_dir.mkdir(parents=True)
    db = sqlite3.connect(str(default_dir / "History"))
    db.executescript(
        """
        CREATE TABLE urls(id INTEGER PRIMARY KEY, url LONGVARCHAR, title LONGVARCHAR,
            visit_count INTEGER, typed_count INTEGER, last_visit_time INTEGER, hidden INTEGER);
        CREATE TABLE downloads(id INTEGER PRIMARY KEY, guid VARCHAR, current_path LONGVARCHAR,
            target_path LONGVARCHAR, start_time INTEGER, received_bytes INTEGER,
            total_bytes INTEGER, state INTEGER, end_time INTEGER, tab_url VARCHAR);
        CREATE TABLE downloads_url_chains(id INTEGER, chain_index INTEGER, url LONGVARCHAR);
        """
    )
    db.execute(
        "INSERT INTO downloads(id,guid,current_path,target_path,start_time,"
        "received_bytes,total_bytes,state,end_time,tab_url) "
        "VALUES (1,'g','C:\\\\a.exe','C:\\\\a.exe',0,1,1,1,0,'https://tab.example/page')"
    )
    db.commit()
    db.close()

    _, downloads, skipped = _backend()._read_history(default_dir, "edge", "x")
    assert skipped == []
    assert downloads[0].source_url == "https://tab.example/page"
