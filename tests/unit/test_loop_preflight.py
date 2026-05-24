"""Unit tests for the orchestrator's mounted-evidence pre-flight check.

A stale/empty FUSE or loopback mountpoint passes parse_args()'s
directory-exists validation but holds no evidence (the mount has released
between sessions). _validate_evidence_root_is_mounted() rejects it BEFORE any
Claude subprocess is spawned, exiting 2 with a remount instruction.

Like tests/unit/test_loop_correlator.py these MOCK
asyncio.create_subprocess_exec — no real Claude Code is launched. The
"accepts" tests assert the orchestrator proceeds PAST the pre-flight (the
fake Investigator/Auditor run); the "rejects" test asserts it exits 2 before
any subprocess.
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path

from ojuri.agents import loop
from ojuri.agents.auditor_verdict import (
    AuditReport,
    FindingVerdict,
    canonical_json as audit_canon,
)
from ojuri.agents.finding import (
    Finding,
    FindingCitation,
    FindingClaim,
    FindingsReport,
    canonical_json as find_canon,
)


# --------------------------------------------------------------------------- #
# Canned-report builders (one VERIFIED finding -> success path)
# --------------------------------------------------------------------------- #
def _findings_json(iteration: int) -> str:
    report = FindingsReport(
        case_question="What persistence is configured?",
        iteration=iteration,
        timestamp_utc="2026-05-24T00:00:00+00:00",
        findings=[
            Finding(
                claim=FindingClaim(
                    finding_id="F-001",
                    summary="A Run key autostart is present.",
                    detail="get_registry_autostarts returned one Run value.",
                    confidence="high",
                ),
                citations=[
                    FindingCitation(
                        audit_sequence=2,
                        tool_name="get_registry_autostarts",
                        relevant_output_path="autostarts[0].name",
                        excerpt="Updater",
                    )
                ],
                iteration_produced=iteration,
            )
        ],
    )
    return json.dumps(json.loads(find_canon(report).decode()), indent=2)


GOOD_HASH = "sha256:" + ("c" * 64)


def _verdicts_json(iteration: int) -> str:
    report = AuditReport(
        iteration=iteration,
        timestamp_utc="2026-05-24T00:00:00+00:00",
        verdicts=[
            FindingVerdict(
                finding_id="F-001", verdict="VERIFIED", iteration=iteration
            )
        ],
        overall="all_verified",
        audit_log_hash=GOOD_HASH,
    )
    return json.dumps(json.loads(audit_canon(report).decode()), indent=2)


class FakeProc:
    """Minimal stand-in for an asyncio subprocess: returns canned stdout."""

    def __init__(self, stdout: bytes = b"") -> None:
        self._stdout = stdout
        self.returncode = 0

    async def communicate(self):
        return self._stdout, b""

    async def wait(self):
        return self.returncode

    def kill(self):
        pass


def _target_path(prompt: str, marker: str) -> Path:
    for line in prompt.splitlines():
        if marker in line:
            return Path(line.split(marker, 1)[1].strip())
    raise AssertionError(f"marker {marker!r} not found in prompt")


def make_fake_exec(calls: list):
    """Fake create_subprocess_exec dispatching on prompt content.

    Records every claude invocation in `calls` and writes a canned report to
    the exact path embedded in the prompt — so an "accepts" run completes.
    """

    async def fake_exec(*args, **kwargs):
        argv = list(args)
        if not argv or argv[0] != "claude":
            # pre_flight's verify_chain.py call (no audit.log -> skipped anyway).
            return FakeProc(b"")
        prompt = argv[2]
        if "WRITE YOUR AUDIT REPORT TO THIS EXACT PATH:" in prompt:
            role = "auditor"
            path = _target_path(
                prompt, "WRITE YOUR AUDIT REPORT TO THIS EXACT PATH:"
            )
            itr = int(path.stem.split("iter")[-1])
            payload = _verdicts_json(itr)
        else:
            role = "investigator"
            path = _target_path(
                prompt, "WRITE YOUR FINDINGS REPORT TO THIS EXACT PATH:"
            )
            itr = int(path.stem.split("iter")[-1])
            payload = _findings_json(itr)
        calls.append((role, prompt))
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(payload, encoding="utf-8")
        return FakeProc()

    return fake_exec


def _run(monkeypatch, argv: list[str]) -> tuple[int, list]:
    calls: list = []
    monkeypatch.setattr(
        "asyncio.create_subprocess_exec", make_fake_exec(calls)
    )
    monkeypatch.setattr(
        "ojuri.mcp_server.primitives.list_evidence_artefacts._path_is_whitelisted",
        lambda v: True,
    )
    monkeypatch.setattr(sys, "argv", argv)
    code = asyncio.run(loop.main())
    return code, calls


def _argv(out: Path, evidence_root: str) -> list[str]:
    return [
        "ojuri.agents.loop",
        "--question",
        "What persistence is configured?",
        "--evidence-id",
        "preflight_test",
        "--output",
        str(out),
        "--evidence-root",
        evidence_root,
        "--max-iterations",
        "1",
    ]


# --------------------------------------------------------------------------- #
# Reject: empty evidence root (stale mount)
# --------------------------------------------------------------------------- #
def test_preflight_rejects_empty_evidence_root(monkeypatch, tmp_path, capsys) -> None:
    ev = tmp_path / "evidence_root"
    ev.mkdir(parents=True, exist_ok=True)  # exists but EMPTY (stale mount)
    out = tmp_path / "out"
    code, calls = _run(monkeypatch, _argv(out, str(ev)))

    assert code == 2
    # No Claude subprocess should have been spawned.
    assert calls == []
    err = capsys.readouterr().err
    assert "appears empty or not a Windows volume" in err


# --------------------------------------------------------------------------- #
# Accept: each canonical Windows marker lets the orchestrator proceed
# --------------------------------------------------------------------------- #
def test_preflight_accepts_evidence_root_with_users(monkeypatch, tmp_path) -> None:
    ev = tmp_path / "evidence_root"
    (ev / "Users").mkdir(parents=True, exist_ok=True)
    out = tmp_path / "out"
    code, calls = _run(monkeypatch, _argv(out, str(ev)))

    assert code == 0
    # Proceeded past the pre-flight: the Investigator (and Auditor) ran.
    assert any(role == "investigator" for role, _ in calls)


def test_preflight_accepts_evidence_root_with_windows(monkeypatch, tmp_path) -> None:
    ev = tmp_path / "evidence_root"
    (ev / "Windows").mkdir(parents=True, exist_ok=True)
    out = tmp_path / "out"
    code, calls = _run(monkeypatch, _argv(out, str(ev)))

    assert code == 0
    assert any(role == "investigator" for role, _ in calls)


def test_preflight_accepts_evidence_root_with_mft(monkeypatch, tmp_path) -> None:
    ev = tmp_path / "evidence_root"
    ev.mkdir(parents=True, exist_ok=True)
    (ev / "$MFT").write_bytes(b"\x00" * 16)
    out = tmp_path / "out"
    code, calls = _run(monkeypatch, _argv(out, str(ev)))

    assert code == 0
    assert any(role == "investigator" for role, _ in calls)


# --------------------------------------------------------------------------- #
# Error message is actionable
# --------------------------------------------------------------------------- #
def test_preflight_error_message_contains_remount_instruction() -> None:
    msg = loop._validate_evidence_root_is_mounted("/evidence/case_001")
    assert msg is not None
    assert "open_evidence.sh" in msg
    assert "Remount with" in msg
    assert "/evidence/case_001" in msg
