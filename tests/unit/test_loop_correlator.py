"""Unit/integration tests for the Correlator branch of ojuri.agents.loop.

These tests MOCK asyncio.create_subprocess_exec — no real Claude Code is
launched. The fake process is content-driven: it inspects each agent prompt,
decides which agent is being run (Investigator / Auditor-findings /
Correlator / Auditor-correlations), records the call, and writes the
appropriate canned report to the exact path embedded in the prompt.

Scenarios verify the orchestrator's three-agent branch:
  * the Correlator runs only when --memory-image is provided,
  * it is skipped when --memory-image is absent,
  * it is skipped when no finding was VERIFIED,
  * it receives the correct case context,
  * the Auditor runs a SECOND time over the Correlator's output,
  * a disputed correlation makes the whole run inconclusive.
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
    VerdictReason,
    canonical_json as audit_canon,
)
from ojuri.agents.correlator.correlation import (
    CorrelationCitation,
    CorrelationDiscrepancy,
    CorrelationReport,
    canonical_json as corr_canon,
)
from ojuri.agents.finding import (
    Finding,
    FindingCitation,
    FindingClaim,
    FindingsReport,
    canonical_json as find_canon,
)

GOOD_HASH = "sha256:" + ("c" * 64)


# --------------------------------------------------------------------------- #
# Canned-report builders
# --------------------------------------------------------------------------- #
def _findings_json(iteration: int) -> str:
    report = FindingsReport(
        case_question="Which memory processes are not persisted on disk?",
        iteration=iteration,
        timestamp_utc="2026-05-23T00:00:00+00:00",
        findings=[
            Finding(
                claim=FindingClaim(
                    finding_id="F-001",
                    summary="iCloudDrive.ex running in memory.",
                    detail="pslist shows iCloudDrive.ex pid 13260 ppid explorer.",
                    confidence="high",
                ),
                citations=[
                    FindingCitation(
                        audit_sequence=7,
                        tool_name="get_memory_pslist",
                        relevant_output_path="processes[3].name",
                        excerpt="iCloudDrive.ex",
                    )
                ],
                iteration_produced=iteration,
            )
        ],
    )
    return json.dumps(json.loads(find_canon(report).decode()), indent=2)


def _verdicts_json(iteration: int, verdict: str) -> str:
    if verdict == "VERIFIED":
        fv = FindingVerdict(finding_id="F-001", verdict="VERIFIED", iteration=iteration)
        overall = "all_verified"
    else:
        fv = FindingVerdict(
            finding_id="F-001",
            verdict="DISPUTED",
            reasons=[
                VerdictReason(
                    code="citation_mismatch",
                    detail="cited seq holds different data.",
                    audit_entries_examined=[7],
                )
            ],
            iteration=iteration,
        )
        overall = "some_disputed"
    report = AuditReport(
        iteration=iteration,
        timestamp_utc="2026-05-23T00:00:00+00:00",
        verdicts=[fv],
        overall=overall,
        audit_log_hash=GOOD_HASH,
    )
    return json.dumps(json.loads(audit_canon(report).decode()), indent=2)


def _correlations_json(iteration: int) -> str:
    report = CorrelationReport(
        case_question="Which memory processes are not persisted on disk?",
        correlator_iteration=iteration,
        memory_image_path="/cases/rocba/Rocba-Memory/Rocba-Memory.raw",
        evidence_root="/evidence/rocba_test",
        summary="iCloudDrive.ex runs in memory but matches no disk autostart.",
        discrepancies=[
            CorrelationDiscrepancy(
                discrepancy_type="process_not_persisted",
                severity="high",
                subject="iCloudDrive.ex (pid 13260)",
                summary="Live process absent from all autostart sources.",
                detail="No HKLM/HKCU Run key nor scheduled task matches it.",
                disk_evidence=[
                    CorrelationCitation(
                        primitive_name="get_registry_autostarts",
                        output_seq=2,
                        excerpt="no iCloudDrive entry",
                    )
                ],
                memory_evidence=[
                    CorrelationCitation(
                        primitive_name="get_memory_pslist",
                        output_seq=7,
                        excerpt="iCloudDrive.ex",
                    )
                ],
            )
        ],
        total_discrepancies=1,
    )
    return json.dumps(json.loads(corr_canon(report).decode()), indent=2)


def _corr_verdicts_json(iteration: int, verdict: str) -> str:
    if verdict == "VERIFIED":
        fv = FindingVerdict(finding_id="F-001", verdict="VERIFIED", iteration=iteration)
        overall = "all_verified"
    else:
        fv = FindingVerdict(
            finding_id="F-001",
            verdict="DISPUTED",
            reasons=[
                VerdictReason(
                    code="citation_mismatch",
                    detail="correlation excerpt not found in cited payload.",
                    audit_entries_examined=[7],
                )
            ],
            iteration=iteration,
        )
        overall = "some_disputed"
    report = AuditReport(
        iteration=iteration,
        timestamp_utc="2026-05-23T00:00:00+00:00",
        verdicts=[fv],
        overall=overall,
        audit_log_hash=GOOD_HASH,
    )
    return json.dumps(json.loads(audit_canon(report).decode()), indent=2)


# --------------------------------------------------------------------------- #
# Content-driven fake subprocess
# --------------------------------------------------------------------------- #
class FakeProc:
    def __init__(self, stdout: bytes = b'{"type":"result","result":"ok"}') -> None:
        self._stdout = stdout
        self.returncode = 0

    async def communicate(self) -> tuple[bytes, bytes]:
        return self._stdout, b""

    async def wait(self) -> int:
        return 0

    def kill(self) -> None:  # pragma: no cover
        self.returncode = -9


def _target_path(prompt: str, marker: str) -> Path:
    for line in prompt.splitlines():
        if marker in line:
            return Path(line.split(marker, 1)[1].strip())
    raise AssertionError(f"marker {marker!r} not found in prompt")


def make_fake_exec(calls: list, *, finding_verdict: str, corr_verdict: str):
    """Return a fake create_subprocess_exec that dispatches on prompt content.

    `calls` is appended (role, prompt) for every claude invocation so tests can
    assert which agents ran, in what order, with what context.
    """

    def fake_factory():
        async def fake_exec(*args, **kwargs):
            argv = list(args)
            # pre_flight may call python verify_chain.py (no audit.log -> skipped).
            if not argv or argv[0] != "claude":
                return FakeProc(b"")
            prompt = argv[2]

            if "WRITE YOUR CORRELATION REPORT TO THIS EXACT PATH:" in prompt:
                role = "correlator"
                path = _target_path(
                    prompt, "WRITE YOUR CORRELATION REPORT TO THIS EXACT PATH:"
                )
                payload = _correlations_json(1)
            elif "VERIFY TARGET: correlations" in prompt:
                role = "auditor_correlations"
                path = _target_path(
                    prompt, "WRITE YOUR AUDIT REPORT TO THIS EXACT PATH:"
                )
                payload = _corr_verdicts_json(1, corr_verdict)
            elif "WRITE YOUR AUDIT REPORT TO THIS EXACT PATH:" in prompt:
                role = "auditor_findings"
                path = _target_path(
                    prompt, "WRITE YOUR AUDIT REPORT TO THIS EXACT PATH:"
                )
                # iteration is embedded in the verdicts filename.
                itr = int(path.stem.split("iter")[-1])
                payload = _verdicts_json(itr, finding_verdict)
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

    return fake_factory()


def _make_evidence_root(tmp_path: Path) -> str:
    ev = tmp_path / "evidence_root"
    ev.mkdir(parents=True, exist_ok=True)
    # A canonical Windows marker so the orchestrator's mounted-volume pre-flight
    # (_validate_evidence_root_is_mounted) treats this as a real volume.
    (ev / "Users").mkdir(exist_ok=True)
    return str(ev)


def _make_memory_image(tmp_path: Path) -> str:
    # A sparse file >= MIN_MEMORY_IMAGE_BYTES (100 MB) so the orchestrator's
    # stage-1 memory size pre-flight treats it as plausible. Stage 2 (the
    # Volatility probe) is bypassed via OJURI_SKIP_MEMORY_PROBE in _run; these
    # tests exercise the Correlator branch, not memory-image validation.
    mi = tmp_path / "mem.raw"
    with open(mi, "wb") as f:
        f.truncate(200 * 1024 * 1024)
    return str(mi)


def _run(
    monkeypatch,
    argv: list[str],
    *,
    finding_verdict: str = "VERIFIED",
    corr_verdict: str = "VERIFIED",
) -> tuple[int, list]:
    calls: list = []
    # Bypass the orchestrator's stage-2 memory-image probe (the real `vol`
    # binary is not mocked here); stage 1 still runs against the sparse image.
    monkeypatch.setenv("OJURI_SKIP_MEMORY_PROBE", "1")
    monkeypatch.setattr(
        "asyncio.create_subprocess_exec",
        make_fake_exec(calls, finding_verdict=finding_verdict, corr_verdict=corr_verdict),
    )
    monkeypatch.setattr(
        "ojuri.mcp_server.primitives.list_evidence_artefacts._path_is_whitelisted",
        lambda v: True,
    )
    monkeypatch.setattr(sys, "argv", argv)
    code = asyncio.run(loop.main())
    return code, calls


def _argv(out: Path, evidence_root: str, memory_image: str | None) -> list[str]:
    argv = [
        "ojuri.agents.loop",
        "--question",
        "Which memory processes are not persisted on disk?",
        "--evidence-id",
        "rocba_test",
        "--output",
        str(out),
        "--evidence-root",
        evidence_root,
        "--max-iterations",
        "1",
    ]
    if memory_image is not None:
        argv += ["--memory-image", memory_image]
    return argv


# --------------------------------------------------------------------------- #
# Scenarios
# --------------------------------------------------------------------------- #
def test_correlator_runs_when_memory_image_provided(monkeypatch, tmp_path) -> None:
    out = tmp_path / "case"
    argv = _argv(out, _make_evidence_root(tmp_path), _make_memory_image(tmp_path))
    code, calls = _run(monkeypatch, argv)

    roles = [r for r, _ in calls]
    assert "correlator" in roles
    assert (out / "correlations_iter1.json").exists()
    assert (out / "correlator_verdicts_iter1.json").exists()
    assert code == 0, f"expected success exit 0, got {code}"


def test_correlator_not_called_without_memory_image(monkeypatch, tmp_path) -> None:
    out = tmp_path / "case"
    argv = _argv(out, _make_evidence_root(tmp_path), memory_image=None)
    code, calls = _run(monkeypatch, argv)

    roles = [r for r, _ in calls]
    assert "correlator" not in roles
    assert roles == ["investigator", "auditor_findings"]
    assert not (out / "correlations_iter1.json").exists()
    assert not (out / "correlator_verdicts_iter1.json").exists()
    assert code == 0


def test_correlator_skipped_when_no_verified_findings(monkeypatch, tmp_path) -> None:
    out = tmp_path / "case"
    argv = _argv(out, _make_evidence_root(tmp_path), _make_memory_image(tmp_path))
    # Findings DISPUTED -> zero verified -> correlator must not run.
    code, calls = _run(monkeypatch, argv, finding_verdict="DISPUTED")

    roles = [r for r, _ in calls]
    assert "correlator" not in roles
    assert not (out / "correlations_iter1.json").exists()
    assert code == 2  # inconclusive (max-iterations reached, finding disputed)


def test_correlator_receives_correct_context(monkeypatch, tmp_path) -> None:
    out = tmp_path / "case"
    evidence_root = _make_evidence_root(tmp_path)
    memory_image = _make_memory_image(tmp_path)
    argv = _argv(out, evidence_root, memory_image)
    _, calls = _run(monkeypatch, argv)

    corr_prompts = [p for r, p in calls if r == "correlator"]
    assert len(corr_prompts) == 1
    p = corr_prompts[0]
    assert "Which memory processes are not persisted on disk?" in p
    assert memory_image in p
    assert evidence_root in p
    assert str(out / "findings_iter1.json") in p
    assert str(out / "verdicts_iter1.json") in p
    assert str(out / "audit.log") in p
    assert str(out / "correlations_iter1.json") in p


def test_auditor_runs_second_time_for_correlations(monkeypatch, tmp_path) -> None:
    out = tmp_path / "case"
    argv = _argv(out, _make_evidence_root(tmp_path), _make_memory_image(tmp_path))
    _, calls = _run(monkeypatch, argv)

    roles = [r for r, _ in calls]
    assert roles.count("auditor_findings") == 1
    assert roles.count("auditor_correlations") == 1
    # The second auditor pass must come after the correlator produced output.
    assert roles.index("auditor_correlations") > roles.index("correlator")
    corr_aud_prompt = [p for r, p in calls if r == "auditor_correlations"][0]
    assert "VERIFY TARGET: correlations" in corr_aud_prompt
    assert str(out / "correlator_verdicts_iter1.json") in corr_aud_prompt


def test_disputed_correlation_makes_run_inconclusive(monkeypatch, tmp_path) -> None:
    out = tmp_path / "case"
    argv = _argv(out, _make_evidence_root(tmp_path), _make_memory_image(tmp_path))
    # Findings VERIFIED but the correlation citation is DISPUTED on the 2nd pass.
    code, calls = _run(monkeypatch, argv, corr_verdict="DISPUTED")

    roles = [r for r, _ in calls]
    assert "correlator" in roles and "auditor_correlations" in roles
    status = json.loads((out / "status.json").read_text())
    assert status["status"] == "inconclusive"
    assert code == 2


if __name__ == "__main__":
    import pytest

    sys.exit(pytest.main([__file__, "-v"]))
