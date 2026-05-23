"""End-to-end demonstration of the three-agent loop (the Correlator commit).

This is the headline test: it runs the FULL pipeline against the real Rocba
evidence — Investigator (real MCP primitives) -> Auditor (verifies findings) ->
Correlator (cross-references memory vs disk) -> Auditor (verifies the
Correlator's citations) — with NO mocking. It is SLOW (~5 min) and is skipped
unless both the disk evidence mount and the memory image are present.

Ground truth (Rocba): `iCloudDrive.ex` runs in memory under explorer.exe but is
not configured via any standard disk persistence mechanism — the smoking-gun
`process_not_persisted` discrepancy the Correlator exists to surface. The
15-byte EPROCESS truncation (`iCloudDrive.exe` -> `iCloudDrive.ex`) is part of
what the Correlator must handle.

Run with `-s` to see the actual CorrelationDiscrepancy records printed.
"""

from __future__ import annotations

import asyncio
import json
import subprocess
import sys
from pathlib import Path

import pytest

from ojuri.agents.correlator.correlation import read_correlation_report

EVIDENCE_ROOT = Path("/evidence/rocba_test")
MEMORY_IMAGE = Path("/cases/rocba/Rocba-Memory/Rocba-Memory.raw")
REPO_ROOT = Path(__file__).resolve().parents[2]

CASE_QUESTION = (
    "Identify any processes running in memory that are not configured via "
    "standard persistence mechanisms on disk."
)

pytestmark = pytest.mark.skipif(
    not (EVIDENCE_ROOT.is_dir() and MEMORY_IMAGE.is_file()),
    reason=(
        f"three-agent e2e needs disk mount {EVIDENCE_ROOT} and memory image "
        f"{MEMORY_IMAGE}"
    ),
)


@pytest.mark.slow
def test_three_agent_loop_flags_unpersisted_process(tmp_path) -> None:
    out = tmp_path / "rocba_correlator_e2e"
    cmd = [
        sys.executable,
        "-m",
        "ojuri.agents.loop",
        "--question",
        CASE_QUESTION,
        "--evidence-id",
        "rocba_test",
        "--output",
        str(out),
        "--evidence-root",
        str(EVIDENCE_ROOT),
        "--memory-image",
        str(MEMORY_IMAGE),
        "--max-iterations",
        "1",
    ]
    # 1 Investigator iter + 1 Auditor + Correlator + Auditor-again. Generous cap.
    proc = subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        timeout=60 * 60,
    )
    print("\n===== orchestrator stdout =====\n" + proc.stdout)
    if proc.stderr.strip():
        print("\n===== orchestrator stderr =====\n" + proc.stderr)

    # --- Correlator output exists and is a valid CorrelationReport ---------- #
    correlations_path = out / "correlations_iter1.json"
    assert correlations_path.is_file(), (
        f"correlations_iter1.json was not produced. Orchestrator exit="
        f"{proc.returncode}. See stdout above."
    )
    report = read_correlation_report(correlations_path)
    assert report.schema_version == "correlation-report-1.0"
    assert report.total_discrepancies == len(report.discrepancies)

    # --- The Auditor verified the Correlator's citations (2nd pass) --------- #
    corr_verdicts_path = out / "correlator_verdicts_iter1.json"
    assert corr_verdicts_path.is_file(), (
        "correlator_verdicts_iter1.json was not produced — the Auditor's second "
        "pass over the Correlator output did not complete."
    )

    # --- Ground-truth visibility: print every discrepancy ------------------- #
    print(f"\n===== CorrelationReport summary =====\n{report.summary}")
    print(f"total_discrepancies = {report.total_discrepancies}")
    for i, d in enumerate(report.discrepancies, start=1):
        print(
            f"\n--- discrepancy {i}: {d.discrepancy_type} ({d.severity}) ---\n"
            f"  subject: {d.subject}\n"
            f"  summary: {d.summary}\n"
            f"  disk_evidence:   "
            + ", ".join(f"{c.primitive_name}#seq{c.output_seq}" for c in d.disk_evidence)
            + "\n  memory_evidence: "
            + ", ".join(f"{c.primitive_name}#seq{c.output_seq}" for c in d.memory_evidence)
        )

    # --- The headline assertion: the smoking gun was flagged ---------------- #
    pnp = [
        d for d in report.discrepancies if d.discrepancy_type == "process_not_persisted"
    ]
    assert pnp, (
        "Correlator did not flag any process_not_persisted discrepancy; the "
        "iCloudDrive.ex smoking gun should have surfaced. Discrepancies seen: "
        + json.dumps([d.discrepancy_type for d in report.discrepancies])
    )
    # iCloudDrive.ex should be among the un-persisted processes (subject or
    # any cited memory excerpt), accounting for the 15-byte name truncation.
    blob = json.dumps(report.model_dump(mode="json")).lower()
    assert "icloud" in blob, (
        "Expected the iCloudDrive.ex process to appear in a discrepancy; "
        "it is the known cross-source smoking gun for this image."
    )


if __name__ == "__main__":
    asyncio.run(asyncio.sleep(0))  # noqa: keeps import symmetry with peers
    sys.exit(pytest.main([__file__, "-v", "-s"]))
