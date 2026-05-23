"""Unit tests for ojuri.agents.correlator.correlation.

Covers required fields, the discrepancy_type and severity enums, citation
structure, the schema_version literal, max-length ceilings, the
total_discrepancies self-consistency validator, the empty-discrepancies
(zero-discrepancy) valid case, and round-trip / canonical-JSON stability.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest
from pydantic import ValidationError

from ojuri.agents.correlator.correlation import (
    CITATION_EXCERPT_MAX,
    SUMMARY_MAX,
    CorrelationCitation,
    CorrelationDiscrepancy,
    CorrelationReport,
    canonical_json,
    read_correlation_report,
    write_correlation_report,
)
from ojuri.agents.finding import NARRATIVE_MAX


def _mem_cite() -> CorrelationCitation:
    return CorrelationCitation(
        primitive_name="get_memory_pslist",
        output_seq=7,
        excerpt="iCloudDrive.ex (pid 13260, ppid explorer.exe)",
    )


def _disk_cite() -> CorrelationCitation:
    return CorrelationCitation(
        primitive_name="get_registry_autostarts",
        output_seq=2,
        excerpt="OneDrive -> C:\\Users\\fredr\\AppData\\...\\OneDrive.exe",
    )


def _discrepancy() -> CorrelationDiscrepancy:
    return CorrelationDiscrepancy(
        discrepancy_type="process_not_persisted",
        severity="high",
        subject="iCloudDrive.ex (pid 13260)",
        summary="Process live in memory but absent from all autostart sources.",
        detail="iCloudDrive.ex runs under explorer.exe yet matches no HKLM/HKCU "
        "Run key nor scheduled-task action — a non-standard persistence vector.",
        disk_evidence=[_disk_cite()],
        memory_evidence=[_mem_cite()],
    )


def _report(discrepancies=None) -> CorrelationReport:
    discrepancies = [_discrepancy()] if discrepancies is None else discrepancies
    return CorrelationReport(
        case_question="Which memory processes are not persisted on disk?",
        correlator_iteration=1,
        memory_image_path="/cases/rocba/Rocba-Memory/Rocba-Memory.raw",
        evidence_root="/evidence/rocba_test",
        summary="One process runs in memory without a matching disk persistence entry.",
        discrepancies=discrepancies,
        total_discrepancies=len(discrepancies),
    )


# --------------------------------------------------------------------------- #
# Required fields & structure
# --------------------------------------------------------------------------- #
def test_discrepancy_all_required_fields_accepted() -> None:
    d = _discrepancy()
    assert d.discrepancy_type == "process_not_persisted"
    assert d.severity == "high"
    assert d.memory_evidence[0].primitive_name == "get_memory_pslist"
    assert d.disk_evidence[0].output_seq == 2


def test_discrepancy_missing_required_field_rejected() -> None:
    with pytest.raises(ValidationError):
        CorrelationDiscrepancy(
            discrepancy_type="process_not_persisted",
            severity="high",
            # subject missing
            summary="x",
            detail="y",
        )


def test_citation_requires_positive_seq_and_nonempty_excerpt() -> None:
    with pytest.raises(ValidationError):
        CorrelationCitation(primitive_name="get_memory_pslist", output_seq=0, excerpt="x")
    with pytest.raises(ValidationError):
        CorrelationCitation(primitive_name="get_memory_pslist", output_seq=1, excerpt="")


# --------------------------------------------------------------------------- #
# Enums
# --------------------------------------------------------------------------- #
def test_discrepancy_type_enum_constrained() -> None:
    for good in (
        "process_not_persisted",
        "persisted_not_running",
        "timing_mismatch",
        "name_mismatch_resolved",
    ):
        CorrelationDiscrepancy(
            discrepancy_type=good,
            severity="low",
            subject="s",
            summary="m",
            detail="d",
        )
    with pytest.raises(ValidationError):
        CorrelationDiscrepancy(
            discrepancy_type="totally_made_up",
            severity="low",
            subject="s",
            summary="m",
            detail="d",
        )


def test_severity_enum_constrained() -> None:
    for good in ("high", "medium", "low", "informational"):
        CorrelationDiscrepancy(
            discrepancy_type="timing_mismatch",
            severity=good,
            subject="s",
            summary="m",
            detail="d",
        )
    with pytest.raises(ValidationError):
        CorrelationDiscrepancy(
            discrepancy_type="timing_mismatch",
            severity="critical",
            subject="s",
            summary="m",
            detail="d",
        )


# --------------------------------------------------------------------------- #
# Report-level: schema_version literal, max-lengths, total reconciliation
# --------------------------------------------------------------------------- #
def test_schema_version_is_fixed_literal() -> None:
    r = _report()
    assert r.schema_version == "correlation-report-1.0"
    with pytest.raises(ValidationError):
        CorrelationReport(
            schema_version="correlation-report-2.0",
            case_question="q",
            correlator_iteration=1,
            memory_image_path="/x.raw",
            evidence_root="/evidence/x",
            summary="s",
            discrepancies=[],
            total_discrepancies=0,
        )


def test_excerpt_and_summary_max_lengths_enforced() -> None:
    # Citation excerpt ceiling.
    CorrelationCitation(
        primitive_name="get_memory_pslist", output_seq=1, excerpt="x" * CITATION_EXCERPT_MAX
    )
    with pytest.raises(ValidationError):
        CorrelationCitation(
            primitive_name="get_memory_pslist",
            output_seq=1,
            excerpt="x" * (CITATION_EXCERPT_MAX + 1),
        )
    # Discrepancy summary ceiling.
    CorrelationDiscrepancy(
        discrepancy_type="timing_mismatch",
        severity="low",
        subject="s",
        summary="m" * SUMMARY_MAX,
        detail="d",
    )
    with pytest.raises(ValidationError):
        CorrelationDiscrepancy(
            discrepancy_type="timing_mismatch",
            severity="low",
            subject="s",
            summary="m" * (SUMMARY_MAX + 1),
            detail="d",
        )
    # Detail uses the shared NARRATIVE_MAX ceiling.
    CorrelationDiscrepancy(
        discrepancy_type="timing_mismatch",
        severity="low",
        subject="s",
        summary="m",
        detail="d" * NARRATIVE_MAX,
    )
    with pytest.raises(ValidationError):
        CorrelationDiscrepancy(
            discrepancy_type="timing_mismatch",
            severity="low",
            subject="s",
            summary="m",
            detail="d" * (NARRATIVE_MAX + 1),
        )


def test_total_discrepancies_reconciled_to_list_length() -> None:
    # An inflated count is silently reconciled to the actual list length so an
    # agent count slip cannot make the safety-critical report self-contradictory.
    r = _report()
    r_bad_high = CorrelationReport(
        case_question="q",
        correlator_iteration=1,
        memory_image_path="/x.raw",
        evidence_root="/evidence/x",
        summary="s",
        discrepancies=[_discrepancy()],
        total_discrepancies=99,
    )
    assert r_bad_high.total_discrepancies == 1
    r_bad_low = CorrelationReport(
        case_question="q",
        correlator_iteration=1,
        memory_image_path="/x.raw",
        evidence_root="/evidence/x",
        summary="s",
        discrepancies=[],
        total_discrepancies=5,
    )
    assert r_bad_low.total_discrepancies == 0
    assert r.total_discrepancies == 1


# --------------------------------------------------------------------------- #
# Edge cases: empty discrepancies valid; round-trip; canonical bytes
# --------------------------------------------------------------------------- #
def test_zero_discrepancies_is_valid() -> None:
    r = _report(discrepancies=[])
    assert r.total_discrepancies == 0
    assert r.discrepancies == []
    assert r.schema_version == "correlation-report-1.0"


def test_correlation_report_round_trip() -> None:
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "correlations_iter1.json"
        original = _report()
        write_correlation_report(original, path)
        loaded = read_correlation_report(path)
        assert loaded.model_dump() == original.model_dump()


def test_correlation_report_canonical_json_is_sorted_and_compact() -> None:
    r1 = _report()
    r2 = _report()
    assert canonical_json(r1) == canonical_json(r2)
    decoded = json.loads(canonical_json(r1))
    assert list(decoded.keys()) == sorted(decoded.keys())
    # Compact key/value separator (":" not ": "). A content ", " can legitimately
    # appear inside an excerpt, so we check the structural key separator instead.
    assert b'": "' not in canonical_json(r1)


if __name__ == "__main__":
    import sys

    sys.exit(pytest.main([__file__, "-v"]))
