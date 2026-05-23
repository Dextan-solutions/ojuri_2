"""Cross-source correlation records for Ojuri's Correlator agent.

The Correlator runs AFTER the Auditor has verified the Investigator's
findings, and ONLY when a memory image was supplied. It reasons purely
across sources: it compares the *verified* runtime evidence
(`get_memory_pslist`) against the *verified* disk-persistence evidence
(registry/user autostarts, scheduled tasks, …) and emits typed
`CorrelationDiscrepancy` records.

Like a `FindingClaim`, every discrepancy cites its supporting facts by
`primitive_name` + output sequence number, so the Auditor can verify a
`CorrelationReport` with exactly the same payload-level mechanism it uses for
findings (read `outputs/seq-{N:03d}.json`, navigate, compare the excerpt). The
Correlator therefore inherits the audit chain's defensibility without any tool
access of its own.

Encoding rules mirror `finding.py`:
  * Human-readable storage  -> JSON, sort_keys=True, indent=2 (stable on disk).
  * Canonical (for hashing) -> JSON, sort_keys=True, separators=(",", ":"),
    ensure_ascii=False. Matches ojuri.mcp_server.audit so a report can be hashed
    with the same canonicalisation as the audit log.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ojuri.agents.finding import NARRATIVE_MAX

# A short identifier/summary excerpt — kept tight because it is a structured
# pointer into a payload, not free narrative.
CITATION_EXCERPT_MAX = 300
# A discrepancy summary is one sentence; bounded but not as tight as an id.
SUMMARY_MAX = 500


class CorrelationCitation(BaseModel):
    """Reference to a fact from an audited source primitive.

    Mirrors FindingCitation's role but is keyed by primitive_name + output_seq
    so the Auditor can resolve it to outputs/seq-{output_seq:03d}.json and
    confirm the excerpt is genuinely present.
    """

    model_config = ConfigDict(extra="forbid")

    primitive_name: str = Field(
        ...,
        min_length=1,
        description='Source primitive, e.g. "get_user_autostarts", "get_memory_pslist".',
    )
    output_seq: int = Field(
        ..., ge=1, description="Audit sequence whose outputs/seq-N.json holds the fact."
    )
    excerpt: str = Field(
        ...,
        min_length=1,
        max_length=CITATION_EXCERPT_MAX,
        description="Short excerpt of the relevant fact (verbatim from the payload).",
    )


class CorrelationDiscrepancy(BaseModel):
    """One cross-source discrepancy between memory and disk."""

    model_config = ConfigDict(extra="forbid")

    discrepancy_type: Literal[
        "process_not_persisted",
        "persisted_not_running",
        "timing_mismatch",
        "name_mismatch_resolved",
    ] = Field(..., description="The category of cross-source observation.")
    severity: Literal["high", "medium", "low", "informational"] = Field(
        ..., description="Analyst-facing severity of the discrepancy."
    )
    subject: str = Field(
        ...,
        min_length=1,
        max_length=SUMMARY_MAX,
        description='Short identifier, e.g. "iCloudDrive.ex (pid 13260)".',
    )
    summary: str = Field(
        ...,
        min_length=1,
        max_length=SUMMARY_MAX,
        description="One-sentence description of the discrepancy.",
    )
    detail: str = Field(
        ...,
        min_length=1,
        max_length=NARRATIVE_MAX,
        description="Full cross-source explanation and reasoning.",
    )
    disk_evidence: list[CorrelationCitation] = Field(
        default_factory=list,
        description="Citations into disk-source primitives (autostarts, tasks, …).",
    )
    memory_evidence: list[CorrelationCitation] = Field(
        default_factory=list,
        description="Citations into memory-source primitives (get_memory_pslist).",
    )


class CorrelationReport(BaseModel):
    """The Correlator's full output for one iteration."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["correlation-report-1.0"] = "correlation-report-1.0"
    case_question: str = Field(..., min_length=1, max_length=NARRATIVE_MAX)
    correlator_iteration: int = Field(
        ..., ge=1, description="Which iteration of correlation produced this report."
    )
    memory_image_path: str = Field(
        ..., min_length=1, description="The memory image that anchored the correlation."
    )
    evidence_root: str = Field(..., min_length=1, description="Disk evidence root.")
    summary: str = Field(
        ...,
        min_length=1,
        max_length=NARRATIVE_MAX,
        description="High-level overview of the cross-source correlation.",
    )
    discrepancies: list[CorrelationDiscrepancy] = Field(default_factory=list)
    total_discrepancies: int = Field(
        ..., ge=0, description="Count of discrepancies (must equal len(discrepancies))."
    )

    @model_validator(mode="after")
    def _total_matches_list(self) -> "CorrelationReport":
        # Self-consistency guarantee: an agent count slip cannot make the report
        # internally contradictory (and cannot crash parsing of the orchestrator's
        # most safety-critical output). We reconcile to the actual list length.
        actual = len(self.discrepancies)
        if self.total_discrepancies != actual:
            object.__setattr__(self, "total_discrepancies", actual)
        return self


def model_validate_json(raw: str | bytes) -> CorrelationReport:
    """Top-level helper: parse raw JSON into a validated CorrelationReport."""
    return CorrelationReport.model_validate_json(raw)


def canonical_json(report: CorrelationReport) -> bytes:
    """Canonical byte encoding for hashing. Matches ojuri.mcp_server.audit."""
    return json.dumps(
        report.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def write_correlation_report(report: CorrelationReport, path: Path) -> None:
    """Write a CorrelationReport as human-readable, byte-stable JSON."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(
        report.model_dump(mode="json"),
        sort_keys=True,
        indent=2,
        ensure_ascii=False,
    )
    path.write_text(text + "\n", encoding="utf-8")


def read_correlation_report(path: Path) -> CorrelationReport:
    """Read and validate a CorrelationReport from disk."""
    return CorrelationReport.model_validate_json(
        Path(path).read_text(encoding="utf-8")
    )
