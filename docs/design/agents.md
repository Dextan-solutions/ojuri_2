# Ojuri Agent Design Document

**Version:** 0.2
**Status:** Implemented (Investigator + Auditor + Correlator, three-agent reasoning layer)
**Scope:** Investigator + Auditor + Correlator + bounded self-correction loop, on top of the
existing MCP server (9 forensic primitives across 6 backend strategies) and the
hash-chained audit logger with separately-stored output payloads.

---

## 1. Purpose & Problem Statement

Ojuri's MCP server exposes typed, court-vetted forensic primitives — 9 implemented
in the current build across 6 distinct backend strategies (subprocess+parse for
RegRipper/Volatility, direct-library for pyscca, CSV-mediation for MFTECmd, pure
Python filesystem walk for evidence discovery, pure-Python XML parsing for
scheduled tasks, and Python sqlite3 for browser artefacts). Every call into the
server is recorded into a tamper-evident, hash-chained audit log
(`ojuri.mcp_server.audit`) whose payloads are stored separately under
`outputs/seq-NNN.json` and whose integrity is verified independently by
`scripts/verify_chain.py`.

A single LLM analyst calling those primitives is useful but **not
forensically defensible on its own**: the model can over-claim, mis-cite,
or infer beyond what the tool output actually shows. Digital forensics work
that may end up in court needs *separation of duties* — the entity that
produces conclusions must not be the entity that attests they are supported.
This problem is doubled in scope when memory analysis enters the picture:
*cross-source* claims (memory state vs disk persistence) are more powerful
than either source alone, but they multiply the surface area for
unsupported inference.

This document specifies the **three-agent reasoning layer**:

- An **Investigator** that analyses a case by calling Ojuri MCP primitives
  (now including the memory-resident `get_memory_pslist`) and produces
  structured, citation-bearing `Finding` records.
- An **Auditor** that **cannot call any primitive** and whose sole job is to
  verify each finding's citations against the cryptographic audit log and
  its separately-stored output payloads.
- A **Correlator** (engaged only when a memory image was supplied AND at
  least one finding verified) that also **cannot call any primitive**, but
  whose job is to cross-reference verified memory findings against verified
  disk findings and emit typed `CorrelationDiscrepancy` records. The
  Auditor then runs a **second pass** to verify the Correlator's
  discrepancy citations the same way it verified the Investigator's
  findings.
- A **bounded self-correction loop** that iterates Investigator + Auditor
  until every finding is `VERIFIED` or the iteration budget is exhausted,
  then conditionally invokes the Correlator + Auditor-2 pass.

The design goal is *defensibility by construction*: every conclusion is
traceable to a specific, hash-chained audit-log entry; an independent
agent has attested to that traceability; and every cross-source claim is
itself audited.

---

## 2. Architectural Selection

Five design axes were evaluated. The selected combination:

| Axis | Options considered | Selected |
|------|--------------------|----------|
| Topology | (1) single agent, (2) producer/critic prompt, (3) tool-mediated handoff, (4) **hybrid: three real agents + orchestrator** | **Option 4 (Hybrid)** |
| Auditor access | (A) Auditor shares tools, (B) **Auditor reads audit log + outputs/ only** | **Pattern B** |
| Correlator access | (i) Correlator is a phase of the Investigator, (ii) **Correlator is a third dedicated agent with zero MCP tools** | **Pattern (ii)** |
| Finding format | (1) freeform prose, (2) **structured records with citations** | **Format 2** |
| Convergence | open-ended vs **bounded self-correction + optional correlation pass** | **Bounded** |

**Why Option 4 (Hybrid, now three-agent).** A single agent cannot provide
separation of duties. A pure prompt-level "critic" shares the same context
and tools and is trivially capturable by the producer's framing. *Three*
separately launched agents — coordinated by a deterministic Python
orchestrator that owns iteration, timeouts, and exit codes — give us real
isolation while keeping the control flow auditable and testable without
invoking an LLM. Adding the Correlator as a distinct agent (rather than
expanding the Investigator's responsibilities) preserves the strict
"produce vs. verify" separation that the project's defensibility argument
rests on.

**Why Pattern B (Auditor).** If the Auditor could call the same primitives,
it would be *re-investigating*, not *auditing*. Confining it to the audit
log forces the question that matters in court: *does the recorded evidence
support the claim?* — not *can a second model reach the same conclusion?*
The Auditor was extended in v0.2 to also read the `outputs/seq-NNN.json`
payload files, but only for **verification**: the audit log proves
integrity; the payloads provide the verbatim evidence the Auditor checks
the excerpts against. The Auditor still has zero MCP tools.

**Why Pattern (ii) (Correlator).** Three options were considered when memory
was added: (a) make memory correlation a phase of the Investigator's loop,
(b) embed it in the Auditor's verification step, or (c) dedicate a third
agent. (a) re-mixes "produce" and "audit" responsibilities; (b) overloads
the Auditor with a role it cannot meet (verification is mechanical;
discrepancy reasoning is open-ended). Only (c) preserves the project's
defensibility chain: the Correlator can only reason over *already-verified*
findings, must cite them by audit sequence number, and is itself audited
by the Auditor's second pass. Like the Auditor it has zero MCP tools and
is launched from an empty working directory with `--strict-mcp-config`. It
satisfies the "Find Evil!" starter idea explicitly: *cross-source
discovery whose citations are independently verifiable.*

**Why Format 2.** Free prose cannot be mechanically checked. Structured
`Finding`/`FindingCitation` records (Pydantic, `ojuri/agents/finding.py`)
make "claim → cited audit sequence → excerpt" machine-verifiable and make
the Auditor's verdict per-finding and per-reason-code. The same principle
applies to `CorrelationDiscrepancy`/`CorrelationReport`
(`ojuri/agents/correlation.py`): each discrepancy has `disk_evidence` and
`memory_evidence` citations of the same shape as `FindingCitation`,
allowing the Auditor's second pass to reuse the same verification logic.

**Why bounded self-correction.** Open-ended loops do not terminate
predictably and are unbillable. A hard-capped iteration budget with a
deterministic termination function guarantees the loop halts. The
correlation phase, when engaged, is single-pass — there is no
self-correction loop for the Correlator because it consumes already-verified
inputs and any dispute by the Auditor's second pass is reported as
discrepancy verdicts in the final status, not iterated.

### Component diagram

```
                ┌───────────────────────────────────────────────────────────────┐
                │                       loop.py (orchestrator)                 │
                │   parse_args · pre_flight (evidence-mount + memory-image)    │
                │   get_tool_list · decide_termination · run_correlator        │
                │   write_final_report · exit_code aggregation                 │
                └───────┬──────────────────┬──────────────────┬────────────────┘
                        │                  │                  │
              claude -p │       claude -p  │       claude -p  │
         cwd = repo root│  cwd = EMPTY     │  cwd = EMPTY     │
         (.mcp.json)    │  --strict-mcp-config (zero MCP)     │
                        ▼                  ▼                  ▼
              ┌──────────────────┐ ┌──────────────────┐ ┌──────────────────┐
              │   Investigator   │ │     Auditor      │ │    Correlator    │
              │  MCP tools: YES  │ │  MCP tools: NO   │ │  MCP tools: NO   │
              └────────┬─────────┘ └────────┬─────────┘ └────────┬─────────┘
                       │                    │                    │
              writes   │            reads   │   reads + writes   │   reads
       findings_iterN  │   audit.log +      │   verified         │   correlations_iterN
                       │   outputs/*.json + │   findings +       │
                       │ findings_iterN     │   audit.log +      │
                       │   writes           │   outputs/*.json   │
                       │ verdicts_iterN     │                    │
                       ▼                    ▼                    │
              ┌──────────────────────────────────────┐           │
              │   hash-chained audit.log             │           │
              │   + outputs/seq-NNN.json payloads    │◄──────────┘
              └──────────────────────────────────────┘
                       ▲                              writes
                       │                              correlator_verdicts_iterN
              verify_chain.py (pre-flight                       │
              + post-run independent audit)                     │
                                                                ▼
                                                       (Auditor 2nd pass:
                                                        verifies the
                                                        Correlator's
                                                        citations against
                                                        the same audit.log
                                                        and outputs/)
```

---

## 3. Agent Specifications

### 3.1 Investigator — and the DYNAMIC tool list *(decision)*

The Investigator runs `claude -p "<prompt>"` with the working directory set
to the **repository root**, where `.mcp.json` grants access to the Ojuri MCP
server. Its system prompt lives at
`ojuri/agents/investigator/system_prompt.md`.

**The tool list is dynamic, not hardcoded.** The system prompt contains a
`{TOOL_LIST}` template variable. At launch the orchestrator's
`get_tool_list()` introspects the running server module's `list_tools()`
handler (`ojuri.mcp_server.server.list_tools`) and formats one line per
tool — name, input-schema parameter names, and the first sentence of the
tool description — then substitutes it into the prompt via
`build_investigator_prompt()`.

Consequence: **adding a new primitive to `server.py` automatically updates
the Investigator's prompt** on the next run. There is no second place to
edit, so the prompt cannot silently drift from the server's real
capabilities. This was validated through the additions of
`get_user_autostarts`, `get_userassist`, `get_scheduled_tasks`,
`get_browser_artifacts`, `get_memory_pslist`, and the
`list_evidence_artefacts` discovery primitive — none required edits to the
Investigator's system prompt template.

The Investigator must, for every claim, emit a `Finding` with: a
`FindingClaim` (id `F-NNN`, summary, detail, confidence), **≥1**
`FindingCitation` (audit sequence number, tool name, output path, ≤200-char
excerpt), the iteration it was produced in, and an optional `prior_disputed`
list naming the verdicts it addresses.

**Mandatory discovery-first protocol.** The Investigator's system prompt
mandates a first call to `list_evidence_artefacts` to discover what artefacts
exist at the evidence root (users, hives, prefetch directory, MFT file,
tasks directory, browser profiles). The Investigator must not hardcode
paths or assume a specific user exists; all downstream primitive calls
chain off the discovery output. This makes the Investigator robust across
evidence with different user layouts and avoids hallucinated paths.

### 3.2 Auditor — isolation via SUBPROCESS, not the Task tool *(decision)*

The Auditor's no-tool-access constraint is **architecturally enforced, not
prompt-instructed.** It is launched with `claude -p` where:

1. the working directory is a fresh **empty** directory
   (`/tmp/ojuri_auditor_<pid>_<iter>`) that contains **no `.mcp.json`**, and
2. the command passes **`--strict-mcp-config`** with no `--mcp-config`,
   which means *zero* MCP servers are loaded regardless of any
   discoverable configuration.

This is a deliberate change from an earlier sketch that used an in-process
"Task tool" sub-agent. A prompt-instructed or same-process critic can be
induced to "just check this one thing with a tool". Subprocess isolation
removes the capability entirely: the Auditor process has no MCP transport,
so there is nothing to misuse. The Auditor is granted **read-only**
filesystem reach to the audit log directory and the output directory via
`--add-dir`; that grants no MCP tools.

The Auditor reads **three** locations — `audit.log`, the run's
`outputs/seq-NNN.json` files, and `findings_iterN.json` — and writes
exactly one: `verdicts_iterN.json`. Its system prompt is at
`ojuri/agents/auditor/system_prompt.md`. It also computes the SHA-256 of
`audit.log` and records it as `audit_log_hash` in the verdict report — any
review-time mismatch between this hash and the on-disk log surfaces
tampering between the Auditor's read and the reviewer's read.

The addition of `outputs/seq-NNN.json` payloads to the Auditor's read set
(introduced when MCP outputs became unbounded and could no longer be
inlined in the audit log) **does not weaken** the no-tool guarantee — the
payloads are flat JSON files, accessed via the same OS-level read
permission as the audit log. They are not MCP tools and are not callable.

### 3.3 Correlator — third agent for cross-source discovery *(decision)*

The Correlator runs only when (a) `--memory-image` was supplied to the
orchestrator AND (b) at least one finding was VERIFIED in the final
iteration of the main loop. If either condition fails, the correlation
phase is skipped (with a status note in the final report).

It runs `claude -p "<prompt>"` with the **same isolation pattern as the
Auditor**: empty working directory (`/tmp/ojuri_correlator_<pid>_<iter>`),
`--strict-mcp-config`, no `--mcp-config`. **Zero MCP tools, by
construction.** Its system prompt lives at
`ojuri/agents/correlator/system_prompt.md`.

**Inputs (read-only via `--add-dir`):**
- `findings_iterN.json` (final iteration's findings, after filter to
  VERIFIED only — disputed findings cannot be used to make cross-source
  claims)
- `verdicts_iterN.json` (the verdicts that established which findings are
  VERIFIED)
- `audit.log` and `outputs/seq-NNN.json` payloads (same as the Auditor —
  used to ground the discrepancy citations)

**Output:** `correlations_iterN.json` — a `CorrelationReport` whose
`discrepancies` array contains zero or more `CorrelationDiscrepancy`
records, each typed by `discrepancy_type` (`process_not_persisted`,
`persisted_not_running`, `timing_mismatch`, `name_mismatch_resolved`) and
severity, with `disk_evidence` and `memory_evidence` citations of the same
`FindingCitation` shape used by the Investigator. The Correlator's
`summary` field is a prose explanation of what was checked, what was found,
and what was deliberately scoped out (e.g. mechanisms not covered by the
current primitive set: shell:startup shortcuts, Winlogon Shell/Userinit,
COM/CLSID hijacks, full Services ImagePath enumeration).

**Auditor's second pass.** Immediately after the Correlator writes its
report, the orchestrator runs a second `claude -p` invocation of the
Auditor — same isolation pattern — pointed at the `correlations_iterN.json`
file. The second pass uses the same citation-checking logic: for every
discrepancy, every cited `output_seq` is opened, the cited excerpt is
matched against the recorded payload, and the discrepancy is marked
VERIFIED or DISPUTED. Result: `correlator_verdicts_iterN.json`. This file
mirrors the schema of `verdicts_iterN.json`.

**The 15-byte EPROCESS.ImageFileName quirk.** Volatility 3's
`windows.pslist` reads process names from the Windows kernel
`EPROCESS.ImageFileName` field, which is a fixed 15-byte buffer; names
longer than 15 bytes are truncated. The Correlator's matching logic
handles this: a memory-side process name matches a disk-side basename if
the disk name **starts with** the memory name (after the truncation
point). When a correlation succeeds only because of truncation accounting,
the Correlator emits an INFORMATIONAL `name_mismatch_resolved`
discrepancy so the analyst trusts the positive correlation despite the
quirk. Confirmed empirically with `iCloudDrive.ex` → `iCloudDrive.exe`,
`iCloudPhotos.e` → `iCloudPhotos.exe`,
`ApplePhotoStre` → `ApplePhotoStreams.exe`.

### 3.4 Verdicts

Per finding (or per discrepancy in the Auditor's second pass) the Auditor
returns one of:

- **VERIFIED** — citation exists, is accurate, is sufficient, and the
  reasoning is a defensible inference.
- **DISPUTED** — at least one check fails; a structured `VerdictReason`
  (`missing_citation`, `citation_mismatch`, `claim_beyond_evidence`,
  `contradictory_tools`, `incoherent_reasoning`, `missing_tool_call`) plus
  detail is mandatory (schema-enforced: non-VERIFIED requires reasons).
- **INSUFFICIENT** — tools were called but produced no evidence relevant
  to the claim.

---

## 4. The Self-Correction Loop & MAX_ITERATIONS *(decision)*

The orchestrator (`ojuri/agents/loop.py`, `main()`) runs:

```
parse_args
  → _validate_evidence_root_is_mounted  (pre-flight: Users/Windows/$MFT)
  → _validate_memory_image_size         (pre-flight: ≥100 MB if --memory-image)
  → _validate_memory_image_parseable    (pre-flight: vol windows.info, 300 s)
  → pre_flight                          (independent chain-integrity verify)
  → get_tool_list
for iteration in 1..max_iterations:
    build_investigator_prompt → run_investigator → read_findings_report
    (zero findings ⇒ inconclusive, break)
    build_auditor_prompt → run_auditor → read_audit_report
    should_terminate, reason = decide_termination(...)
    print status; break if should_terminate
# Correlation phase (only if --memory-image and ≥1 verified finding)
if args.memory_image and any(v.verdict == VERIFIED for v in final_verdicts):
    build_correlator_prompt → run_correlator → read_correlation_report
    if discrepancies > 0:
        build_auditor2_prompt → run_auditor → read_correlator_verdicts
write_final_report → aggregate exit code
```

**Iteration budget.** `MAX_ITERATIONS` resolution order:

1. CLI flag `--max-iterations` (highest precedence),
2. environment variable `OJURI_MAX_ITERATIONS`,
3. `DEFAULT_MAX_ITERATIONS = 3`.

The resolved value is then **hard-capped at `MAX_ITERATIONS_HARD_CAP = 10`
by the orchestrator**, regardless of what was requested, and floored at 1.
This guarantees termination even under a misconfigured environment. The
correlation phase is **single-pass** (no iteration budget) — it produces
zero or one `CorrelationReport` followed by zero or one second-pass
verdict file.

**Termination function** (`decide_termination`) is pure and unit-testable:

| Condition | Result |
|-----------|--------|
| every verdict `VERIFIED` | `(True, "success")` |
| any `DISPUTED`/`INSUFFICIENT`, `iteration < max` | `(False, "continue")` |
| any `DISPUTED`/`INSUFFICIENT`, `iteration == max` | `(True, "inconclusive")` |

**Pre-flight.** Three pre-flight checks run **before any Claude subprocess
is spawned**, all exiting with code `EXIT_INCONCLUSIVE = 2` and an
analyst-facing error message on failure:

1. **Evidence-mount check** (`_validate_evidence_root_is_mounted`) — the
   directory at `--evidence-root` must contain at least one canonical
   Windows marker (`Users/`, `Windows/`, or `$MFT`). A stale/empty
   FUSE-released mountpoint passes the directory-exists check but is
   empty; without this guard the Investigator wastes a full Claude run
   discovering "nothing".

2. **Memory size check** (`_validate_memory_image_size`, only if
   `--memory-image`) — file must be ≥ `OJURI_MIN_MEMORY_IMAGE_BYTES`
   (default 100 MB). Real Windows memory dumps are RAM-sized; anything
   smaller is overwhelmingly likely to be wrong.

3. **Memory parseability probe** (`_validate_memory_image_parseable`, only
   if `--memory-image` and `OJURI_SKIP_MEMORY_PROBE` is unset) — run
   `vol windows.info` with a 300 s timeout. If Volatility cannot parse the
   image, the memory primitive cannot either; surfacing the error here
   costs ~10 s on a warm symbol cache vs. ~12 min wasted on the agent run.

Then `pre_flight()` runs `scripts/verify_chain.py` against the run's
`audit.log`. On the very first run no log exists yet (no MCP calls have
been made), so verification is trivially satisfied. On subsequent runs a
broken chain aborts the loop — Ojuri will not reason over an audit log it
cannot prove intact.

**Timeouts & exit codes.** Investigator 1800 s, Auditor 600 s, Correlator
1800 s (matches Investigator — it analyses comparable volumes of data),
all enforced via `asyncio.wait_for`; the child is killed on overrun.

| Code | Meaning |
|------|---------|
| 0 | success — all verdicts VERIFIED (and, when correlation engaged, all discrepancies VERIFIED) |
| 2 | inconclusive — budget exhausted with DISPUTED/INSUFFICIENT, OR pre-flight rejected the evidence/memory inputs |
| 3 | audit log invalid (pre-flight chain verifier failed) |
| 4 | investigator timeout |
| 5 | auditor timeout |
| 6 | configuration error (unparseable agent output / missing server) |
| 7 | correlator timeout |

Final exit code aggregates BOTH finding verdicts and correlation verdicts:
any DISPUTED in either layer downgrades the run from `0/success` to
`2/inconclusive`.

---

## 5. Confidence Downgrade — Option A *(decision)*

When the Auditor disputes a finding, the Investigator has **three** ways to
respond on the next iteration, not two:

1. call additional MCP primitives to gather the missing evidence,
2. revise the claim to match what the evidence actually supports, **or**
3. **downgrade the finding's `confidence` to `low`** with a detailed
   explanation in the `detail` field (**Option A**).

The Investigator may **never delete a finding** to escape scrutiny —
findings are revised, downgraded, or replaced, never silently dropped.

Crucially, **a downgraded finding is still audited.** Lowering confidence is
not a way to bypass the Auditor; the Auditor still issues a verdict on the
low-confidence claim, and the final report surfaces the confidence level of
every finding. This models real forensic practice: an analyst is allowed to
say "this is weak but worth recording" — provided they say so explicitly and
it is still checked. Option A keeps weak-but-real signals in the record
instead of forcing a binary keep/escalate choice that would otherwise
pressure the Investigator into over-claiming.

The Correlator has no equivalent downgrade path — discrepancies are typed
records, not confidence-graded claims. If the Auditor's second pass disputes
a discrepancy citation, that discrepancy appears as `verdict: DISPUTED` in
`correlator_verdicts_iterN.json` and the final exit code reflects the
dispute. The Correlator does not iterate.

---

## 6. Data Contracts

All schemas are Pydantic v2, `extra="forbid"`, with canonical JSON encoding
(`sort_keys=True`, compact separators, `ensure_ascii=False`) that **matches
`ojuri.mcp_server.audit`** so any report can be hashed with the same
canonicalisation as the audit log. Human-readable on-disk form is the same
JSON with `indent=2` and a trailing newline (byte-stable, sorted keys).

**`ojuri/agents/finding.py`**
- `FindingCitation(audit_sequence ≥1, tool_name, relevant_output_path,
  excerpt ≤200)`
- `FindingClaim(finding_id =~ ^F-\d{3}$, summary 1–200, detail 1–2000,
  confidence ∈ {high,medium,low})`
- `Finding(claim, citations ≥1, iteration_produced ≥1, prior_disputed=[])`
- `FindingsReport(case_question 1–500, iteration ≥1, timestamp_utc,
  findings, final=False)`
- helpers: `model_validate_json`, `canonical_json`,
  `write_findings_report`, `read_findings_report`

**`ojuri/agents/auditor_verdict.py`**
- `VerdictReason(code ∈ 6-value enum, detail 1–500,
  audit_entries_examined=[])`
- `FindingVerdict(finding_id, verdict ∈ {VERIFIED,DISPUTED,INSUFFICIENT},
  reasons=[], iteration ≥1)` — validator: non-VERIFIED ⇒ reasons non-empty
- `AuditReport(iteration ≥1, timestamp_utc, verdicts, overall ∈
  {all_verified,some_disputed,insufficient_evidence}, audit_log_hash)` —
  validator: `audit_log_hash` is exactly `sha256:<64-hex>` (71 chars)
- helpers: `model_validate_json`, `canonical_json`, `write_audit_report`,
  `read_audit_report`

**`ojuri/agents/correlation.py`** *(new in v0.2)*
- `CitationEvidence(primitive_name, output_seq ≥1, excerpt ≤500)` — same
  shape as `FindingCitation`, kept distinct in name to make
  Correlator citations identifiable in the schema
- `CorrelationDiscrepancy(discrepancy_type ∈ {process_not_persisted,
  persisted_not_running, timing_mismatch, name_mismatch_resolved},
  severity ∈ {high,medium,low,informational}, subject, summary, detail,
  disk_evidence=[], memory_evidence=[])` — schema docstring records the
  15-byte EPROCESS truncation in the `subject` field semantics
- `CorrelationReport(schema_version="correlation-report-1.0", case_question,
  correlator_iteration ≥1, memory_image_path, evidence_root, summary,
  discrepancies)` — single-pass, no per-iteration self-correction; the
  Auditor's second pass writes a separate `AuditReport` (not embedded)

---

## 7. Operational Notes & Testing

**Setup.** `scripts/setup_agents.sh` installs the prompts into Claude Code
config locations: the Investigator prompt becomes `.claude/CLAUDE.md`; the
Auditor prompt is placed at `.claude/agents/auditor.md`; the Correlator
prompt is placed at `.claude/agents/correlator.md`.

**Invocation.**

```bash
python -m ojuri.agents.loop \
    --question "What persistence is configured?" \
    --evidence-id case_001 \
    --evidence-root /evidence/case_001 \
    --output analysis/case_001/ \
    [--memory-image /path/to/memory.raw] \
    [--max-iterations 3]
```

The orchestrator routes MCP audit records for the run to
`<output>/audit.log` (via `OJURI_AUDIT_LOG` in the Investigator's
environment) so the pre-flight verifier, the Auditor, and the Correlator
observe the same chain. Per-call output payloads land in
`<output>/outputs/seq-NNN.json`. The final artefacts are `findings.json`
(`final=True`), `correlations_iterN.json` (if engaged),
`correlator_verdicts_iterN.json` (if engaged), and `status.json`.

**Claude Code CLI assumptions — verified against `claude --help`
(v2.1.143):**

1. `claude -p "<prompt>"` takes the prompt as a positional argument; the
   system prompt is supplied by `.claude/CLAUDE.md` (Investigator) /
   `.claude/agents/auditor.md` (Auditor) / `.claude/agents/correlator.md`
   (Correlator), with `--system-prompt`/`--append-system-prompt` available
   if needed.
2. `-p/--print` prints one response and **exits cleanly** (does not await
   further input).
3. `.mcp.json` is auto-discovered from the working directory; running the
   Auditor or Correlator from an empty directory **plus
   `--strict-mcp-config`** yields genuinely zero MCP tools.

If a future Claude Code release changes any of these, `loop.py` already
falls back to parsing the structured stdout envelope
(`--output-format json`) for the report JSON; the contract is "the agent
either writes the target file or prints the report JSON".

**Tests.**

- `tests/unit/test_finding_schema.py` — required fields, ≥1 citation,
  `F-NNN` pattern, confidence enum, round-trip, canonical-JSON byte
  stability.
- `tests/unit/test_auditor_verdict_schema.py` — non-VERIFIED requires
  reasons, mixed verdicts, reason-code enum, `audit_log_hash` format.
- `tests/unit/test_correlation_schema.py` — discrepancy types, severity
  enum, disk/memory evidence required, schema-version literal, round-trip.
- `tests/unit/test_loop_correlator.py` — orchestrator's correlation-phase
  branching: engaged when memory + verified findings, skipped otherwise;
  Auditor's second pass timing; final exit code aggregation across both
  layers.
- `tests/unit/test_loop_preflight.py` — evidence-mount check accepts/rejects
  by marker presence; clear error message.
- `tests/unit/test_loop_memory_preflight.py` — memory size check, Volatility
  probe path (mocked subprocess), env-var bypasses, all failure paths.
- `tests/integration/test_agent_loop.py` — three scenarios (single-iteration
  success, two-iteration self-correction, max-iterations inconclusive) with
  `asyncio.create_subprocess_exec` mocked. **No real Claude Code is
  invoked.**
- `tests/integration/test_correlator_e2e.py` — full three-agent loop end to
  end against the Rocba memory image and disk evidence. ~12 minutes,
  excluded from the default test run (`--deselect`), included in
  pre-submission verification.

Current count: **191 unit + 1 integration test passing**. All schema and
loop tests pass, and the pre-existing forensic-primitive and audit-log
test suite continues to pass unchanged.

---

*End of Ojuri Agent Design Document v0.2.*
