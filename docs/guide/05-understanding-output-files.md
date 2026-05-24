# Understanding the Output Files

After an Ojuri run, your `--output` directory contains a handful of files. This guide explains what each one is, what it contains, and how to read it. Every example uses real output from a verified Rocba run.

If you haven't run Ojuri yet, see [`03-your-first-investigation.md`](03-your-first-investigation.md) first.

---

## Table of contents

1. [Directory layout](#1-directory-layout)
2. [`findings.json` — the final report](#2-findingsjson--the-final-report)
3. [`findings_iter1.json` — Investigator's working output](#3-findings_iter1json--investigators-working-output)
4. [`verdicts_iter1.json` — Auditor's verdicts](#4-verdicts_iter1json--auditors-verdicts)
5. [`correlations_iter1.json` — Correlator's discrepancies (3-agent only)](#5-correlations_iter1json--correlators-discrepancies-3-agent-only)
6. [`correlator_verdicts_iter1.json` — Auditor's 2nd pass](#6-correlator_verdicts_iter1json--auditors-2nd-pass)
7. [`audit.log` — the hash-chained log](#7-auditlog--the-hash-chained-log)
8. [`outputs/seq-NNN.json` — per-call payloads](#8-outputsseq-nnnjson--per-call-payloads)
9. [`status.json` — the summary](#9-statusjson--the-summary)
10. [How files relate to each other](#10-how-files-relate-to-each-other)
11. [Useful queries with jq](#11-useful-queries-with-jq)

---

## 1. Directory layout

A complete output directory from a 3-agent run looks like this:

```
/tmp/practice_case_analysis/
├── audit.log                            ← hash-chained log of every primitive call
├── findings.json                        ← final headline report
├── findings_iter1.json                  ← Investigator's iteration 1 output
├── verdicts_iter1.json                  ← Auditor's verdicts for iteration 1
├── correlations_iter1.json              ← Correlator's discrepancies (3-agent only)
├── correlator_verdicts_iter1.json       ← Auditor's verdicts on correlations
├── status.json                          ← run summary
└── outputs/
    ├── seq-001.json                     ← raw payload from MCP call #1
    ├── seq-002.json                     ← raw payload from MCP call #2
    ├── ...
    └── seq-NNN.json
```

If your run was disk-only (no `--memory-image`), the correlation files won't be there. If you ran multiple iterations (`--max-iterations 2` or more), you'll have `findings_iter2.json`, `verdicts_iter2.json`, etc.

All files are JSON (or JSONL for `audit.log`). You can read them with any text editor, with `jq`, or by piping through `python -m json.tool` for indented output.

---

## 2. `findings.json` — the final report

This is the **headline output.** When the run completes successfully, `findings.json` contains the verified findings. It's the same content as the last iteration's `findings_iter*.json` plus a wrapper indicating finality.

### Structure

```json
{
  "case_question": "Identify any processes running in memory that are not configured via standard persistence mechanisms on disk.",
  "iteration": 1,
  "timestamp_utc": "2026-05-23T15:12:09Z",
  "final": true,
  "findings": [
    {
      "claim": {
        "finding_id": "F-001",
        "summary": "...",
        "detail": "...",
        "confidence": "high"
      },
      "citations": [
        {
          "audit_sequence": 3,
          "tool_name": "get_registry_autostarts",
          "relevant_output_path": "entries",
          "excerpt": "..."
        }
      ],
      "iteration_produced": 1
    }
  ]
}
```

### Key fields

| Field | Meaning |
|---|---|
| `case_question` | The question you asked at the CLI |
| `iteration` | Which iteration produced the final result |
| `final` | `true` when this is the final report (vs. the per-iteration files where it's `false`) |
| `findings` | List of findings — each has a `claim` and `citations` |

### Each finding's structure

| Field | Meaning |
|---|---|
| `claim.finding_id` | Unique identifier (F-001, F-002, ...) |
| `claim.summary` | One-sentence statement of what was found |
| `claim.detail` | Longer explanation with supporting reasoning |
| `claim.confidence` | `high` / `medium` / `low` |
| `citations` | List of pointers to specific audit-log entries (see [§7](#7-auditlog--the-hash-chained-log)) |
| `iteration_produced` | Which iteration first produced this finding |

### Each citation's structure

| Field | Meaning |
|---|---|
| `audit_sequence` | The `sequence` number of the audit log entry being cited (N maps to `outputs/seq-NNN.json`) |
| `tool_name` | Which MCP primitive produced the cited evidence |
| `relevant_output_path` | Which field in the output payload to look at (e.g. `entries`, `processes`, `tasks`) |
| `excerpt` | A short verbatim slice of the cited evidence |

The Auditor uses these fields to verify each claim against the actual stored output.

---

## 3. `findings_iter1.json` — Investigator's working output

The Investigator writes this at the end of each iteration. The structure is identical to `findings.json` except `final: false`.

If you ran with `--max-iterations 1` and all findings verified, `findings_iter1.json` and `findings.json` will have the same findings (the orchestrator just re-writes the final version with `final: true`).

If you ran with `--max-iterations 3`, you'll see `findings_iter1.json`, `findings_iter2.json`, `findings_iter3.json` — each is the Investigator's attempt that iteration. The Auditor's verdicts (next section) tell you which findings persisted across iterations and which were dropped or revised.

---

## 4. `verdicts_iter1.json` — Auditor's verdicts

The Auditor writes one of these per iteration. It reads `findings_iter*.json`, verifies each citation, and produces a verdict for each finding.

### Real example (Rocba run)

```json
{
  "iteration": 1,
  "timestamp_utc": "2026-05-23T15:13:30Z",
  "verdicts": [
    {
      "finding_id": "F-001",
      "verdict": "VERIFIED",
      "reasons": [],
      "iteration": 1
    },
    {
      "finding_id": "F-002",
      "verdict": "VERIFIED",
      "reasons": [],
      "iteration": 1
    }
  ],
  "overall": "all_verified",
  "audit_log_hash": "sha256:71edb1d7de26f4b93cb555159c05d89335a5cb3aa3135e7ff3897ab963414e14"
}
```

### Key fields

| Field | Meaning |
|---|---|
| `verdicts` | One entry per finding, with `verdict` and optional `reasons` |
| `overall` | Summary: `all_verified` if every finding verified, `partial_verified` if some disputed |
| `audit_log_hash` | SHA-256 of the audit log at the time the Auditor read it — proves the Auditor saw an untampered log |

### Each verdict

| Field | Meaning |
|---|---|
| `finding_id` | Matches a `finding_id` in `findings_iter*.json` |
| `verdict` | `VERIFIED` or `DISPUTED` |
| `reasons` | If disputed, an array of `{summary, detail}` explaining why. Empty if verified. |
| `iteration` | Which iteration this verdict was issued in |

### When a finding is DISPUTED

You'll see something like:

```json
{
  "finding_id": "F-003",
  "verdict": "DISPUTED",
  "reasons": [
    {
      "summary": "Citation mismatch.",
      "detail": "Finding F-003 cited get_user_autostarts seq-4 with excerpt 'GoogleChrome=...', but outputs/seq-004.json contains no entry matching that name. The cited excerpt does not appear in the recorded output."
    }
  ],
  "iteration": 1
}
```

The Auditor names the specific failure and points at the file you can check yourself. **A disputed finding is the system working, not a problem.** It means the Investigator made a claim the evidence didn't support, and the Auditor caught it.

---

## 5. `correlations_iter1.json` — Correlator's discrepancies (3-agent only)

If you provided `--memory-image`, the Correlator runs after the Auditor and produces this file: a typed list of memory↔disk discrepancies.

### Top-level structure

```json
{
  "schema_version": "correlation-report-1.0",
  "case_question": "Identify any processes running in memory that are not configured via standard persistence mechanisms on disk.",
  "correlator_iteration": 1,
  "memory_image_path": "/cases/rocba/Rocba-Memory/Rocba-Memory.raw",
  "evidence_root": "/evidence/rocba_test",
  "summary": "Cross-referenced the live process set...",
  "discrepancies": [
    ...
  ]
}
```

The `summary` field is the Correlator's full prose explanation of what it found and what it deliberately scoped out. Worth reading — it tells you what was checked and what wasn't.

### Each discrepancy

```json
{
  "discrepancy_type": "process_not_persisted",
  "severity": "high",
  "subject": "iCloudServices (pid 12756)",
  "summary": "iCloudServices.exe is running under fredr's explorer.exe but matches no autostart, RunOnce, HKLM Run, or scheduled-task entry on disk.",
  "detail": "iCloudServices (pid 12756, ppid 7464=explorer.exe, create 2020-11-11T08:14:14Z, exit null) is alive at capture and started within seconds of fredr's logon...",
  "disk_evidence": [
    {
      "primitive_name": "get_user_autostarts",
      "output_seq": 4,
      "excerpt": "fredr NTUSER.DAT entries: msedge _service_run; com.squirrel.Teams.Teams; GoogleDriveFS; GoogleDriveSync; OneDrive -- no Apple/iCloud entry."
    },
    {
      "primitive_name": "get_registry_autostarts",
      "output_seq": 3,
      "excerpt": "HKLM Run total_entries 2: GrpConv (grpconv -o); SecurityHealth -- no Apple/iCloud entry."
    }
  ],
  "memory_evidence": [
    {
      "primitive_name": "get_memory_pslist",
      "output_seq": 2,
      "excerpt": "iCloudServices pid 12756 ppid 7464 create 2020-11-11T08:14:14+00:00 exit null."
    }
  ]
}
```

### Key fields

| Field | Meaning |
|---|---|
| `discrepancy_type` | `process_not_persisted` / `persisted_not_running` / `timing_mismatch` / `name_mismatch_resolved` |
| `severity` | `high` / `medium` / `low` / `informational` |
| `subject` | Short identifier (process name + PID, or autostart entry) |
| `summary` | One-sentence description |
| `detail` | Full explanation with reasoning |
| `disk_evidence` | Citations to disk-side primitive outputs that support the discrepancy |
| `memory_evidence` | Citations to memory-side primitive outputs |

### Discrepancy types in plain English

- `process_not_persisted` (HIGH) — running in memory, no on-disk persistence found. The smoking gun.
- `persisted_not_running` (MEDIUM) — configured on disk to start, but no live process. Could be benign (transient setup) or noteworthy.
- `timing_mismatch` (LOW/MEDIUM) — process start time doesn't match what disk evidence suggests.
- `name_mismatch_resolved` (INFORMATIONAL) — match succeeded only after handling the 15-byte EPROCESS name truncation. Surfaced so you know the correlation worked despite the quirk.

See [`01-concepts.md`](01-concepts.md) §8 for more on what each type means.

---

## 6. `correlator_verdicts_iter1.json` — Auditor's 2nd pass

When the Correlator runs, the Auditor immediately runs a **second pass** to verify each discrepancy's citations. This file has the same structure as `verdicts_iter1.json` (above) — `finding_id` here refers to discrepancies (F-001, F-002, ... in the order they appear in `correlations_iter1.json`).

Why the second pass: the Correlator makes new claims, so those claims also need verification. Every discrepancy must cite real entries in the audit log, and the Auditor checks each one.

In the Rocba demo this file showed `7/7 VERIFIED, overall: all_verified` — every cross-source discrepancy was anchored to verifiable evidence.

---

## 7. `audit.log` — the hash-chained log

This is the **immutable record** of every MCP primitive call the Investigator made. Each line is a JSON object (this is a JSONL file — one JSON per line, not one JSON for the whole file).

### Real example record

```json
{
    "input_hash": "sha256:d7ec1a1006cc0e714ed7050fd95bbdcea4ad26826756d8d20350cda23709f786",
    "output_hash": "sha256:74502270bc37b34e3ac55fafdb270b1813b64120e68d85e3e322d691b5c52a60",
    "previous_record_hash": "sha256:0000000000000000000000000000000000000000000000000000000000000000",
    "sequence": 1,
    "this_record_hash": "sha256:5755b682f0ec026afbed6ad15dfa59aa3c473d7770508d83338a630c07f59e7d",
    "timestamp_utc": "2026-05-23T15:09:33.336485+00:00",
    "tool_name": "list_evidence_artefacts"
}
```

### Key fields

| Field | Meaning |
|---|---|
| `sequence` | 1, 2, 3, … — the order in which this MCP call happened. Used by citations and to find the matching `outputs/seq-NNN.json`. |
| `tool_name` | Which primitive was called |
| `timestamp_utc` | When the call was logged |
| `input_hash` | SHA-256 of the canonical JSON of the input that was passed to the primitive |
| `output_hash` | SHA-256 of the canonical JSON of the output that was returned |
| `previous_record_hash` | The previous record's `this_record_hash` (all zeros for record 1 — the chain starts here) |
| `this_record_hash` | SHA-256 of THIS record's content (excluding `this_record_hash` itself) |

### How to read it manually

```bash
# Show just the call sequence and tool names
cat /tmp/practice_case_analysis/audit.log | jq -r '"\(.sequence)\t\(.tool_name)"'

# Show one specific record
sed -n '3p' /tmp/practice_case_analysis/audit.log | python -m json.tool
```

`python -m json.tool` works on a single line but **not** on the whole file (because it's JSONL, not JSON). Pipe through `jq` instead for whole-file queries.

### How to verify the chain

You don't compute these hashes by hand. Use the standalone verifier:

```bash
python scripts/verify_chain.py /tmp/practice_case_analysis/audit.log
```

See [`04-verifying-the-audit-chain.md`](04-verifying-the-audit-chain.md) for full details.

### What's NOT in audit.log

The actual primitive outputs (registry entries, process lists, etc.) are **not** in the audit log. Only their hashes are. The full outputs live in `outputs/seq-NNN.json` (next section). This keeps the audit log small and easy to verify.

---

## 8. `outputs/seq-NNN.json` — per-call payloads

For each audit log record, the actual primitive output is stored in `outputs/seq-NNN.json` (zero-padded to three digits: `seq-001.json`, `seq-002.json`, ...).

The hash of the file's raw bytes equals the `output_hash` in the corresponding audit log record. If anyone modifies the file, `verify_chain.py` catches it (exit code 4 — see [`04-verifying-the-audit-chain.md`](04-verifying-the-audit-chain.md)).

### Real example (`outputs/seq-001.json` for `list_evidence_artefacts`)

```json
{
  "browser_profiles": [
    {
      "browser": "edge",
      "profile_path": "/evidence/rocba_test/Users/fredr/AppData/Local/Microsoft/Edge/User Data/Default",
      "username": "fredr"
    },
    {
      "browser": "chrome",
      "profile_path": "/evidence/rocba_test/Users/fredr/AppData/Local/Google/Chrome/User Data/Default",
      "username": "fredr"
    }
  ],
  "evidence_root": "/evidence/rocba_test",
  "mft_files": ["/evidence/rocba_test/$MFT"],
  "prefetch_directories": ["/evidence/rocba_test/Windows/Prefetch"],
  "primitive_name": "list_evidence_artefacts",
  "summary": {
    "browser_profiles": 2,
    "mft_files": 1,
    "prefetch_directories": 1,
    "system_hives": 5,
    "tasks_directories": 1,
    "users": 2
  },
  "system_hives": [ ... ],
  "user_profiles": [ ... ]
}
```

The exact structure depends on which primitive produced it. The first field `primitive_name` (a Literal in the schema) tells you which one.

### Why outputs are stored separately

Two reasons:

1. **Audit log stays small.** Hashes are 32 bytes each, but real outputs can be megabytes (especially `get_mft_timeline`, which dumps the entire NTFS file table). The audit log is the immutable chain; the outputs are the payload.
2. **Citation verification is precise.** When the Auditor verifies a citation like "see seq-4, excerpt 'GoogleDriveFS = ...'", it reads `outputs/seq-004.json` and checks whether that exact excerpt appears. The audit log doesn't need to carry the payload — the payload file does.

### Permissions

Output payload files are written with regular permissions (`rw-rw-r--`). The filesystem doesn't make them read-only on its own. Tamper-evidence comes from the cryptographic hash in `audit.log` — if you modify a payload, the verifier catches it.

(Some shells, like SIFT's default bash configuration, set `noclobber` which prevents accidentally overwriting a file with redirection. This is a shell safety feature, not enforcement.)

---

## 9. `status.json` — the summary

A small file at the top of the output directory. Useful for scripts that need a one-glance summary.

### Real example

```json
{
  "evidence_findings_count": 6,
  "final_report": "/tmp/correlator_debug/rocba_e2e/findings.json",
  "iterations_run": 1,
  "status": "success",
  "timestamp_utc": "2026-05-23T15:22:27.384472+00:00"
}
```

### Key fields

| Field | Meaning |
|---|---|
| `status` | `success` or `inconclusive` |
| `iterations_run` | How many iterations of Investigator + Auditor ran |
| `evidence_findings_count` | How many findings are in the final report |
| `final_report` | Path to `findings.json` |
| `timestamp_utc` | When the run completed |

In CI / automation, you can read `status.json` to check whether a run succeeded without parsing the full findings file.

---

## 10. How files relate to each other

Putting it all together:

```
Run starts
  │
  ├─ Pre-flight: validates inputs, no files written yet
  │
  ├─ Iteration 1:
  │   ├─ Investigator runs
  │   │    └─ for each primitive call:
  │   │         ├─ appends record to audit.log
  │   │         └─ writes outputs/seq-NNN.json
  │   ├─ Investigator writes findings_iter1.json (with citations to audit_sequence numbers)
  │   ├─ Auditor reads findings_iter1.json + audit.log + outputs/
  │   ├─ Auditor verifies each citation
  │   └─ Auditor writes verdicts_iter1.json
  │
  ├─ (If --memory-image and at least one verified finding:)
  │  Correlation phase:
  │   ├─ Correlator reads findings_iter1.json + verdicts_iter1.json + audit.log + outputs/
  │   ├─ Correlator writes correlations_iter1.json
  │   ├─ Auditor's second pass reads correlations + audit.log + outputs/
  │   └─ Auditor writes correlator_verdicts_iter1.json
  │
  ├─ Final report:
  │   ├─ findings.json written (= last iteration's findings, with final:true)
  │   └─ status.json written
  │
  └─ Done
```

The audit log + outputs/ are the **source of truth.** Every claim in `findings.json` cites them by sequence number. The verdicts files are external attestations. You can rebuild everything else from the audit log + outputs (and the original case question).

To independently audit a finding:

1. Open `findings.json`, find the claim you want to check
2. Note the citations — each has `audit_sequence: N` and an `excerpt`
3. Open `outputs/seq-NNN.json`
4. Search for the excerpt
5. Verify it appears in context that supports the claim

That's exactly what the Auditor does, and you can do it yourself.

---

## 11. Useful queries with jq

`jq` is a command-line JSON processor (install with `sudo apt install jq` if needed). Some handy one-liners:

### List every primitive call

```bash
cat /tmp/practice_case_analysis/audit.log | jq -r '"\(.sequence)\t\(.tool_name)"'
```

### Count how many of each primitive was called

```bash
cat /tmp/practice_case_analysis/audit.log | jq -r '.tool_name' | sort | uniq -c
```

### Show all VERIFIED findings' summaries

```bash
jq -r '.findings[] | select(.claim) | .claim.summary' \
    /tmp/practice_case_analysis/findings.json
```

### Show all DISPUTED findings with reasons

```bash
jq '.verdicts[] | select(.verdict == "DISPUTED")' \
    /tmp/practice_case_analysis/verdicts_iter1.json
```

### Show all HIGH-severity discrepancies

```bash
jq '.discrepancies[] | select(.severity == "high")' \
    /tmp/practice_case_analysis/correlations_iter1.json
```

### Show the citations for one specific finding (e.g. F-003)

```bash
jq '.findings[] | select(.claim.finding_id == "F-003") | .citations' \
    /tmp/practice_case_analysis/findings.json
```

### List the seq files in numerical order

```bash
ls /tmp/practice_case_analysis/outputs/ | sort -V
```

---

## What's next

- [`04-verifying-the-audit-chain.md`](04-verifying-the-audit-chain.md) — using `verify_chain.py` to prove the audit log wasn't tampered with
- [`06-troubleshooting.md`](06-troubleshooting.md) — common errors during runs *(coming soon)*
- [`01-concepts.md`](01-concepts.md) — back to plain-English concepts if any term wasn't clear
- [`docs/architecture/ARCHITECTURE.md`](../architecture/ARCHITECTURE.md) — the technical specification of every output file
