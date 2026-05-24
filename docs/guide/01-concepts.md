# Ojuri Concepts — Plain English

This guide explains every important Ojuri concept in plain English, with examples. If you've read the [README](../../README.md) and the technical terms left you wanting more clarity, you're in the right place.

If you want the deep technical design, see [`ARCHITECTURE.md`](../architecture/ARCHITECTURE.md). This document is for understanding *what* Ojuri does and *why* it works, not the implementation details.

---

## Table of contents

1. [The problem Ojuri solves](#1-the-problem-ojuri-solves)
2. [The four layers](#2-the-four-layers)
3. [The three agents](#3-the-three-agents)
4. [MCP — the trust boundary](#4-mcp--the-trust-boundary)
5. [What "typed primitives" actually means](#5-what-typed-primitives-actually-means)
6. [The hash-chained audit log](#6-the-hash-chained-audit-log)
7. [What "citations" mean](#7-what-citations-mean)
8. [What "discrepancies" mean](#8-what-discrepancies-mean)
9. [The 15-byte EPROCESS quirk](#9-the-15-byte-eprocess-quirk)
10. [Pre-flight checks](#10-pre-flight-checks)
11. [Why this design is defensible](#11-why-this-design-is-defensible)
12. [Where to read more](#12-where-to-read-more)

---

## 1. The problem Ojuri solves

When investigators look at a Windows computer that's been compromised, they ask questions like:

- "What programs were set to start automatically?"
- "What files did the user open recently?"
- "What was running in memory when the system was captured?"
- "Did anything suspicious happen on Tuesday night?"

Answering these questions traditionally requires an expert running many specialized tools (RegRipper, Volatility, MFTECmd, and so on), then writing up what they found.

Recently, people have been using AI agents (like Claude or ChatGPT) to do this work faster. The agents read the case question, run forensic tools, and report findings.

**The problem:** every existing DFIR AI agent gives the AI direct access to a shell — meaning the AI can run any command on the operating system. The only thing stopping the AI from doing damage is a written instruction telling it not to. When the AI gets confused or makes mistakes (which they do), that written instruction isn't enough.

There's a second problem too. AI agents can *make things up*. They can write a beautiful, confident-sounding report whose facts aren't actually in the evidence. In forensic work — especially work that might end up in court — this is a problem. We need to be able to prove every claim came from the evidence, not from the AI's imagination.

**Ojuri solves both problems** by changing the architecture: the AI cannot run arbitrary commands at all (only typed, read-only forensic operations), and every claim it makes is verified by a second AI against a tamper-evident audit log.

---

## 2. The four layers

Ojuri is built as four layers. Think of them like floors of a building:

```
   ┌─────────────────────────────────┐
   │  REASONING LAYER  (top floor)   │   ← The AI agents (untrusted)
   ├─────────────────────────────────┤
   │  CAPABILITY LAYER (trust gate)  │   ← Typed forensic tools
   ├─────────────────────────────────┤
   │  BACKEND LAYER    (mechanics)   │   ← Real DFIR tools (RegRipper, etc)
   ├─────────────────────────────────┤
   │  EVIDENCE LAYER   (foundation)  │   ← Read-only disk + memory mounts
   └─────────────────────────────────┘
```

### Reasoning Layer (top — where the AI lives)

Three AI agents (Investigator, Auditor, Correlator — explained in the next section). They have **no shell access**. They can't write to disk except in approved locations. They can't modify evidence. They can only ask the layer below for typed forensic operations.

We treat this layer as **untrusted**. The AI might make mistakes. The whole system is designed assuming the AI will sometimes be wrong.

### Capability Layer (middle — the trust boundary)

This is a fixed menu of 9 forensic operations the AI can ask for. Things like:

- "Give me the autostart entries for user `fredr`"
- "Give me the list of running processes from this memory image"
- "Give me the browser download history"

Each operation has a strict format. The AI can't pass random shell commands. The AI can't get back random text. Everything is structured.

This layer is the **trust gate**. Below it is real DFIR tooling. Above it is the AI. The gate makes sure only safe, read-only operations cross.

Every operation that goes through this layer gets written to the **audit log** before the AI sees the result.

### Backend Layer (lower — the actual mechanics)

The Capability Layer doesn't do the forensic work itself. It delegates to *backend modules* that call real DFIR tools:

- RegRipper (`rip.pl`) for Windows registry parsing
- pyscca (Python library) for Prefetch files
- MFTECmd for the NTFS Master File Table
- Python's standard library for SQLite (browser history) and XML (Scheduled Tasks)
- Volatility 3 for memory analysis

These are the tools forensic investigators have used for years. They're well-known, well-tested, and trusted in court.

### Evidence Layer (foundation — the read-only mount)

The actual disk image (e.g. an E01 file from EnCase) and optional memory file. They're mounted in a way the operating system enforces as read-only. The AI literally cannot write to evidence even if it tried to — the kernel rejects the write.

This is the strongest safety guarantee: **physics, not policy**. The AI doesn't have to be trusted not to damage evidence. The OS makes damage impossible.

---

## 3. The three agents

Ojuri has three AI agents. Each runs in its own subprocess and has a different job.

### The Investigator

**What it does:** reads the case question (like "what persistence mechanisms exist for the user accounts?"), decides which forensic primitives to call, calls them, and writes up findings.

**What it can access:** the 9 forensic primitives, plus permission to write its findings to a file.

**What it cannot access:** shell, internet, evidence directly. It can only ask the Capability Layer for things.

**Example workflow:**

1. Reads question: "What persistence mechanisms exist?"
2. First call (mandatory): `list_evidence_artefacts(/evidence/my_case)` — discovers what's on this volume
3. Sees there are two user profiles (fredr, srl-h). Calls `get_user_autostarts` for each.
4. Calls `get_registry_autostarts` for the HKLM hive.
5. Calls `get_scheduled_tasks` for the Tasks directory.
6. Writes findings to `findings_iter1.json` with citations.

Each call is logged to the audit chain before the Investigator sees the output.

### The Auditor

**What it does:** reads the Investigator's findings and verifies every citation against the audit log. Marks each finding VERIFIED or DISPUTED.

**What it can access:** read access to the audit log and the output files. Permission to write its verdicts.

**What it cannot access:** any forensic primitive. It has zero MCP tools. By design, it cannot investigate — it can only check the Investigator's work.

**Example workflow:**

1. Reads `findings_iter1.json` — finds 5 findings, each with citations
2. For each finding's citation (e.g. "see seq-4 of the audit log, line saying 'GoogleDriveFS=...'"):
   - Opens `audit.log`, finds entry #4
   - Opens `outputs/seq-004.json` (the actual tool output)
   - Checks: does the cited line actually appear?
3. Marks the finding VERIFIED if yes, DISPUTED if no
4. Writes verdicts to `verdicts_iter1.json`

If the Auditor disputes a finding, the Investigator gets another chance (up to `--max-iterations` iterations) to correct or remove that finding. After max iterations, any still-disputed findings are reported as such.

### The Correlator

**What it does:** when a memory image was provided, this third agent cross-references the verified memory findings with the verified disk findings. It looks for mismatches — things running in memory that aren't configured on disk, or things configured on disk that aren't running. Emits typed "discrepancy" records.

**What it can access:** read access to the verified findings, the audit log, and the output files. Permission to write its discrepancy report.

**What it cannot access:** any forensic primitive (same as the Auditor).

**Example workflow:**

1. Reads `findings_iter1.json` and `verdicts_iter1.json`, filters to only VERIFIED findings
2. Sees in memory: `iCloudDrive.ex` running under `explorer.exe`, started at boot+22 seconds
3. Searches disk findings for ANY autostart entry mentioning iCloud — none found
4. Records a `process_not_persisted` discrepancy with citations to both memory (the running process) and disk (the autostart lists that lack iCloud)
5. Writes the report to `correlations_iter1.json`

Then the Auditor runs a **second pass** to verify the Correlator's citations the same way it verified the Investigator's. This produces `correlator_verdicts_iter1.json`.

### Why three agents instead of one big one?

**Separation of duties.** The entity producing conclusions should not be the entity attesting that they're well-supported. Same principle that keeps the same accountant from auditing the books they wrote.

If we let the Investigator self-audit, the verification has no independent value. The Auditor has zero tool access by design — it cannot investigate, only check.

The Correlator is similarly limited: it can only reason across already-verified facts. It cannot introduce new claims that weren't audited.

---

## 4. MCP — the trust boundary

MCP stands for **Model Context Protocol**, an open standard for connecting AI models to external tools. Think of it as a vocabulary the AI can use to ask for things.

Ojuri has an MCP server. The AI (Claude Code) is an MCP client. They communicate through this protocol — the AI asks for a tool, the server runs it and returns the result.

**Why MCP is the trust boundary:**

- The AI cannot bypass MCP. If the operation isn't in MCP's list, the AI cannot do it.
- MCP defines strict input/output shapes (called "schemas") for each operation. The AI cannot pass arbitrary text — only validated inputs that match the schema.
- The MCP server runs in a separate process. Even if the AI tried to exploit it, the OS process boundary protects the rest of the system.

In Ojuri, MCP exposes exactly 9 operations. The AI can call those 9 and nothing else.

---

## 5. What "typed primitives" actually means

A "primitive" in Ojuri is one of the 9 forensic operations exposed via MCP. "Typed" means each one has a strict, defined input and output shape.

**Example: `get_user_autostarts`**

Input shape:

```json
{
  "ntuser_hive_path": "/evidence/my_case/Users/fredr/NTUSER.DAT"
}
```

Input validation enforces:

- The field must be present
- The value must be a string
- The value must be an absolute path
- The value must not contain shell metacharacters (no `;`, `|`, `&`, etc.)
- The file must exist

If the AI submits an input that fails validation, the primitive rejects it with an error before any backend code runs.

Output shape:

```json
{
  "primitive_name": "get_user_autostarts",
  "ntuser_hive_path": "/evidence/my_case/Users/fredr/NTUSER.DAT",
  "total_entries": 5,
  "user_autostarts": [
    {
      "value_name": "GoogleDriveFS",
      "command": "C:\\Program Files\\Google\\Drive File Stream\\GoogleDriveFS.exe",
      "mechanism": "HKCU\\...\\Run",
      "hive_source": "/evidence/my_case/Users/fredr/NTUSER.DAT",
      "username": "fredr"
    }
  ]
}
```

The output is always this exact shape. The AI knows what to expect. The Auditor knows what to verify.

**Why this matters:**

Compare to a shell-based agent: the agent might run `regripper -p run ...` and get back free-form text. The text might be slightly different on different versions. The agent might misread it. Errors propagate quietly.

With typed primitives: the input is validated before the tool runs. The output is structured and predictable. The AI cannot get back something unexpected. The Auditor can verify against a known shape.

---

## 6. The hash-chained audit log

Every time the AI calls a primitive, Ojuri writes a record to `audit.log`. Each record looks roughly like:

```json
{
  "sequence_number": 4,
  "timestamp_utc": "2026-05-23T15:13:30Z",
  "tool_name": "get_user_autostarts",
  "input_hash": "sha256:abc123...",
  "output_hash": "sha256:def456...",
  "previous_hash": "sha256:111aaa..."
}
```

The key field is `previous_hash` — the SHA-256 hash of the previous log entry. This is the same idea blockchains use.

**Why this matters:**

If anyone tampers with an earlier log entry — changes a value, deletes a row, inserts a fake one — every subsequent hash breaks.

Worked example:

Suppose someone tries to insert a fake entry between entries 3 and 4:

```
entry 1: hash A
entry 2: hash B, prev = A  ✓
entry 3: hash C, prev = B  ✓
fake:    hash X, prev = C   ← attacker inserts this
entry 4: hash D, prev = C   ← entry 4 still references C, not X
```

The fake entry doesn't break the chain on its own — but if the attacker wants entry 4 to refer to the fake, they have to recompute entry 4's hash. And that breaks entry 5's reference. And so on. Tampering becomes computationally infeasible.

**The actual outputs are NOT in `audit.log`.** Only their hashes. The actual JSON output of each call is in `outputs/seq-NNN.json` (e.g. `outputs/seq-004.json`).

The audit log keeps a hash of each output. If the output file is tampered with, the hash no longer matches the audit log, and we can detect the tampering.

**How to verify:**

After a run, any reviewer can independently verify the chain:

```bash
python scripts/verify_chain.py /tmp/my_case_analysis/audit.log
# Expected output: PASS — chain verified, all output payloads match recorded hashes
```

This script reads the audit log, re-computes every hash, and checks every output payload's hash. If any tampering occurred — to the log itself, or to any payload file — the script fails.

This is what makes Ojuri "forensically defensible by construction." The audit log is the immutable record of what the AI did, and you can prove it hasn't been altered.

---

## 7. What "citations" mean

When the Investigator writes a finding, it doesn't just state a conclusion. It includes one or more **citations** — pointers to specific entries in the audit log that support the claim.

**Example finding:**

```json
{
  "finding_id": "F-001",
  "summary": "GoogleDriveFS is configured to autostart for user fredr.",
  "detail": "fredr's NTUSER.DAT hive contains a Run-key entry GoogleDriveFS pointing to C:\\Program Files\\Google\\Drive File Stream\\GoogleDriveFS.exe.",
  "citations": [
    {
      "audit_sequence": 4,
      "tool_name": "get_user_autostarts",
      "relevant_output_path": "outputs/seq-004.json",
      "excerpt": "GoogleDriveFS = C:\\Program Files\\Google\\Drive File Stream\\GoogleDriveFS.exe"
    }
  ]
}
```

The citation tells the Auditor: "go to the output of audit-log entry #4 (which was a `get_user_autostarts` call), and look for the line `GoogleDriveFS = ...`."

**The Auditor's verification:**

1. Opens the audit log, finds entry #4.
2. Confirms entry #4 was indeed a `get_user_autostarts` call (it should be).
3. Opens `outputs/seq-004.json`.
4. Checks: does the excerpt `GoogleDriveFS = C:\\Program Files\\Google\\Drive File Stream\\GoogleDriveFS.exe` actually appear in that file?
5. If yes → **VERIFIED**.
6. If no → **DISPUTED** with reason `citation_mismatch`.

**Why this is the heart of defensibility:**

Without citations, the AI's findings would be "trust me." With citations, the AI says "trust me *and check*" — and the Auditor does check. Every single claim is anchored to a specific audit-log entry. Reviewers can independently verify the chain. The AI cannot hallucinate without being caught.

---

## 8. What "discrepancies" mean

When a memory image is provided, the Correlator agent runs after the Investigator+Auditor pass. It produces **CorrelationDiscrepancy** records — these are findings about *mismatches* between memory state and disk state.

There are four discrepancy types:

### `process_not_persisted` (HIGH severity)

**Plain English:** "This process is running in memory, but nothing on disk explains why it's running."

**Example from the Rocba case:**

- Memory shows `iCloudDrive.ex` running, parent process `explorer.exe`, started 22 seconds after boot
- The disk artifacts (HKLM Run, HKCU Run for both users, scheduled tasks) contain NO entry pointing to iCloud anywhere
- The Correlator emits a `process_not_persisted` discrepancy

**Why it matters:**

- Could be benign (manually started, or persisted via a mechanism we don't query like shell:startup shortcuts)
- Could be malicious (an injected payload, a stealth backdoor)
- Either way, worth a human analyst's attention

### `persisted_not_running` (MEDIUM severity)

**Plain English:** "This is configured to start on disk, but we don't see it running in memory."

**Example:**

- Disk says `OneDriveSetup` is in srl-h's RunOnce key
- Memory shows no `OneDriveSetup.exe` process

**Why it matters:**

- Could be benign (one-shot programs that ran and exited)
- Could indicate a removed binary, disabled entry, or anomaly

### `timing_mismatch` (LOW/MEDIUM severity)

**Plain English:** "The process started in memory at a time that doesn't match the disk evidence pattern."

Lower priority — usually informational.

### `name_mismatch_resolved` (INFORMATIONAL)

**Plain English:** "We managed to correlate this process to a disk entry, but only after accounting for the 15-byte name truncation Windows applies."

This is surfaced so the analyst knows the correlation succeeded *despite* a quirk.

---

## 9. The 15-byte EPROCESS quirk

You'll see references to this in the docs and code. Worth understanding.

When Windows runs a process, the kernel records the program's name in a structure called `EPROCESS`. The `ImageFileName` field in that structure is a fixed **15-byte buffer**.

This means **long process names get truncated** when read from memory:

- `Teams.exe` (9 bytes) → `Teams.exe` (intact)
- `OneDrive.exe` (12 bytes) → `OneDrive.exe` (intact)
- `iCloudDrive.exe` (15 bytes including the null) → `iCloudDrive.ex` (truncated!)
- `iCloudPhotos.exe` (16 bytes) → `iCloudPhotos.e` (truncated!)
- `ApplePhotoStreams.exe` (21 bytes) → `ApplePhotoStre` (truncated!)

This is a kernel-level constraint, not Volatility's fault. Any tool that reads `EPROCESS.ImageFileName` from a Windows memory image will see truncated names for long programs.

**Why the Correlator must handle this:**

When the Correlator looks for matching configuration on disk, it sees the truncated name from memory but the full name on disk. It must match these correctly:

- Memory says `iCloudDrive.ex`
- Disk would say `iCloudDrive.exe`

The Correlator's matching logic accounts for this: a memory name matches an on-disk basename if the disk name **starts with** the memory name (after the truncation point).

When a match succeeds *only because of truncation accounting*, the Correlator emits a `name_mismatch_resolved` discrepancy — letting the analyst know the correlation worked despite the truncation.

---

## 10. Pre-flight checks

Ojuri's orchestrator runs **before any AI subprocess is spawned**, validating the inputs:

### Evidence root check

The mount must contain `Users/`, `Windows/`, or `$MFT` — these are canonical Windows NTFS markers. If your `--evidence-root` doesn't have any of them, the mount has probably dropped (FUSE locks release on system suspend). The orchestrator stops immediately with:

```
Evidence root /evidence/my_case appears empty or not a Windows volume.
Likely cause: the FUSE/loopback mount has released (system suspend,
long idle, or fusermount -u). Remount with:
    sudo ~/ojuri/scripts/open_evidence.sh <evidence-id> <path-to-image>
Then re-run.
```

Cost: 0 seconds. Cost saved: 5-15 minutes of wasted Claude API time.

### Memory image checks (two stages, when `--memory-image` is provided)

**Stage 1 — size check:** Real Windows memory dumps are RAM-sized (at least several GB). A file smaller than 100 MB is almost certainly wrong — a corrupted download, a placeholder, or the wrong file. The orchestrator rejects with a clear error.

Threshold configurable via `OJURI_MIN_MEMORY_IMAGE_BYTES` environment variable.

**Stage 2 — Volatility probe:** Run `vol windows.info` against the image with a 300-second timeout. If Volatility can't parse it, no agent can. The orchestrator rejects immediately with the exact command tried and the error.

Cost: 10 seconds on a warm symbol cache, up to 5 minutes on a cold first run. Cost saved: 12+ minutes of wasted Claude API time on an unparseable image.

The probe can be bypassed via `OJURI_SKIP_MEMORY_PROBE=1` for environments without Volatility (or to skip an already-known-good image).

### Why these checks matter

A typical Ojuri run costs $1-3 in Claude API credit. The pre-flight checks catch the most common operational errors (mount dropped, wrong file, missing tools) before that money is spent. Their failure messages tell the analyst exactly what to do.

---

## 11. Why this design is defensible

Putting it all together, here's why Ojuri's findings are "defensible by construction":

**1. The AI cannot do destructive operations.**

- No shell access
- Only 9 typed, read-only forensic primitives
- Evidence is mounted read-only at the kernel level — the OS literally prevents writes
- Findings file location is restricted; outputs and audit log go to controlled paths

**2. Every operation is recorded and tamper-evident.**

- Every primitive call writes a hash-chained entry to `audit.log`
- Each entry hashes the previous one — tampering breaks the chain
- The actual tool output is stored separately in `outputs/seq-NNN.json` with its hash in the audit log
- `verify_chain.py` can independently confirm no tampering occurred

**3. Every claim is cited and independently verified.**

- The Investigator must cite specific audit-log entries for every finding
- The Auditor (a separate AI agent with NO tool access) verifies each citation against the actual recorded output
- Disputed citations are flagged, not surfaced as truth
- The Correlator's discrepancies are themselves audited by the Auditor's second pass

**4. The system is robust to AI mistakes.**

- The Auditor is designed to disagree. In the Rocba demo, the Auditor disputed 1 of 5 findings — exactly what we want: not a rubber-stamp
- After max iterations, any still-disputed claims are reported as DISPUTED, not silently dropped
- Pre-flight checks catch operational errors before any AI is spawned

**5. The audit trail is independently reviewable.**

- A reviewer who didn't run the analysis can verify the entire audit chain offline
- The reviewer can read the citations and check them against the outputs themselves
- The reviewer doesn't need to trust Ojuri's word — they have the cryptographic proof

In court, "the AI said so" is not enough. With Ojuri, the report is "the AI said so, here are the cryptographically-anchored sources, here is the independent verifier showing no tampering, here is the second AI's confirmation that every citation is real."

That's defensibility.

---

## 12. Where to read more

- **Architecture deep dive:** [`docs/architecture/ARCHITECTURE.md`](../architecture/ARCHITECTURE.md) — the full technical design (1000+ lines). Covers every primitive, every backend strategy, every layer in detail.
- **Decision log:** [`docs/architecture/DECISIONS.md`](../architecture/DECISIONS.md) — append-only record of every architectural decision and why we made it.
- **Agent design (technical):** [`docs/design/agents.md`](../design/agents.md) — the technical agent design doc (Investigator + Auditor + Correlator details, message flow, schemas).
- **Installation troubleshooting:** [`docs/guide/02-installation.md`](02-installation.md) *(coming soon)*
- **Step-by-step first investigation:** [`docs/guide/03-your-first-investigation.md`](03-your-first-investigation.md) *(coming soon)*
- **Verifying the audit chain:** [`docs/guide/04-verifying-the-audit-chain.md`](04-verifying-the-audit-chain.md) *(coming soon)*
- **Understanding output files:** [`docs/guide/05-understanding-output-files.md`](05-understanding-output-files.md) *(coming soon)*
- **Common errors and fixes:** [`docs/guide/06-troubleshooting.md`](06-troubleshooting.md) *(coming soon)*
- **Per-tool platform support and install commands:** [`REQUIREMENTS.md`](../../REQUIREMENTS.md)
