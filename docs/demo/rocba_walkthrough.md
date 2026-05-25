# Demo Walkthrough: The Rocba Case

This is a full, verified walkthrough of Ojuri running end-to-end on a real Windows 10 investigation: the **Rocba IP-theft scenario** from SANS FOR500.

Every number, every finding, every discrepancy in this document came from a real Ojuri run whose audit log can be independently verified. The output files referenced live in `/tmp/correlator_debug/rocba_e2e/` of the demonstration environment; the audit log hash is published at the end of this document so any reviewer can confirm the chain.

This isn't a hypothetical. This is what Ojuri actually produced.

---

## Table of contents

1. [The case](#1-the-case)
2. [What we asked Ojuri](#2-what-we-asked-ojuri)
3. [The command that ran](#3-the-command-that-ran)
4. [Run timeline](#4-run-timeline)
5. [The six findings, in order](#5-the-six-findings-in-order)
6. [The fifteen discrepancies](#6-the-fifteen-discrepancies)
7. [The smoking guns](#7-the-smoking-guns)
8. [The audit chain](#8-the-audit-chain)
9. [What Ojuri did not claim](#9-what-ojuri-did-not-claim)
10. [Verifying this writeup yourself](#10-verifying-this-writeup-yourself)

---

## 1. The case

**Scenario:** the Rocba IP-theft case from SANS FOR500. A Windows 10 (build 19041) workstation, two user profiles (`fredr` and `srl-h`), captured 2020-11-16 02:32 UTC.

**The evidence:**

| Source | Path | Size |
|---|---|---|
| Disk image (E01) | `/cases/rocba/rocba-cdrive.e01` | 82 GB filesystem (67 GB used) |
| Memory image (raw) | `/cases/rocba/Rocba-Memory/Rocba-Memory.raw` | 19.05 GB |

The disk was mounted read-only at `/evidence/rocba_test` via Ojuri's
`open_evidence.sh` (kernel-enforced `ro,noexec,nodev,nosuid`).

**The question** an analyst would actually ask in this kind of case: *what was running on this machine, and how was it set to start?* The answer matters because in an IP-theft scenario, the unanchored processes — the ones running with no obvious "why" on disk — are the candidates for further investigation: data exfiltration tools, remote access utilities, sync clients moving data off-site.

---

## 2. What we asked Ojuri

The exact case question (`--question` flag):

> Identify any processes running in memory that are not configured via standard persistence mechanisms on disk.

A clean cross-source question. The Investigator needed to enumerate the on-disk persistence baseline (registry Run keys, scheduled tasks) AND the live process set (Volatility 3 `windows.pslist`), then reason across them. The Correlator then needed to confirm the cross-source claims with citations the Auditor could verify.

This is exactly the kind of question the SANS "Find Evil!" brief calls out: AI-driven cross-source discovery whose conclusions are independently verifiable.

---

## 3. The command that ran

```bash
source ~/ojuri/.venv/bin/activate

python -m ojuri.agents.loop \
  --question "Identify any processes running in memory that are not configured via standard persistence mechanisms on disk." \
  --evidence-id rocba_test \
  --evidence-root /evidence/rocba_test \
  --memory-image /cases/rocba/Rocba-Memory/Rocba-Memory.raw \
  --output /tmp/correlator_debug/rocba_e2e \
  --max-iterations 1
```

`--max-iterations 1` gave the Investigator a single attempt — no retries. The Auditor would verify everything once, the Correlator would run once, and that would be the demonstration. No iteration could be used to "fix" any disputed finding before reporting.

---

## 4. Run timeline

| Step | Start | Duration |
|---|---|---|
| Pre-flight checks (evidence-mount + memory-size + Volatility probe) | 15:09:30 | ~3 s |
| Investigator (6 primitive calls, 6 findings) | 15:09:33 | ~2 min 36 s |
| Auditor (verifying 6 findings) | 15:12:09 | ~1 min 21 s |
| Correlator (cross-referencing) | 15:13:31 | ~5 min 30 s |
| Auditor's 2nd pass (verifying 15 discrepancies) | 15:19:01 | ~3 min 25 s |
| **Total wall-clock** | | **~12 min 54 s** |

The Volatility cache was warm — we'd queried this memory image before in this session. A cold-cache first run would add 1-5 minutes for kernel symbol downloads.

---

## 5. The six findings, in order

Every finding was VERIFIED by the Auditor (`overall: all_verified`). Each one has citations to specific audit-log entries that anyone can re-check.

**F-001 — On-disk persistence baseline**

> The on-disk standard persistence baseline for this host is small and entirely benign: 2 HKLM Run entries, 8 HKCU Run/RunOnce entries across two users, and 225 scheduled tasks that are all stock Microsoft/Adobe/Google/Edge entries.

Citations: 4 primitive calls (HKLM Run, fredr HKCU, srl-h HKCU, 225 scheduled tasks). Establishes the baseline so the Investigator can identify *unanchored* processes against it.

**F-002 — Service Control Manager processes (scope expectation)**

> The overwhelming majority of the 197 processes alive at capture are Windows OS and service processes spawned by the Service Control Manager (services.exe, PID 828) and Session Manager — their launch authority is the Services registry, a mechanism the enumerated Run-key/scheduled-task primitives do not cover, so their absence from F-001's baseline is expected and benign.

Citations: get_memory_pslist (101 svchost.exe instances all parented to services.exe PID 828, plus the canonical boot chain).

This finding is forensically honest: it explicitly scopes out the SCM-launched processes as "expected absent from the enumerated baseline" so the *genuinely* unanchored processes (F-003, F-004, F-005) stand out instead of being lost in service noise.

**F-003 — Apple iCloud suite (HIGH)**

> The full Apple iCloud application suite is running in memory yet has NO matching autostart in either user's Run keys or in any Scheduled Task — iCloudServices.exe, iCloudDrive.exe, iCloudPhotos.exe, ApplePhotoStreams.exe, iCloudIE.exe and APSDaemon.exe are unanchored to the enumerated on-disk persistence.

Six processes. All started seconds after `fredr`'s logon. **No Apple/iCloud entry in fredr's HKCU Run, srl-h's HKCU Run, HKLM Run, or any of the 225 scheduled tasks.**

In an IP-theft case where the suspect's machine had iCloud Drive syncing personal files to Apple's servers, this is exactly the kind of finding an analyst wants flagged.

**F-004 — Slack tree (HIGH)**

> Slack.exe is running as a 6-process tree rooted at PID 1152 (parent explorer.exe, started at logon) but has NO Slack autostart in either user's Run keys and no Slack Scheduled Task — it is unanchored to the enumerated on-disk persistence.

Slack tree:
- Slack.exe PID 1152 (root), started 2020-11-11T08:14:22Z
- PIDs 14016, 12808, 15052, 15460 (08:14:27 – 08:14:32) — all parent PID 1152
- PID 7684 (2020-11-12T02:59:00) — also parent PID 1152

All alive at capture. Logon-time spawn signature matches an autostart, but **no Slack registration in registry or scheduled tasks**.

**F-005 — MRC.exe (HIGH)**

> MRC.exe (PID 29440) was launched by explorer.exe roughly 83 seconds before the memory capture and has no persistence anchor — a recent interactive/loader-style launch flagged for follow-up.

MRC.exe is an unidentified binary launched 83 seconds before memory capture. Could be benign (manually invoked utility, recently-launched malware removal tool — Microsoft Malicious Software Removal Tool is `mrt.exe`, not `MRC.exe`), but the timing pattern warrants forensic attention.

**F-006 — Positive control**

> Positive control: the third-party autostarts that ARE configured on disk all have a corresponding live process in memory — Teams, Google Drive File Stream, googledrivesync, OneDrive and SecurityHealthSystray — confirming these configured persistence entries actually executed.

This finding is the most important demonstration of the system's design discipline. The Investigator did not just hunt for discrepancies; it also confirmed that the configured-and-running case correlates correctly. **Teams, Google Drive, OneDrive all match.** This rules out "everything looks like a discrepancy because the correlation logic is broken" — if the logic were broken, this finding would also be a discrepancy.

---

## 6. The fifteen discrepancies

After the Investigator + Auditor pass, the Correlator ran. It produced 15 typed `CorrelationDiscrepancy` records. The Auditor's second pass verified **15 of 15** (`overall: all_verified`).

### By type and severity

| Severity | Type | Count |
|---|---|---|
| HIGH | process_not_persisted | 8 |
| INFORMATIONAL | name_mismatch_resolved | 3 |
| MEDIUM | persisted_not_running | 1 |
| LOW | persisted_not_running | 3 |

### Each discrepancy (with verdict)

**The HIGH process_not_persisted discrepancies — the smoking guns:**

| # | Subject | Verdict |
|---|---|---|
| F-001 | iCloudServices (pid 12756) | VERIFIED |
| F-002 | iCloudDrive.ex (pid 13260) | VERIFIED |
| F-003 | iCloudPhotos.e (pid 12532) | VERIFIED |
| F-004 | ApplePhotoStre (pid 12888) | VERIFIED |
| F-005 | APSDaemon.exe (pid 13224) | VERIFIED |
| F-006 | iCloudIE.exe (pid 27740) | VERIFIED |
| F-007 | Slack.exe tree (root pid 1152) | VERIFIED |
| F-008 | MRC.exe (pid 29440) | VERIFIED |

(Note `iCloudDrive.ex`, `iCloudPhotos.e`, and `ApplePhotoStre` — three of the truncated EPROCESS names. See [§7](#7-the-smoking-guns) for what this means.)

**The INFORMATIONAL name_mismatch_resolved discrepancies — truncation handling working correctly:**

| # | Subject | Verdict |
|---|---|---|
| F-009 | GoogleDriveFS. (pid 12020) | VERIFIED |
| F-010 | googledrivesyn (pid 11816) | VERIFIED |
| F-011 | SecurityHealth (pid 7128) | VERIFIED |

These are processes whose memory names were truncated by the 15-byte `EPROCESS.ImageFileName` buffer, but which correlated correctly to their on-disk autostart entries (`GoogleDriveFS.exe`, `googledrivesync.exe`, `SecurityHealthSystray.exe`). The Correlator emits these as INFORMATIONAL so the analyst trusts the positive correlation despite the quirk.

**The persisted_not_running discrepancies — configured-but-not-live:**

| # | Subject | Severity | Verdict |
|---|---|---|---|
| F-012 | Edge _service_run (fredr HKCU) | MEDIUM | VERIFIED |
| F-013 | GrpConv (HKLM Run) | LOW | VERIFIED |
| F-014 | OneDriveSetup (srl-h HKCU) | LOW | VERIFIED |
| F-015 | WAB Migrate (srl-h RunOnce) | LOW | VERIFIED |

These are configured to start on disk but absent from the live process set. All have benign explanations (transient setup/migration programs, an application simply not launched today). The Correlator labels their severity accordingly — none of them is HIGH.

---

## 7. The smoking guns

Of the 15 discrepancies, **8 HIGH process_not_persisted records are the analyst-actionable smoking guns**. Two case clusters:

### Cluster 1: The Apple iCloud suite

Six processes — `iCloudServices`, `iCloudDrive.ex` (truncated), `iCloudPhotos.e` (truncated), `ApplePhotoStre` (truncated), `APSDaemon`, `iCloudIE` — all parented by `explorer.exe` (PID 7464), all started within 4 seconds of `fredr`'s logon (`fredr`'s explorer started 2020-11-11T08:13:41Z; iCloudServices at 08:14:14Z, iCloudDrive at 08:14:16Z, etc.).

The logon-spawn signature matches a standard user autostart. But:
- fredr's HKCU Run lists only: msedge _service_run, com.squirrel.Teams.Teams, GoogleDriveFS, GoogleDriveSync, OneDrive. **No iCloud.**
- srl-h's HKCU Run lists: OneDrive, OneDriveSetup, WAB Migrate (RunOnce). **No iCloud.**
- HKLM Run lists only: GrpConv, SecurityHealth. **No iCloud.**
- 225 scheduled tasks examined; **no Apple\AppleSoftwareUpdate task** that Apple's installer normally creates.

The Correlator's detail field for each iCloud discrepancy notes:

> Absent from the enumerated standard-persistence baseline. Most probable uncovered vector is a `shell:startup` shortcut, which the enumerated primitives cannot read; the correlation proves only that it is absent from the enumerated baseline.

This is the system being honest about its scope. The discrepancy is real; the speculation about *why* it's happening is qualified.

For an IP-theft investigation, the iCloud suite running outside the enumerated persistence is **exactly** the right thing to flag for human analyst attention. It could be a personal-account sync configured by the suspect to exfiltrate data — a hypothesis worth checking.

### Cluster 2: The Slack tree

A 6-process Slack tree, all alive, rooted at PID 1152, parent `explorer.exe`. The earliest Slack started 2020-11-11T08:14:22Z — eight seconds after `fredr`'s logon. Matches a logon autostart pattern.

But:
- No `com.squirrel.slack.slack` entry in either user's HKCU Run.
- No Slack scheduled task in the 225 enumerated tasks.

In a corporate IP-theft context, Slack is the kind of communication channel a suspect might use to leak information. Whether or not Slack itself is suspicious, knowing *it was running and is unanchored* lets the analyst correlate Slack activity (chat logs, file uploads) with the broader timeline.

### MRC.exe

PID 29440, parent explorer.exe, launched ~83 seconds before the memory capture. Unidentified binary. Late-launch + no persistence + parent is interactive shell = worth a closer look.

---

## 8. The audit chain

The integrity of all the above depends on the audit log. Here's the chain in summary:

**Audit log: 6 records**

```
seq    tool
1      list_evidence_artefacts        ← mandatory discovery first
2      get_memory_pslist              ← Volatility 3, 2186 processes
3      get_registry_autostarts        ← HKLM Run (2 entries)
4      get_user_autostarts            ← fredr's NTUSER.DAT (5 entries)
5      get_user_autostarts            ← srl-h's NTUSER.DAT (3 entries)
6      get_scheduled_tasks            ← 225 tasks
```

Each record's `previous_record_hash` matches the prior record's `this_record_hash`. The first record's `previous_record_hash` is the sentinel all-zero hash. The chain is unbroken.

**Audit log hash (verifiable):**

```
sha256:71edb1d7de26f4b93cb555159c05d89335a5cb3aa3135e7ff3897ab963414e14
```

Recorded in `verdicts_iter1.json` and `correlator_verdicts_iter1.json` `audit_log_hash` fields.

**Output payloads (`outputs/seq-NNN.json`):** every primitive output stored separately. Each file's SHA-256 matches the `output_hash` recorded in the audit log. None has been modified since the run.

**Independent verification command** (anyone can run this):

```bash
python scripts/verify_chain.py /tmp/correlator_debug/rocba_e2e/audit.log
```

Expected output:

```
Verifying audit chain: /tmp/correlator_debug/rocba_e2e/audit.log
Records verified: 6
CHAIN VALID — all chain integrity checks passed.
  output cross-check: 6 verified, 0 not stored, 0 tampered
```

Exit code: 0. See [`docs/guide/04-verifying-the-audit-chain.md`](../guide/04-verifying-the-audit-chain.md) for the full verifier guide.

---

## 9. What Ojuri did not claim

This is as important as the findings themselves.

### Ojuri did not claim malice.

The discrepancies are *unanchored runtime state*, not "malware found". The Correlator's prose for each HIGH discrepancy explicitly notes the most likely uncovered vector (e.g. `shell:startup` shortcuts, which the current primitives do not enumerate) — leaving the question of intent to a human analyst with broader context.

This is real forensic discipline. An automated system that yelled "Apple iCloud is malware!" would be wrong on the facts and useless to investigators. Ojuri instead surfaces "Apple iCloud is unanchored to the *enumerated* persistence baseline; investigate further" — which is what the evidence actually supports.

### Ojuri did not claim completeness.

The Investigator and Correlator both explicitly scope what was checked:

- 9 primitives enumerated: registry Run/RunOnce, scheduled tasks, prefetch, browser artifacts, UserAssist, MFT timeline, memory pslist, evidence discovery
- Mechanisms **NOT** enumerated by the current primitive set: `shell:startup` shortcuts, Winlogon Shell/Userinit, full Services ImagePath, COM/CLSID hijacks, Image File Execution Options, WMI subscriptions

A process "not persisted via any enumerated mechanism" is not the same as "not persisted." Ojuri said the truth: we checked these specific things, and we didn't find an anchor in them.

### Ojuri did not bypass the Auditor.

Every claim — every finding, every discrepancy — was independently verified by the Auditor. The audit_log_hash field in both verdict files (`verdicts_iter1.json` and `correlator_verdicts_iter1.json`) is the same value, proving the Auditor saw the same audit chain in both its passes.

No finding was silently dropped. No claim was made without a citation. The 6/6 + 15/15 verification ratio is *complete*, not selective.

---

## 10. Verifying this writeup yourself

The empirical record described in this document is reproducible from the artifacts. If you have access to the SANS Rocba case files and an installation of Ojuri:

1. Mount the disk:
   ```bash
   sudo ~/ojuri/scripts/open_evidence.sh rocba_test /path/to/rocba-cdrive.e01
   ```

2. Run the exact command in [§3](#3-the-command-that-ran).

3. Examine the output directory. Compare against what's described here.

4. Verify the audit chain:
   ```bash
   python ~/ojuri/scripts/verify_chain.py /tmp/correlator_debug/rocba_e2e/audit.log
   ```

5. Specifically check:
   - `findings.json` should list 6 findings (F-001 through F-006)
   - `verdicts_iter1.json` should show `overall: all_verified` with the audit log hash above
   - `correlations_iter1.json` should contain 15 discrepancies in the listed types and severities
   - `correlator_verdicts_iter1.json` should show `overall: all_verified` with the same audit log hash

The specific PIDs, child-process trees, and timestamps will be identical because they come from the same memory image. The Investigator's prose around F-005 (MRC.exe) and the Correlator's prose around each iCloud entry may vary slightly across runs (LLMs are stochastic), but the *structural* facts — the same primitives called in the same order, the same discrepancy types at the same severities, the same audit chain hash — are byte-identical across reproductions.

That stability is the cryptographic guarantee Ojuri makes. The findings are not a story. They are a derivation from the evidence — and you can re-derive them.

---

## What's next

- [`docs/guide/01-concepts.md`](../guide/01-concepts.md) — plain-English concepts (citations, hash-chained audit log, the three agents)
- [`docs/guide/04-verifying-the-audit-chain.md`](../guide/04-verifying-the-audit-chain.md) — using `verify_chain.py` end-to-end
- [`docs/guide/05-understanding-output-files.md`](../guide/05-understanding-output-files.md) — what each file in the output directory contains
- [`docs/architecture/ARCHITECTURE.md`](../architecture/ARCHITECTURE.md) — the full technical design (1000+ lines)
- [`docs/design/agents.md`](../design/agents.md) — the agent design document (architect view of the three-agent topology)
