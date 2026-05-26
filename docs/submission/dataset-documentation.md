# Dataset Documentation

**Project:** Ojuri — Forensically Defensible AI for DFIR
**Document purpose:** describe what evidence Ojuri was tested against, its source, and what Ojuri found. Reproducibility starts here.

---

## 1. Primary test case: SANS FOR500 — Rocba IP Theft

### Source

The Rocba case is a sample scenario from the **SANS FOR500: Windows Forensic Analysis** course. The case files (disk image, memory image, supporting documentation) are distributed to course participants and are **not publicly redistributable**.

We tested Ojuri against this case using files we received as legitimate participants in the SANS program. The case is named "Rocba" after the fictional victim, Fred Rocba.

If you are a SANS FOR500 participant, you have or can request the same case files from SANS. If you are not, the same workflow applies to any Windows disk + memory image you have legal authority to analyze — see §3 below for publicly available alternatives.

### Scenario summary (from the case introduction)

> **Stark Research Labs (SRL)** specializes in metals, alloys, and biotech research and development for the application of defensive and offensive technologies.
>
> **Fred Rocba** is a relatively new engineering hire (joined 2020-10-24) at SRL, working from home on a new Microsoft Surface system shipped to him by SRL IT. The system is configured to use mainly RDP and cloud applications. Fred uses his own Microsoft account and installs similar applications.
>
> **2020-11-13 (Friday):** While on a planned vacation to Disney, Fred's home was broken into. The theft apparently targeted his SRL Surface system. It is unknown what IP was stolen, or how.

### System and setup

| Property | Value |
|---|---|
| OS type | Windows 10 |
| Build | 10.0.19041 |
| Patch state | Fully patched and updated |
| User model | Single primary user (`fredr`) + IT admin account (`srl-h`) |
| Time zone | EST5EDT (Eastern Time) |
| Email | `frocba@stark-research-labs.com` (Office 365 Exchange) |
| Cloud services | Office 365, SharePoint, OneDrive (personal + business), Exchange Online, Microsoft Portal |

### Evidence files supplied to Ojuri

| File | Format | Size | Captured |
|---|---|---|---|
| `rocba-cdrive.e01` | EnCase Expert Witness Format (EWF) | ~67 GB used in an 82 GB filesystem | 2020-11-16 02:32 UTC |
| `Rocba-Memory.raw` | Raw memory dump | 19.05 GB (≈18 GiB) | 2020-11-16 02:32 UTC |

The disk image was mounted at `/evidence/rocba_test` via Ojuri's `open_evidence.sh` (kernel-enforced `ro,noexec,nodev,nosuid`).

### Case questions defined by the brief

The original SANS brief asks the analyst to determine:

1. What key projects did Fred Rocba have access to?
2. What was stolen?
3. Where was it transferred to?
4. How was it stolen?
5. When did the activity occur?

Ojuri's submission run focused on **a single sub-question** to demonstrate the cross-source pipeline:

> "Identify any processes running in memory that are not configured via standard persistence mechanisms on disk."

This question maps to "How was it stolen?" — specifically, identifying any non-standard software running on the system that could have been used for data exfiltration. Ojuri's current primitives are best suited to this sub-question; the broader project-content-and-data-flow questions ("what was stolen / where to") require additional primitives that are roadmap (browser-history-by-domain queries, email artifacts, cloud-app logs, USB device history).

---

## 2. What Ojuri found

For the full empirical record, see [`docs/demo/rocba_walkthrough.md`](../demo/rocba_walkthrough.md) in this repository. Summary:

### Run metadata

| Property | Value |
|---|---|
| Command | `python -m ojuri.agents.loop --question "Identify any processes…" --evidence-id rocba_test --evidence-root /evidence/rocba_test --memory-image /cases/rocba/Rocba-Memory/Rocba-Memory.raw --output /tmp/correlator_debug/rocba_e2e --max-iterations 1` |
| Total wall-clock | 12 min 54 s |
| Iterations | 1 (no self-correction needed) |
| Audit chain hash | `sha256:71edb1d7de26f4b93cb555159c05d89335a5cb3aa3135e7ff3897ab963414e14` |
| Status | success (`overall: all_verified` in both verdict files) |

### Findings: 6 of 6 VERIFIED

| ID | Subject |
|---|---|
| F-001 | On-disk persistence baseline: 2 HKLM, 8 HKCU (across 2 users), 225 scheduled tasks — all stock vendor |
| F-002 | Service Control Manager processes scoped out as expected-absent from Run-key/scheduled-task enumeration |
| F-003 | Apple iCloud suite (6 processes) running in memory but **no matching autostart on disk** |
| F-004 | Slack.exe 6-process tree at PID 1152, logon-spawned, **no Slack autostart on disk** |
| F-005 | MRC.exe (PID 29440) launched 83 s before memory capture by `explorer.exe`, unidentified |
| F-006 | Positive control: all 5 configured third-party autostarts confirmed as running processes |

### Correlation discrepancies: 15 of 15 VERIFIED

| Severity | Type | Count | Notable subjects |
|---|---|---|---|
| HIGH | process_not_persisted | 8 | iCloudServices, iCloudDrive (truncated `iCloudDrive.ex`), iCloudPhotos (`iCloudPhotos.e`), ApplePhotoStreams (`ApplePhotoStre`), APSDaemon, iCloudIE, Slack tree (root PID 1152), MRC.exe |
| MEDIUM | persisted_not_running | 1 | Edge `_service_run` (fredr HKCU) — not running |
| LOW | persisted_not_running | 3 | GrpConv (HKLM), OneDriveSetup (srl-h), WAB Migrate (srl-h RunOnce) — transient one-shots |
| INFORMATIONAL | name_mismatch_resolved | 3 | GoogleDriveFS, googledrivesync, SecurityHealth — positive correlations despite 15-byte EPROCESS truncation |

### The smoking-gun pattern

The Rocba run surfaced two distinct clusters of HIGH-severity unanchored processes:

**1. The Apple iCloud suite (6 processes).** All parented by `fredr`'s `explorer.exe` (PID 7464), all started within 4 seconds of his logon (`fredr`'s explorer started 2020-11-11T08:13:41Z; iCloudServices at 08:14:14Z). Logon-time spawn signature. No matching entry in fredr's HKCU Run keys, srl-h's HKCU Run keys, HKLM Run keys, or any of 225 scheduled tasks. No `Apple\AppleSoftwareUpdate` task that Apple's installer normally creates.

In an IP-theft case where personal cloud sync is a plausible exfiltration channel, this is the right thing for an analyst to investigate next: did Fred's personal iCloud account on his SRL-owned device sync SRL files off-system?

**2. The 6-process Slack tree.** Rooted at Slack.exe PID 1152, parent `explorer.exe`, started 2020-11-11T08:14:22Z (eight seconds after fredr's logon). Children at PIDs 14016, 12808, 15052, 15460, 7684 — all `Slack.exe`, all alive at capture. No Slack autostart in either HKCU, no Slack scheduled task. (Slack typically registers via `com.squirrel.slack.slack` in HKCU\Software\Microsoft\Windows\CurrentVersion\Run; the absence here is conspicuous.)

### What Ojuri did not claim

- Ojuri did **not** claim malice. The discrepancies are *unanchored runtime state*, not "malware found." The Correlator's detail field for each HIGH discrepancy explicitly notes the most likely *uncovered* persistence vector (e.g. `shell:startup` shortcuts, which the current primitives do not enumerate).
- Ojuri did **not** claim completeness. The current 9 primitives query four classes of Windows persistence (HKLM Run, HKCU Run/RunOnce, scheduled tasks, live process state). Other classes — shell:startup, Winlogon Shell/Userinit, full Services ImagePath, COM/CLSID, WMI subscriptions, BITS — are not yet primitives. See the [accuracy report](accuracy-report.md) §5 for the full list.

---

## 3. Publicly available alternative evidence (for reproduction without Rocba access)

Anyone wanting to evaluate Ojuri without SANS FOR500 access can use these public, freely-redistributable Windows forensic images:

### Digital Corpora

https://digitalcorpora.org/corpora/scenarios

Notable scenarios with Windows disk images suitable for Ojuri:

- **NPS-2009-M57-Patents** — multi-machine corporate scenario, Windows XP/7 era
- **Scenarios with `.E01` files** — pick any Windows scenario whose disk image is in EnCase format (`.E01`)

### NIST CFREDS (Computer Forensic Reference Data Sets)

https://cfreds.nist.gov/

The U.S. National Institute of Standards and Technology's reference datasets. Includes Windows disk images for testing forensic tools.

### Caveats

- Older Windows versions (XP, 7) work with most Ojuri primitives but `get_memory_pslist` may require Volatility kernel symbols that aren't pre-cached.
- Some Digital Corpora scenarios are research-grade and lack the rich activity (browser history, recent executables, scheduled tasks) found in realistic corporate cases. The Rocba case is unusually well-suited to Ojuri because Fred's machine was actively used in the days before capture.
- We have not run Ojuri end-to-end on these public cases as part of the submission. The architecture is general (any Windows NTFS disk image + optional memory), but per-case findings have not been verified for these.

---

## 4. Test data NOT used (transparency)

For completeness, here is what Ojuri was **not** tested against in this submission:

- We did not test against malware-rich red-team scenarios. The Rocba case is a benign-looking insider scenario; the smoking-guns are *unanchored* processes, not malicious processes per se.
- We did not test against Windows 11 or Windows Server. The Volatility kernel symbols should support both, but we have not run the end-to-end pipeline against them.
- We did not test against multi-disk or RAID configurations. The current `open_evidence.sh` supports single-partition E01 and raw images.
- We did not test against AFF4, VMDK, or VHDX disk images (roadmap; the format opener rejects these with a clear error).

These are explicit scope limits, not hidden gaps.

---

## 5. Reproducibility checklist

For any analyst wanting to reproduce or extend Ojuri's results:

1. **Install Ojuri** via [`docs/guide/02-installation.md`](../guide/02-installation.md)
2. **Mount your evidence** via `sudo ./scripts/open_evidence.sh <case_id> /path/to/image.E01`
3. **Verify the mount** with `ls /evidence/<case_id>/` — you should see `Users/`, `Windows/`, etc.
4. **Run Ojuri** with the same command shown in §2 above (adapt paths and case question)
5. **Read the output** as documented in [`docs/guide/05-understanding-output-files.md`](../guide/05-understanding-output-files.md)
6. **Verify the audit chain** with `python scripts/verify_chain.py <output>/audit.log`
7. **Re-derive findings** by reading the cited `outputs/seq-NNN.json` files yourself — Ojuri's claims are not hidden; they cite specific data you can re-examine

For the structural reproduction guarantee, see the [demo walkthrough](../demo/rocba_walkthrough.md) §10. Structural facts (primitives called, discrepancy types, audit chain) are reproducible. Prose is stochastic.

---

## 6. Data ethics

- The Rocba case files are **not** stored in this repository; they are not redistributable.
- Ojuri does not transmit evidence outside the local machine. All forensic primitives run locally. The only external network traffic is from Claude Code itself, which sends the agent's reasoning to Anthropic's API — **but the primitive output payloads are also visible in the reasoning context**, so analysts handling sensitive evidence should be aware.
- For evidence subject to legal hold, privacy regulations, or active investigation, consult your organization's policy before running Ojuri (or any cloud-LLM-based tool) against the artifacts.
