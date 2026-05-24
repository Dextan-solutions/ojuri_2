# Your First Investigation

This guide walks you through running Ojuri on real evidence, end to end. By the time you finish, you'll have produced an audited findings report with cryptographically-verifiable citations — and if you provide a memory image, a verified cross-source discrepancy report too.

**Before starting:** complete the [installation guide](02-installation.md). The verification step at the end (`pytest -q --deselect tests/integration/test_correlator_e2e.py` showing 191 passed) must succeed first.

---

## Table of contents

1. [Get a practice disk image](#1-get-a-practice-disk-image)
2. [Mount the evidence](#2-mount-the-evidence)
3. [Crafting your case question](#3-crafting-your-case-question)
4. [The CLI flags explained](#4-the-cli-flags-explained)
5. [Run a disk-only investigation](#5-run-a-disk-only-investigation)
6. [What you'll see on screen](#6-what-youll-see-on-screen)
7. [Read the findings](#7-read-the-findings)
8. [Run a disk + memory investigation](#8-run-a-disk--memory-investigation)
9. [When to use --max-iterations](#9-when-to-use---max-iterations)
10. [Iterating on questions](#10-iterating-on-questions)
11. [Cost and time expectations](#11-cost-and-time-expectations)

---

## 1. Get a practice disk image

Ojuri analyzes Windows disk images you already have. For learning purposes, you need a sample case. Some options:

### Digital Corpora (recommended)

The most reputable free source for forensic disk images, used in academic DFIR coursework.

- Site: https://digitalcorpora.org/corpora/scenarios
- Notable scenarios:
  - **NIST CFREDS / Hacking Case** — small, classic
  - **NPS-2009-M57-Patents** — multi-disk corporate scenario
  - **Other scenarios with `.E01` files** — pick any Windows scenario

Look for downloads ending in `.E01` (the EnCase format Ojuri supports natively). Some scenarios also offer `.dd` or `.img` files — those also work.

### NIST CFREDS

https://cfreds.nist.gov/ — the U.S. National Institute of Standards and Technology's reference data sets.

### Your own evidence

Any Windows disk image you have **legal authorization to analyze** — typically your own machine, a permission-granted client, or a test VM. **Do not analyze evidence you do not have authorization for.**

### Recommended for first run

Pick a small image (under 5 GB) for your first run. Bigger images take longer to mount and primitives like `get_mft_timeline` take longer to parse. Once you understand the workflow, scale up.

---

## 2. Mount the evidence

Ojuri analyzes a **mounted** disk image. The mount is read-only — even if the AI agent tried to modify the evidence, the OS would refuse.

Ojuri's helper script `open_evidence.sh` handles two formats:

- **E01/EWF** (EnCase format, `.E01` / `.e01`) — used by most forensic suites
- **Raw** (`.dd`, `.img`, `.raw`) — single-partition raw images

Unsupported formats (AFF4, VMDK, VHDX) error out clearly with a roadmap pointer.

### Mount command

```bash
sudo ./scripts/open_evidence.sh <case_id> <image_path>
```

The `case_id` is a short identifier you choose (alphanumeric, hyphens, underscores; up to 64 characters). The mount will land at `/evidence/<case_id>/`.

### Example

```bash
cd ~/ojuri
sudo ./scripts/open_evidence.sh practice_case ~/Downloads/SomeCase.E01
```

You'll see output like:

```
Detected format: E01 / EWF (EnCase). Backend: ewfmount.
Mounting /var/lib/ojuri/ewf/practice_case/ewf1 → /var/lib/ojuri/raw/practice_case
Mounting /var/lib/ojuri/raw/practice_case → /evidence/practice_case
✓ Filesystem mounted read-only: /evidence/practice_case
```

### Verify the mount

```bash
ls /evidence/practice_case/
# Expected: typical Windows directory structure like Users/, Windows/, ProgramData/, ...
```

If you see `Users/`, `Windows/`, or `$MFT` — the mount worked. Ojuri's pre-flight check looks for these markers.

If the directory is empty, the mount failed. See [troubleshooting](06-troubleshooting.md) *(coming soon)*.

### Unmounting later

When you're done with a case:

```bash
sudo umount /evidence/practice_case
sudo umount /var/lib/ojuri/raw/practice_case
sudo umount /var/lib/ojuri/ewf/practice_case   # E01 only
```

The script doesn't auto-unmount — you do this manually when finished.

### About the read-only guarantee

The mount uses kernel-level options `ro,noexec,nodev,nosuid`. The agent **cannot** write to evidence:

- `ro` — read-only, the kernel rejects all writes
- `noexec` — files in the mount cannot be executed
- `nodev` — special device files are ignored
- `nosuid` — set-user-ID bits are ignored

This is enforced by the operating system, not by Ojuri or by the AI. It's physics, not policy.

---

## 3. Crafting your case question

Ojuri's Investigator takes a single English-language case question and decides which forensic primitives to call. The quality of your question shapes the quality of the investigation.

### What makes a good question

Good questions are **specific** about what you want to know and **scoped** to evidence Ojuri's primitives can answer.

Examples of good questions:

- "What persistence mechanisms exist for the user accounts on this system?"
- "What programs has the user `fredr` executed recently?"
- "What files were downloaded by the user, and from which web sources?"
- "What scheduled tasks are present on this system, and which run as SYSTEM?"
- "What does the NTFS file timeline show for activity on 2020-11-14?"

For 3-agent (disk + memory) investigations:

- "Identify any processes running in memory that are not configured via standard persistence mechanisms on disk."
- "Which programs are running in memory but were not configured to autostart?"
- "Compare what was configured to autostart vs what was actually running at memory capture time."

### What makes a bad question

Bad questions are vague, too broad, or ask for evidence the primitives cannot provide.

Examples of bad questions:

- "Find the bad guy" — too vague, no scope
- "What viruses are on this system?" — Ojuri has no malware-detection primitive
- "What was the network traffic?" — no network primitive in this version
- "Recreate everything the user did" — too broad
- "Was this user phished?" — requires evidence Ojuri can't read (email headers, URLs in network capture)

The current 9 primitives can answer questions about:

- Persistence (registry autostarts, scheduled tasks)
- Execution (UserAssist, Prefetch)
- File activity (MFT timeline)
- Browser activity (Chrome/Edge history, downloads)
- Live processes (memory pslist — if memory image provided)

For everything else, you'd need additional primitives — see ARCHITECTURE.md §12 for roadmap.

### Tips

- **Be specific about a user or time window when relevant.** "What did fredr do on 2020-11-14?" beats "What happened?"
- **Don't ask multi-part questions.** Each question gets one investigation. Ask one, then another, rather than chaining them in a single run.
- **Plain English is fine.** Don't try to think like a programmer. The Investigator's job is to translate your question into primitive calls.

---

## 4. The CLI flags explained

Run Ojuri's orchestrator from the repo root with the venv activated:

```bash
cd ~/ojuri
source .venv/bin/activate
python -m ojuri.agents.loop [flags]
```

### Required flags

| Flag | What it does |
|---|---|
| `--question` | The case question in plain English (quote it on the command line) |
| `--evidence-id` | Short identifier for the case (matches the case_id you used at mount time) |
| `--evidence-root` | Absolute path to the mounted disk image (e.g. `/evidence/practice_case`) |
| `--output` | Directory where findings, audit log, and outputs are written (created if missing) |

### Optional flags

| Flag | What it does | Default |
|---|---|---|
| `--memory-image` | Absolute path to a memory image. When given, the Correlator agent runs after the Auditor (3-agent mode) | not set |
| `--max-iterations` | How many self-correction rounds to allow before giving up | 3 (hard cap 10) |

### Get help anytime

```bash
python -m ojuri.agents.loop --help
```

---

## 5. Run a disk-only investigation

This is the 2-agent flow: Investigator + Auditor, no memory.

```bash
source .venv/bin/activate

python -m ojuri.agents.loop \
  --question "What persistence mechanisms exist for the user accounts on this system?" \
  --evidence-id practice_case \
  --evidence-root /evidence/practice_case \
  --output /tmp/practice_case_analysis \
  --max-iterations 1
```

Note:
- The `\` at the end of each line is for line continuation. You can also write the command on one long line.
- `/tmp/practice_case_analysis/` will be created. Use any path you want.
- `--max-iterations 1` keeps the first run fast. After you understand the flow, you can increase.

### Pre-flight

Ojuri validates inputs before spawning any AI:

```
[loop] evidence=practice_case max_iterations=1 output=/tmp/practice_case_analysis
[pre-flight] No prior audit log at /tmp/practice_case_analysis/audit.log; nothing to verify.
[loop] 10 MCP tool(s) available to Investigator.
```

If you instead see an error like:

```
Evidence root /evidence/practice_case appears empty or not a Windows volume.
Likely cause: the FUSE/loopback mount has released...
```

…the mount has dropped. Re-mount, then retry.

---

## 6. What you'll see on screen

During a run, the orchestrator prints progress markers prefixed with `[loop]`. A typical 2-agent run:

```
[loop] evidence=practice_case max_iterations=1 output=/tmp/practice_case_analysis
[pre-flight] No prior audit log at /tmp/practice_case_analysis/audit.log; nothing to verify.
[loop] 10 MCP tool(s) available to Investigator.
[loop] ===== iteration 1/1 =====

(several minutes of silence while the Investigator runs;
 it's calling MCP primitives and writing findings)

[loop] iteration 1: 5/5 VERIFIED -> success
[loop] final report: /tmp/practice_case_analysis/findings.json (status=success)
```

If you ran a 3-agent (disk + memory) investigation, you'll additionally see:

```
[loop] ===== correlation phase (iteration 1) =====
[pre-flight] probing memory image /path/to/memory.raw...
[pre-flight] memory image probe passed.

(more minutes of silence while the Correlator runs,
 then the Auditor verifies its citations)

[loop] correlator produced 7 discrepancy(ies).
[loop] correlation verdicts: 7/7 VERIFIED -> ok
[loop] final report: /tmp/practice_case_analysis/findings.json (status=success)
```

### Understanding the status

| Status line | What it means |
|---|---|
| `N/N VERIFIED -> success` | All findings verified by Auditor — clean result |
| `M/N VERIFIED -> inconclusive` | Some findings disputed; max iterations reached. Read the disputed ones with care |
| `correlator produced X discrepancy(ies)` | Correlator found X memory↔disk mismatches |
| `X/X VERIFIED -> ok` | Correlator's citations verified |
| `status=success` | Everything verified |
| `status=inconclusive` | Some findings or correlations were disputed |

### Interrupting a run

`Ctrl-C` will kill the current Claude subprocess. The partial audit log and outputs will be left in place. You can re-run with the same `--output` to inspect what was done, or with a different `--output` to start fresh.

---

## 7. Read the findings

After the run, your output directory contains several files. Each one is a JSON file you can inspect with any text editor, with `jq`, or by piping through `python -m json.tool`.

```bash
ls /tmp/practice_case_analysis/
# Expected output (varies based on disk-only vs 3-agent):
#   audit.log                    — hash-chained log of every primitive call
#   findings.json                — final verified findings (the headline output)
#   findings_iter1.json          — Investigator's output for iteration 1
#   verdicts_iter1.json          — Auditor's verdicts for iteration 1
#   correlations_iter1.json      — (3-agent only) Correlator's discrepancies
#   correlator_verdicts_iter1.json — (3-agent only) Auditor's verdicts on correlations
#   outputs/                     — per-call output payloads (seq-001.json, seq-002.json, ...)
#   status.json                  — summary (success/inconclusive, counts, timestamp)
```

For a detailed file-by-file explanation, see [`05-understanding-output-files.md`](05-understanding-output-files.md) *(coming soon)*.

### The headline: `findings.json`

```bash
cat /tmp/practice_case_analysis/findings.json | python -m json.tool | head -50
```

You'll see structured findings. Each one has:

- A `finding_id` (F-001, F-002, …)
- A short `summary` (one sentence)
- A longer `detail` (the supporting reasoning)
- `citations` pointing to specific audit-log entries

The findings in this file have already been verified by the Auditor. Anything DISPUTED appears in `verdicts_iter1.json`, not here.

### The discrepancies (3-agent only): `correlations_iter1.json`

```bash
cat /tmp/practice_case_analysis/correlations_iter1.json | python -m json.tool | head -60
```

You'll see a top-level `summary` of what was correlated, followed by a list of `discrepancies`. Each discrepancy has:

- `discrepancy_type` (process_not_persisted / persisted_not_running / timing_mismatch / name_mismatch_resolved)
- `severity` (high / medium / low / informational)
- `subject` (which process or autostart)
- `summary` (one-sentence description)
- `detail` (full explanation)
- `disk_evidence` and `memory_evidence` citations

The `process_not_persisted` discrepancies are the smoking guns — processes running in memory with no on-disk anchor.

---

## 8. Run a disk + memory investigation

If you have a memory image too, you get the 3-agent flow with cross-source correlation:

```bash
source .venv/bin/activate

python -m ojuri.agents.loop \
  --question "Identify any processes running in memory that are not configured via standard persistence mechanisms on disk." \
  --evidence-id practice_case \
  --evidence-root /evidence/practice_case \
  --memory-image /path/to/memory.raw \
  --output /tmp/practice_case_analysis \
  --max-iterations 1
```

### What the memory image needs

- File format: `.raw`, `.mem`, or `.dmp` (whatever Volatility can parse — Volatility's `windows.info` plugin proves this in pre-flight)
- Size: at least 100 MB (real dumps are RAM-sized, several GB typical)
- Must be from a Windows system that Volatility supports (kernel symbols need to be available — Volatility downloads them automatically on first use)

### What changes vs disk-only

- Pre-flight validates the memory image (size check + Volatility parseability probe) before any AI runs
- The Investigator now also has `get_memory_pslist` available — it can ask for the process list from the memory image
- After the Investigator+Auditor pass, a third agent (the **Correlator**) runs to cross-reference memory state with disk persistence
- The Auditor then runs a **second pass** to verify the Correlator's citations
- Final status reflects BOTH the findings verdicts AND the correlation verdicts

### How long does it take

The 3-agent run typically takes 5-15 minutes depending on the size of the memory image. Volatility's first call against a memory image with a fresh kernel build can take longer (it downloads symbol tables) but subsequent calls reuse the cache.

---

## 9. When to use --max-iterations

`--max-iterations N` controls how many times the loop will iterate when the Auditor disputes findings.

The flow is:

1. Investigator produces findings
2. Auditor verifies citations
3. If any disputed: Investigator gets to revise, drop, or re-cite
4. Auditor verifies again
5. Repeat up to `N` times

**Use `--max-iterations 1`** (the value we use throughout this guide) when you're learning. You get the Investigator's first attempt + the Auditor's first verdict. If anything's disputed, it stays disputed — but you see exactly what happened. Fastest.

**Use the default (3)** for normal use. Gives the Investigator 2 chances to fix mistakes the Auditor caught.

**Use a higher value (up to 10)** for cases where you want maximum self-correction. Costs more Claude API time. Diminishing returns past 3.

The Auditor disputing findings is **a feature, not a problem.** It means the AI is not rubber-stamping its own work. In our Rocba demo, 1 of 5 Investigator findings was correctly disputed by the Auditor — exactly what we want.

---

## 10. Iterating on questions

Often you'll want to ask follow-up questions after seeing the first investigation's results.

### Recommended workflow

```bash
# First investigation: broad survey
python -m ojuri.agents.loop \
  --question "What persistence mechanisms exist for the user accounts?" \
  --evidence-id practice_case \
  --evidence-root /evidence/practice_case \
  --output /tmp/q1_survey \
  --max-iterations 1

# Read the findings, notice something interesting
cat /tmp/q1_survey/findings.json | python -m json.tool | less

# Second investigation: drill into a specific finding
python -m ojuri.agents.loop \
  --question "When did fredr run the iCloudDrive program, and what other programs did fredr run that day?" \
  --evidence-id practice_case \
  --evidence-root /evidence/practice_case \
  --output /tmp/q2_drilldown \
  --max-iterations 3
```

Each investigation gets its own output directory. The audit logs are separate. You can refer back to any previous investigation independently.

### Re-running with a different question on the same evidence

You can run as many investigations as you want against the same mounted evidence. Each one is a fresh agent run — no state shared. Just point `--output` to a new directory each time.

---

## 11. Cost and time expectations

### Claude API cost per run

A typical Ojuri investigation uses **$1 to $3 in Claude API credit.** Specifically:

- A short disk-only run with `--max-iterations 1`: usually $0.50 - $1.50
- A full 3-agent run with memory: usually $1.50 - $3.50
- A run with `--max-iterations 3` and lots of disputed findings: up to $5

If you have a Claude Pro/Team subscription, much of this cost may be covered by your subscription's quota rather than billed per-token.

### Wall-clock time

| Scenario | Typical time |
|---|---|
| 2-agent, `--max-iterations 1`, small evidence | 3-7 minutes |
| 2-agent, `--max-iterations 1`, large evidence (50+ GB) | 5-12 minutes |
| 3-agent, `--max-iterations 1`, warm Volatility cache | 8-15 minutes |
| 3-agent, `--max-iterations 1`, cold Volatility cache | 12-20 minutes (one-time symbol download) |
| 3-agent, `--max-iterations 3`, full self-correction | 15-30 minutes |

Most of the time is the Investigator making MCP calls. The Auditor and Correlator are faster — pure text reasoning against already-collected data.

### Things that affect cost

- **Size of `$MFT` / number of files** — bigger evidence means bigger primitive outputs, which means more tokens in the Investigator's context
- **Number of users** — more user profiles means more registry hives and prefetch directories to enumerate
- **Question scope** — broad questions cause the Investigator to call more primitives
- **`--max-iterations`** — multiple iterations multiply token usage
- **Memory image size** — bigger memory images take longer to parse, but cost-wise the impact is mostly time, not tokens (the pslist output is similar size regardless of total RAM)

### When in doubt

Run your first investigation with `--max-iterations 1` to set a known upper bound on cost. Once you see what a single iteration costs, you can scale up confidently.

---

## What's next

- [`04-verifying-the-audit-chain.md`](04-verifying-the-audit-chain.md) — how to prove the audit log was not tampered with *(coming soon)*
- [`05-understanding-output-files.md`](05-understanding-output-files.md) — file-by-file breakdown of every output *(coming soon)*
- [`06-troubleshooting.md`](06-troubleshooting.md) — common errors during runs *(coming soon)*
- [`01-concepts.md`](01-concepts.md) — back to plain-English concepts if any term wasn't clear
