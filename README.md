# Ojuri

*Yoruba: ojuri — literally "eye saw."*

**A forensically defensible AI agent for digital forensics and incident response.**

Ojuri lets a Claude AI agent investigate a Windows disk image (and, optionally, a Windows memory capture) by calling typed, read-only forensic tools — not a shell. A second AI agent verifies every finding against an audit log. A third agent — when a memory image is supplied — cross-references memory state against disk persistence and flags any process running with no on-disk anchor.

The result: AI-driven forensics with findings you can defend in writing.

---

## Demo

Watch a 5-minute walkthrough: [YouTube (unlisted)](https://youtu.be/eo9hwhFmBr0)

---

## Status

🚧 **Active development.** Submission target: SANS Find Evil! AI DFIR Hackathon, 15 June 2026.

- 32 commits on `main`
- 9 forensic primitives across 6 backend strategies
- 3 reasoning-layer agents (Investigator, Auditor, Correlator)
- 191 unit tests + 1 end-to-end integration test passing
- Verified end-to-end on a real Windows 10 case (Rocba IP-theft scenario, SANS FOR500)

---

## What it does

Ojuri's three-agent pipeline, demonstrated on the Rocba case (Windows 10 build 19041, 18 GB memory capture, 23 GB disk image):

| Stage | Output |
|---|---|
| Investigator | 5 findings on disk + memory artifacts |
| Auditor (first pass) | 4 of 5 findings VERIFIED, 1 DISPUTED |
| Correlator | 7 cross-source discrepancies |
| Auditor (second pass) | 7 of 7 discrepancy citations VERIFIED |

The 7 verified discrepancies included a 6-process Slack tree and the full Apple iCloud suite running under the user's `explorer.exe` with **no matching HKLM Run, no HKCU Run/RunOnce for either user, and no scheduled task** — the smoking-gun pattern the Find Evil! brief describes.

Full walkthrough: [`docs/demo/rocba_walkthrough.md`](docs/demo/rocba_walkthrough.md).

---

## The thesis (short version)

Most existing DFIR AI agents give the model direct shell access. The only thing stopping destructive actions is a prompt telling the model not to take them.

Ojuri inverts the design. The AI can only call typed, read-only forensic primitives. Every call is hash-chained in an audit log. Every claim the AI makes is verified against that log by a second AI agent. When memory is provided, a third agent cross-references runtime against on-disk persistence.

Defensible by construction, not by hope.

If you want the long version, the four-layer architecture, the safety reasoning, and what "typed primitives" / "hash-chained audit log" / "citations" actually mean: read [`docs/guide/01-concepts.md`](docs/guide/01-concepts.md) (plain English, with examples).

---

## Quick start

### 1. Prerequisites

You need one of:

- **SANS SIFT Workstation** (recommended — most DFIR tools pre-installed). https://www.sans.org/tools/sift-workstation/
- **Ubuntu 24.04** with DFIR tools installed manually. See [`docs/guide/02-installation.md`](docs/guide/02-installation.md) for the full list and install commands.

Plus:

- Python 3.12+
- Node.js 20+ (for Claude Code)
- An Anthropic account with API access (a typical investigation uses $1-3 in Claude credit)

### 2. Install

```bash
# Clone
git clone https://github.com/Dextan-solutions/ojuri.git
cd ojuri

# Virtual environment
python3.12 -m venv .venv
source .venv/bin/activate

# Install Ojuri (editable mode — local edits to source files take effect immediately)
pip install --upgrade pip
pip install -e .

# Install Claude Code
npm install -g @anthropic-ai/claude-code
claude /login   # opens a browser to authenticate

# Verify
python -m pytest -q --deselect tests/integration/test_correlator_e2e.py
# Expected: 191 passed
```

If any tests fail or any tool is missing, see [`docs/guide/02-installation.md`](docs/guide/02-installation.md) for troubleshooting.

### 3. Mount your evidence

```bash
sudo ./scripts/open_evidence.sh my_case /path/to/your-image.e01
```

This mounts the E01 disk image read-only at `/evidence/my_case/`. Verify it worked:

```bash
ls /evidence/my_case/Users/   # should list user profile directories
```

If `Users/` isn't there, the mount didn't take — see [`docs/guide/06-troubleshooting.md`](docs/guide/06-troubleshooting.md).

### 4. Run your first investigation

**Disk only:**

```bash
source .venv/bin/activate

python -m ojuri.agents.loop \
  --question "What persistence mechanisms exist for the user accounts on this system?" \
  --evidence-id my_case \
  --evidence-root /evidence/my_case \
  --output /tmp/my_case_analysis \
  --max-iterations 1
```

**Disk + memory (three-agent mode with cross-source correlation):**

```bash
python -m ojuri.agents.loop \
  --question "Identify any processes running in memory that are not configured via standard persistence mechanisms on disk." \
  --evidence-id my_case \
  --evidence-root /evidence/my_case \
  --memory-image /path/to/your-memory.raw \
  --output /tmp/my_case_analysis \
  --max-iterations 1
```

Typical runtime: 5-15 minutes.

### 5. Read the output

After the run, `/tmp/my_case_analysis/` contains:

| File | What it is |
|---|---|
| `findings.json` | Final verified findings (the Investigator's report) |
| `findings_iter1.json` | Per-iteration Investigator output |
| `verdicts_iter1.json` | Auditor's verdicts on those findings |
| `correlations_iter1.json` | Correlator's discrepancies (memory mode only) |
| `correlator_verdicts_iter1.json` | Auditor's second-pass verdicts on correlations |
| `audit.log` | Hash-chained log of every tool call |
| `outputs/seq-NNN.json` | The actual payload from each tool call |
| `status.json` | Run summary |

Detailed explanation of every file and how to interpret them: [`docs/guide/05-understanding-output-files.md`](docs/guide/05-understanding-output-files.md).

### 6. Verify the audit chain

Any reviewer can independently verify that the audit log was not tampered with:

```bash
python scripts/verify_chain.py /tmp/my_case_analysis/audit.log
# Expected: PASS — chain verified, all output payloads match recorded hashes
```

Worked example with sample output: [`docs/guide/04-verifying-the-audit-chain.md`](docs/guide/04-verifying-the-audit-chain.md).

---

## CLI reference

Every flag, with examples: [`docs/guide/03-your-first-investigation.md`](docs/guide/03-your-first-investigation.md).

For quick reference:

```
--question         The analyst case question. Plain English.
--evidence-id      Short identifier for the case.
--output           Directory where findings and audit log are written.
--evidence-root    Absolute path to mounted disk image (e.g. /evidence/my_case).
--memory-image     Optional. Absolute path to memory image (.raw/.mem/.dmp).
                   When given, the Correlator agent runs after the Auditor.
--max-iterations   Max self-correction iterations. Default 3, hard cap 10.
```

Run `python -m ojuri.agents.loop --help` for the same info from the CLI itself.

---

## Architecture (one paragraph)

Ojuri has four layers. The **Reasoning Layer** is three Claude agents (Investigator, Auditor, Correlator) that have no shell access. They can only call typed primitives through the **Capability Layer** — an MCP server with 9 read-only forensic operations. The Capability Layer delegates to the **Backend Layer**, which calls actual DFIR tools (RegRipper, MFTECmd, pyscca, Volatility 3, Python stdlib for SQLite/XML). The **Evidence Layer** is the read-only mount of the disk image (and optionally a memory file).

The audit chain runs through all of them: every primitive call is recorded with a SHA-256 of the previous record, so tampering with any entry breaks every subsequent hash.

Full architecture document: [`docs/architecture/ARCHITECTURE.md`](docs/architecture/ARCHITECTURE.md).
Layered explanation in plain English: [`docs/guide/01-concepts.md`](docs/guide/01-concepts.md).

---

## What's implemented

9 forensic primitives across 6 backend strategies:

| # | Primitive | What it answers |
|---|---|---|
| 1 | `list_evidence_artefacts` | Discovery — where are the artifacts on this volume? (mandatory first call) |
| 2 | `get_registry_autostarts` | What machine-wide (HKLM) autostarts are configured? |
| 3 | `get_user_autostarts` | What per-user (HKCU) autostarts are configured? |
| 4 | `get_userassist` | What did the user actually run, with run counts and timestamps? |
| 5 | `get_scheduled_tasks` | What scheduled tasks exist? (XML parse, 225 tasks on a typical Win10) |
| 6 | `get_browser_artifacts` | What URLs / downloads / bookmarks are in Chrome and Edge? |
| 7 | `get_prefetch_entries` | What programs ran on the system, when, how often? |
| 8 | `get_mft_timeline` | The full NTFS file timeline |
| 9 | `get_memory_pslist` | What processes were running when memory was captured? |

The remaining 21 designed primitives are roadmap, not architectural risk — each new one slots into one of the 6 proven backend strategies. See [`docs/architecture/ARCHITECTURE.md`](docs/architecture/ARCHITECTURE.md) §5.1 and §12.

---

## Documentation

- **For beginners**: [`docs/guide/`](docs/guide/) — plain-English explanations, install troubleshooting, walk-throughs.
- **For architects**: [`docs/architecture/ARCHITECTURE.md`](docs/architecture/ARCHITECTURE.md) — full technical design (1000+ lines).
- **For maintainers**: [`docs/architecture/DECISIONS.md`](docs/architecture/DECISIONS.md) — append-only decision log explaining why every design choice was made.
- **For deployers**: [`REQUIREMENTS.md`](REQUIREMENTS.md) — per-tool platform support, install commands, environment variables.

---

## License

MIT. See [`LICENSE`](LICENSE).

---

## Acknowledgements

Built on the foundation laid by the Protocol SIFT research team at SANS for the Find Evil! AI DFIR Hackathon. The architectural shift to a typed capability boundary is what the competition brief itself describes as the strongest design pattern in the evaluation.
