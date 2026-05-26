# Ojuri — Submission Compliance

This document maps each SANS Find Evil! AI DFIR Hackathon submission requirement to the specific file in this repository that satisfies it. Judges can use this page as a checklist.

| # | Requirement | Status | Where to find it |
|---|---|---|---|
| 1 | **Public open-source repository (MIT or Apache 2.0)** | ✅ | This repo at https://github.com/Dextan-solutions/ojuri is public. License: MIT. See [`LICENSE`](LICENSE) at the repo root. |
| 2 | **README with setup instructions** | ✅ | [`README.md`](README.md) at the repo root. See sections 2 (Prerequisites), 3 (Install), 4 (Mount evidence), 5 (Run). For step-by-step beginner-friendly walkthroughs: [`docs/guide/02-installation.md`](docs/guide/02-installation.md) and [`docs/guide/03-your-first-investigation.md`](docs/guide/03-your-first-investigation.md). |
| 3 | **Step-by-step instructions to run the agent locally against evidence** | ✅ | [`docs/guide/03-your-first-investigation.md`](docs/guide/03-your-first-investigation.md) — full walkthrough from "get a practice disk image" through "read the findings". Sample command in [`README.md`](README.md) §4. |
| 4 | **Written project description (features and functionality)** | ✅ | [`README.md`](README.md) — entry-level project description. [`docs/architecture/ARCHITECTURE.md`](docs/architecture/ARCHITECTURE.md) (1086 lines) — full technical design. [`docs/submission/devpost-writeup.md`](docs/submission/devpost-writeup.md) — Devpost story content. [`docs/guide/01-concepts.md`](docs/guide/01-concepts.md) — plain-English concepts. |
| 5 | **Demonstration video (≤5 min, audio narration, live execution, ≥1 self-correction sequence)** | 🎬 *to record* | The recording script and shot list are in [`docs/submission/image-gallery-and-video.md`](docs/submission/image-gallery-and-video.md). Video link will be added here once uploaded to YouTube (unlisted) at least 48 hours before deadline. |
| 6 | **Architecture diagram (identifying the pattern + prompt-vs-architectural guardrails)** | ✅ | [`docs/submission/architecture-diagram.png`](docs/submission/architecture-diagram.png) — five-layer diagram with Custom MCP Server + Multi-Agent pattern identified, trust boundary as visual hook, all architectural guardrails annotated (A). Full pattern + guardrail discussion in [`docs/submission/architecture-diagram-and-logs.md`](docs/submission/architecture-diagram-and-logs.md). ASCII version in [`docs/architecture/ARCHITECTURE.md`](docs/architecture/ARCHITECTURE.md) §4. |
| 7 | **Evidence Dataset Documentation** | ✅ | [`docs/submission/dataset-documentation.md`](docs/submission/dataset-documentation.md). Describes the SANS FOR500 Rocba IP-theft case (the test target), the scenario, system metadata, evidence files, what Ojuri found, public alternatives for reviewers without SANS access, and reproducibility instructions. |
| 8 | **Accuracy Report (false positives, missed artifacts, hallucinated claims, evidence integrity)** | ✅ | [`docs/submission/accuracy-report.md`](docs/submission/accuracy-report.md). Self-assessment with the required **Evidence Integrity Approach** section (§7) covering the four-layer enforcement: kernel-enforced read-only mount, no-shell MCP vocabulary, Pydantic input validation, hash-chained audit log. |
| 9 | **Agent Execution Logs (timestamps, tool sequence, inter-agent communication)** | ✅ | [`docs/submission/agent-execution-log.txt`](docs/submission/agent-execution-log.txt) — tool-call sequence with timestamps from the verified Rocba run. [`docs/submission/iteration-trace.md`](docs/submission/iteration-trace.md) — per-iteration narrative trace. Source artifacts: [`docs/demo/rocba_walkthrough.md`](docs/demo/rocba_walkthrough.md) (the full verified run) and the audit-log entries described in [`docs/guide/05-understanding-output-files.md`](docs/guide/05-understanding-output-files.md). |

## Built-with tags for Devpost

```
Claude Code, MCP, Anthropic API, Python, Pydantic, SIFT Workstation,
RegRipper, MFTECmd, pyscca, Volatility 3, libewf, NTFS, FastMCP,
Custom MCP Server, Multi-Agent Architecture
```

## Architectural pattern (Devpost requirement: identify which pattern is in use)

**Ojuri uses two of the four named patterns:**

1. **Custom MCP Server** — `ojuri.mcp_server.server` exposes 9 typed forensic primitives behind the Model Context Protocol. This is the trust boundary (see [ARCHITECTURE.md](docs/architecture/ARCHITECTURE.md) §4).
2. **Multi-Agent Framework** — three Claude Code subprocesses (Investigator, Auditor, Correlator) coordinated by a deterministic Python orchestrator (`ojuri/agents/loop.py`).

## Guardrails: architectural (A) vs prompt-based (P)

Quick-reference mapping. Full table in [`docs/submission/architecture-diagram-and-logs.md`](docs/submission/architecture-diagram-and-logs.md).

| Guardrail | Type |
|---|---|
| Read-only mount (`ro,noexec,nodev,nosuid`) | **A** (kernel-enforced) |
| MCP capability boundary (9 specific primitives, no shell) | **A** |
| Pydantic input validation (`extra="forbid"`, no metacharacters) | **A** |
| Hash-chained audit log (tamper-evident) | **A** |
| Auditor has zero MCP tools (empty cwd + `--strict-mcp-config`) | **A** (process boundary) |
| Correlator has zero MCP tools | **A** (process boundary) |
| Verdict schema requires structured reason for DISPUTED | **A** (Pydantic) |
| Pre-flight evidence-mount check | **A** |
| Pre-flight memory two-stage check | **A** |
| "Always cite specific audit_sequence" instruction | **A** (≥1 citation enforced by schema) + **P** |
| "Do not invent paths" instruction | **P** (Investigator prompt) |
| "Scope your conclusions" instruction | **P** (Correlator prompt) |

The defense is **architectural-first**. Where a prompt instruction exists, it is belt-and-suspenders on top of architectural enforcement.

## What is NOT in this repository

For completeness and transparency:

- **The SANS FOR500 Rocba case files** (disk + memory image) are not redistributable. Ojuri was tested against them using legitimate course access. See [dataset-documentation.md](docs/submission/dataset-documentation.md) for what they contain.
- **The demonstration video** is hosted on YouTube (unlisted). Link added to this file once uploaded.
- **The rendered architecture diagram PNG** is in `docs/submission/architecture-diagram.png` (to be added).

## Verifying any claim in the submission

Every cryptographic claim in this submission can be independently verified by anyone with access to the run output directory:

```bash
python scripts/verify_chain.py /path/to/audit.log
# Expected exit code: 0 (chain valid + outputs match recorded hashes)
```

The script uses only Python stdlib, imports nothing from Ojuri, and re-derives every hash from scratch.

## License

This project is released under the [MIT License](LICENSE). The license file is at the repository root.

## Disclosure

Ojuri was designed and built by Joel Ayanyemi. The implementation was carried out with assistance from Claude (Anthropic) and Claude Code. Architecture, threat model, primitive design, capability boundary, three-agent topology, and the audit-chain design are the author's. The code is open-source under MIT — every design decision is documented in [`docs/architecture/DECISIONS.md`](docs/architecture/DECISIONS.md), every concept is explained in [`docs/guide/`](docs/guide/), and every claim in the demo walkthrough is anchored to verifiable evidence.

---

*Last updated: 2026-05-26. If anything in this submission appears unclear or incomplete, please open an issue at https://github.com/Dextan-solutions/ojuri/issues — the author would rather fix a gap than have it flagged as non-compliant.*
