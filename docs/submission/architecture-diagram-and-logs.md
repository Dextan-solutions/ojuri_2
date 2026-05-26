# Architecture Diagram + Agent Execution Logs

This file covers Devpost submission items 3 (architecture diagram) and 8 (agent execution logs).

---

## Part 1 — Architecture Diagram (Devpost final-reminder item 3)

Devpost requires an architecture diagram showing how components connect, with explicit identification of:
- The architectural pattern (Direct Agent Extension / Custom MCP Server / Multi-Agent Framework / Alternative Agentic IDE)
- Prompt-based vs architectural guardrails

Upload as image or PDF.

### Our pattern: **Custom MCP Server + Multi-Agent**

Ojuri is both:
- A **Custom MCP Server** (we built `ojuri.mcp_server.server`, a domain-specific MCP server exposing 9 typed forensic primitives — not a wrapper over an existing one)
- A **Multi-Agent system** (three Claude agents — Investigator + Auditor + Correlator — coordinated by a deterministic Python orchestrator)

Tag both on Devpost.

### What the diagram should show

Source of truth: ARCHITECTURE.md §4 has the canonical ASCII diagram. The image you submit should be a **graphical reproduction** of that diagram with the following annotations made explicit:

**Layers (top to bottom):**
1. Reasoning Layer — three boxes (Investigator, Auditor, Correlator) — labeled **UNTRUSTED**
2. Capability Layer — Ojuri MCP server box — labeled **TRUST BOUNDARY**
3. Backend Layer — boxes for RegRipper, MFTECmd, pyscca, Volatility 3, sqlite3, XML parser — labeled **TRUSTED, swappable**
4. Evidence Layer — disk image + memory image — labeled **IMMUTABLE (kernel-enforced ro,noexec,nodev,nosuid)**
5. Verifier (independent) — `verify_chain.py` — sitting beside the audit log, labeled **stdlib only, no Ojuri imports**

**Arrows:**
- Investigator → MCP (Capability layer) — labeled "MCP calls (typed primitives only)"
- Auditor → audit.log + outputs/ — labeled "READ-ONLY, no MCP tools"
- Correlator → audit.log + outputs/ + findings — labeled "READ-ONLY, no MCP tools"
- Auditor → Correlator's output (second pass) — dashed arrow labeled "verifies correlator citations"
- MCP server → Backend layer — labeled "in-process dispatch"
- Backend layer → Evidence layer — labeled "filesystem reads only"
- Audit log records produced by every MCP call (line going horizontally from Capability layer to a "audit.log" box)
- verify_chain.py → audit.log (independent verification arrow)

**Guardrail annotations (the Devpost requirement):**

Mark each control as **A** (architectural — enforced by code/OS) or **P** (prompt-based — relies on the LLM following instructions).

| Guardrail | Type | Where |
|---|---|---|
| Read-only mount (`ro,noexec,nodev,nosuid`) | **A** | Kernel VFS — Evidence layer |
| MCP capability boundary (9 specific primitives, no shell) | **A** | MCP server schema — Capability layer |
| Pydantic input validation (`extra="forbid"`, no metacharacters) | **A** | Server boundary — Capability layer |
| Hash-chained audit log (tamper-evident) | **A** | Audit logger after each primitive call |
| Auditor has zero MCP tools (empty cwd + `--strict-mcp-config`) | **A** | Subprocess launch — Reasoning layer |
| Correlator has zero MCP tools | **A** | Subprocess launch — Reasoning layer |
| Auditor's verdict schema requires structured reason for DISPUTED | **A** | Pydantic schema validator |
| Pre-flight evidence-mount check | **A** | Orchestrator (before subprocess spawn) |
| Pre-flight memory two-stage check | **A** | Orchestrator (before subprocess spawn) |
| Investigator's "do not invent paths" instruction | **P** | Investigator system prompt |
| Investigator's "always cite specific audit_sequence" instruction | **P** + **A** (schema enforces ≥1 citation) | System prompt + Pydantic |
| Correlator's "do not claim malice / scope your conclusions" instruction | **P** | Correlator system prompt |

The mix is **architectural-first.** Where a prompt instruction does exist (e.g. "be honest about scope"), it's belt-and-suspenders on top of architectural enforcement, not the sole guardrail.

### Tools to create the diagram

Pick one:

- **Excalidraw** (https://excalidraw.com/) — free, browser-based, has the right "hand-drawn but readable" look. Export as PNG or SVG. Best for hackathon submissions.
- **draw.io / diagrams.net** (https://app.diagrams.net/) — free, more polished/corporate look. Export as PNG/PDF/SVG.
- **Figma** — if you have an account, more control. Export as PNG.
- **Mermaid in a renderer** — if you prefer code-defined diagrams, but the layered boxes-with-arrows look is awkward in Mermaid. Use draw.io instead.

### A starter Excalidraw concept

For Excalidraw specifically, here's a layout cheat-sheet:

```
[Investigator] [Auditor] [Correlator]    ← 3 rounded rectangles in a row, labeled "UNTRUSTED" in red
       │           │           │
       ↓           ↓           ↓
   ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━     ← thick line labeled "TRUST BOUNDARY"
              │
       [MCP Server]                       ← rectangle in center, with "9 primitives" subtext
              │
       [Backend Layer]                    ← rectangle, with tool names listed
              │
       [Evidence (read-only)]             ← rectangle, with "kernel-enforced" label

   [audit.log]  ←→  [verify_chain.py]    ← separate elements off to the side
```

Color coding:
- **Red border** for untrusted elements (the three agents)
- **Black or dark blue** for the trust boundary line — make it thick
- **Green** for trusted/deterministic elements (Backend, Evidence, Verifier)
- **Grey or gold** for the audit log

Annotate every guardrail with **A** or **P** as a small label.

### File to upload to Devpost

Whatever you produce, save as `docs/submission/architecture-diagram.png` (or `.pdf`) in the repo, and upload the same file to Devpost.

---

## Part 2 — Agent Execution Logs (Devpost final-reminder item 8)

Devpost asks for "structured logs showing the full agent communication and tool execution sequence." For Ojuri's three-agent setup, this means **tool execution logs with timestamps**, **agent-to-agent communication (the per-iteration file handoffs)**, and **iteration-over-iteration traces** if applicable.

The good news: Ojuri produces these automatically. We just need to expose them clearly.

### What to include

Three log-derived artifacts. The hackathon judges should be able to look at these and understand exactly what happened.

#### A. Audit log timeline

The audit log itself is the canonical tool-execution sequence:

```bash
cat /tmp/correlator_debug/rocba_e2e/audit.log | jq -r '"\(.sequence)\t\(.timestamp_utc)\t\(.tool_name)\t\(.this_record_hash[:23])"'
```

Output (real, from the Rocba run):

```
1    2026-05-23T15:09:33.336485+00:00    list_evidence_artefacts    sha256:5755b682f0ec026af
2    2026-05-23T15:09:46.907507+00:00    get_memory_pslist          sha256:796bbee918d236887
3    2026-05-23T15:10:04.703153+00:00    get_registry_autostarts    sha256:7f02e9cd8537ad850
4    2026-05-23T15:10:04.984036+00:00    get_user_autostarts        sha256:0dd847c6934d37fe8
5    2026-05-23T15:10:05.689166+00:00    get_user_autostarts        sha256:bfcbf910dd82e9689
6    2026-05-23T15:10:06.280315+00:00    get_scheduled_tasks        sha256:15792280046926c37
```

Save this output as `docs/submission/agent-execution-log.txt`.

#### B. The verdict files (agent-to-agent communication)

The three-agent handoff happens via JSON files:

- `findings_iter1.json` → from Investigator to Auditor
- `verdicts_iter1.json` → from Auditor back to orchestrator (and to Correlator as filter source)
- `correlations_iter1.json` → from Correlator to Auditor (second pass)
- `correlator_verdicts_iter1.json` → from Auditor to orchestrator (final exit code aggregation)

These ARE the agent-to-agent message logs. They're already in the run output directory.

#### C. Per-iteration trace

For a single-iteration run (Rocba), this is just one iteration:

```
[loop] evidence=rocba_test max_iterations=1 output=/tmp/correlator_debug/rocba_e2e
[pre-flight] memory-image size check: 19.05 GB >= 100 MB OK
[pre-flight] probing memory image /cases/rocba/Rocba-Memory/Rocba-Memory.raw...
[pre-flight] memory image probe passed.
[pre-flight] No prior audit log; chain trivially valid (fresh run).
[loop] 10 MCP tool(s) available to Investigator.
[loop] ===== iteration 1/1 =====

  → Investigator subprocess spawned (claude -p, cwd=repo root, MCP tools enabled)
  → 6 primitive calls made (see audit.log)
  → findings_iter1.json written (6 findings)
  → Investigator exited cleanly, total duration 2 min 36 s

  → Auditor subprocess spawned (claude -p, cwd=/tmp/ojuri_auditor_<pid>_1, --strict-mcp-config, ZERO MCP tools)
  → audit.log read, findings_iter1.json read, outputs/seq-001..006.json read
  → For each finding, each citation was checked against the recorded payload
  → verdicts_iter1.json written: 6/6 VERIFIED, overall: all_verified
  → audit_log_hash recorded: sha256:71edb1d7...
  → Auditor exited cleanly, total duration 1 min 21 s

[loop] iteration 1: 6/6 VERIFIED -> success
[loop] ===== correlation phase (iteration 1) =====

  → Correlator subprocess spawned (claude -p, cwd=/tmp/ojuri_correlator_<pid>_1, --strict-mcp-config, ZERO MCP tools)
  → findings + verdicts + audit.log + outputs/ read
  → Cross-source reasoning across memory state and disk persistence
  → correlations_iter1.json written: 15 discrepancies (8 HIGH process_not_persisted, 1 MEDIUM persisted_not_running, 3 LOW persisted_not_running, 3 INFORMATIONAL name_mismatch_resolved)
  → Correlator exited cleanly, total duration 5 min 30 s

  → Auditor subprocess spawned (SECOND PASS, --strict-mcp-config, ZERO MCP tools)
  → audit.log re-read, outputs/ re-read, correlations_iter1.json read
  → For each discrepancy, each citation was checked
  → correlator_verdicts_iter1.json written: 15/15 VERIFIED, overall: all_verified
  → audit_log_hash recorded: sha256:71edb1d7... (same as iteration 1)
  → Auditor exited cleanly, total duration 3 min 25 s

[loop] correlator produced 15 discrepancy(ies). correlation verdicts: 15/15 VERIFIED -> ok
[loop] final report: /tmp/correlator_debug/rocba_e2e/findings.json (status=success)

Total wall-clock: 12 min 54 s
Final exit code: 0
```

Save this as `docs/submission/iteration-trace.md` (or include it in the agent-execution-log file).

If you want a multi-iteration trace for the Devpost submission (because the rules ask for one), include the **unit test output** for `tests/integration/test_agent_loop.py::test_two_iteration_self_correction` — it shows the full Investigator → Auditor → DISPUTED → Investigator-corrects → Auditor-VERIFIED cycle. Capture it with:

```bash
python -m pytest tests/integration/test_agent_loop.py::test_two_iteration_self_correction -v 2>&1 | head -40
```

#### D. Token usage estimate (optional but useful)

We don't have exact token counts from the Rocba run, but Claude Code typically logs them. For future runs, you can extract approximate usage from the Anthropic API console (https://console.anthropic.com) — find the run by timestamp and note the input/output token counts for each agent subprocess.

A rough per-run estimate from this submission:

- Investigator: ~80,000 input tokens (system prompt + tool list + 6 primitive outputs) + ~5,000 output tokens
- Auditor (1st pass): ~100,000 input (system prompt + findings + audit.log + outputs/) + ~3,000 output
- Correlator: ~120,000 input (verified findings + audit.log + outputs/) + ~8,000 output
- Auditor (2nd pass): ~50,000 input + ~2,000 output

Total approximate: ~350,000 input tokens, ~18,000 output tokens. At Claude 3.5 Sonnet pricing that's roughly $1.50-$2.50 per run. (Update with current model pricing when you submit.)

---

## File structure for the submission folder

After this session, your `docs/submission/` folder should contain:

```
docs/submission/
  devpost-writeup.md             ← Main text (paste into Devpost form fields)
  accuracy-report.md             ← Devpost final-reminder #6
  dataset-documentation.md       ← Devpost final-reminder #5
  image-gallery-and-video.md     ← This session: screenshots + video script
  architecture-diagram.md        ← This file
  architecture-diagram.png       ← You create this (Excalidraw / draw.io)
  agent-execution-log.txt        ← Output of the jq tool-name listing
  iteration-trace.md             ← The per-iteration narrative above
```

The README can link to `docs/submission/` for judges who want the full submission context — or those files can stay scoped to just this submission cycle.
