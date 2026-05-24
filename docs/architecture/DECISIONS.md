# Architecture Decisions Log

**Append-only.** Each entry records: date, decision title, context, alternatives
considered, rationale, and related commits/sections. Never edit or delete a past
entry — supersede it with a new dated entry that references it. Commit hashes are
short SHAs on `main` at time of writing.

---

## 2026-05-13 — Capability-based security for DFIR AI

**Context:** Protocol-SIFT-style designs expose `execute_shell_cmd` to LLMs;
hallucinations then cause real spoliation and fabricated-finding risk.
**Decision:** Replace shell access with typed forensic primitives. The agent can
only call functions the MCP server explicitly exposes; there is no shell.
**Alternatives:** Prompt-only constraints (rejected — LLM adherence is
statistical, not architectural); read-only mount only (rejected — does not
address fabricated findings).
**Rationale:** Architecture beats prompt. Eliminating the capability eliminates
a whole class of failures rather than reducing its probability.
**Related:** ARCHITECTURE.md §3–4; commit `b805874` (initial scaffold of the
capability-layer structure).

---

## 2026-05-14 — stdlib `json.dumps` for canonicalisation (not RFC 8785)

**Context:** The audit chain needs byte-stable serialisation for SHA-256.
**Decision:** Use Python stdlib
`json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`.
**Alternatives:** Full RFC 8785 / JCS (rejected — adds a dependency, no stdlib
coverage; functional equivalence for our fixed payload shapes).
**Rationale:** Pragmatic. Our primitive inputs/outputs are a fixed set with no
exotic Unicode or number forms; `sort_keys` + compact separators give
byte-stability. `verify_chain.py` reimplements the same canonicalisation
independently for drift detection.
**Related:** ARCHITECTURE.md §6.2; commit `10bf333` (hash-chained audit logger),
`524c772` (independent verifier).

---

## 2026-05-15 — `pyscca` direct C-extension call (not subprocess)

**Context:** `get_prefetch_entries` must parse Win10 prefetch (`.pf`,
MAM-compressed).
**Decision:** Direct in-process `pyscca` call (the official `libscca` Python
binding). No subprocess.
**Alternatives:** PECmd subprocess (rejected — requires .NET); a third-party
prefetch parser script (rejected — adds a dependency); ad-hoc parser (rejected —
unsafe, not court-vetted).
**Rationale:** `pyscca` is the official libscca binding, license-clean and
in-process. It also demonstrates the capability layer is tool-agnostic
(backend strategy B).
**Related:** ARCHITECTURE.md §5.2–5.3; commit `9bd7c2f`.

---

## 2026-05-16 — MFTECmd subprocess + CSV (not analyzeMFT)

**Context:** `get_mft_timeline` needs robust `$MFT` parsing.
**Decision:** MFTECmd via subprocess with `--csv`; UTF-8-with-BOM handled via
`encoding="utf-8-sig"`.
**Alternatives:** `analyzeMFT --json` (rejected after empirical probe — broken
output: ~6,318 rows for 117 real records, with binary-blob escapes).
**Rationale:** MFTECmd is mature and well-maintained and produces clean CSV.
The BOM-handling requirement was discovered empirically, not assumed.
**Related:** ARCHITECTURE.md §5.2–5.3; commit `b3b1969`.

---

## 2026-05-17 — Dual-agent design: Option 4 + Pattern B + Format 2 + bounded self-correction

**Context:** The Reasoning Layer must address Find Evil!'s "autonomous
execution quality" and "hallucination management" criteria.
**Decision:** Hybrid architecture (Option 4) — Investigator in the main Claude
Code session, Auditor as an isolated subprocess. Auditor reads the audit log
only (Pattern B). Findings are structured records with citations (Format 2).
Bounded self-correction (3 iterations default, hard cap 10).
**Alternatives:** Single session with two personas (rejected — same model
self-reviewing, weak defensibility); two fully separate long-lived processes
(rejected — overcomplicated for the MVP).
**Rationale:** The Auditor's no-tool constraint is architecturally enforced via
subprocess isolation + `--strict-mcp-config`, not prompt-instructed. Structured
findings make verification mechanical.
**Related:** ARCHITECTURE.md §8; [docs/design/agents.md](../design/agents.md);
commit `6074dd4`.

---

## 2026-05-17 — Two-stage evidence layer (open + mount)

**Context:** Need to handle multiple forensic image formats (E01, raw, …) while
preserving the audited hardening properties of `mount_evidence.sh`.
**Decision:** Add `scripts/open_evidence.sh` that detects the format and
prepares a raw filesystem tree; the existing `mount_evidence.sh` does the final
hardening **unchanged**.
**Alternatives:** Extend `mount_evidence.sh` in place (rejected — couples
format handling with hardening); a separate script per format (rejected —
fragments the workflow).
**Rationale:** Separation of concerns. `open_evidence.sh` owns format;
`mount_evidence.sh` owns hardening. Composable, and the audited hardening path
stays stable as formats are added.
**Related:** ARCHITECTURE.md §7; `scripts/open_evidence.sh` (uncommitted at
time of writing — pending review).

---

## 2026-05-17 — Robust read-only mount: kernel `ntfs3` fallback (empirical)

**Context:** First real-evidence mount. `/cases/rocba/rocba-cdrive.e01` is a
single NTFS *volume* image (no Sleuth Kit-recognised partition table; `mmls`
exits 1; `fdisk` reports a false-positive "dos" label with out-of-range
entries). `ntfs-3g` (the default-driver mount) **rejected it** with
`Failed to read last sector (170764286): Invalid argument` — the NTFS-recorded
size is a few sectors larger than the imaged sector count (a missing backup
boot sector, common when a partition rather than a whole disk is imaged).
**Decision:** `open_evidence.sh` mounts via a `loop_mount_ro` helper that tries
the kernel default driver first, then falls back to the in-kernel `ntfs3`
driver with `ro,noatime`. The image mounts cleanly under `ntfs3`.
**Alternatives:** `ntfsfix` (rejected — writes to the volume, destroys chain of
custody); `ntfs-3g -o force` (rejected — enables recovery/write semantics);
computing a partition offset with `mmls`/`losetup` (not applicable — this is a
volume, not a partitioned disk).
**Rationale:** `ntfs3 -o ro` is in-kernel, performs no journal replay or
recovery on a read-only mount, and is non-modifying — forensically safe. This
is standard practice for volume images with a trailing-sector mismatch, not a
workaround. The fallback is generic (default driver still serves clean images
and non-NTFS filesystems). This deviates from the literal Stage-1 sketch
(`mount ewf1` directly), which silently assumed a clean single-volume image;
the deviation is recorded here per the no-silent-deviation rule.
**Related:** ARCHITECTURE.md §7.2–7.3; `scripts/open_evidence.sh`
(`loop_mount_ro`); verified end-to-end on `rocba_test` (Win10 volume: 211
Prefetch `.pf`, `$MFT` 469 MB, `Users/fredr` + `Users/srl-h` NTUSER.DAT).

---

## 2026-05-17 — Baseline evidence: per-file I/O error tolerance

**Context:** First real-evidence baseline (`rocba_test`). `baseline_evidence.py`
aborted on the first `OSError` raised while walking/hashing the tree, blocking
the workflow. The brief anticipated the trigger would be `$GetCurrent/media`-type
`OSError [Errno 5]` (Input/output error) — sectors outside the imaged region.
**Empirically the cause was different** and is recorded here per the
no-silent-deviation rule: on this Win10 volume mounted read-only via the
in-kernel `ntfs3` driver (see 2026-05-17 "Robust read-only mount"), `$GetCurrent`
hashed cleanly and **zero** `Errno 5` occurred. Instead **18,611 files raised
`OSError [Errno 22]` (EINVAL)** — the well-known `ntfs3` behaviour of refusing
reads of transparently NTFS/WOF-compressed files (`ntfs-3g` would decompress
them) — concentrated under `Windows/` (15,843) and `Program Files*/` (2,722).
Also observed: 6 × `Errno 13` (EACCES, incl. 2 `Windows.old/.../DriverStore`
*directories* surfaced via the `os.walk` error callback) and 1 × `Errno 2`
(ENOENT). The error-tolerance requirement is identical regardless of which
errno fires.
**Decision:** Catch `OSError` per-file (`lstat`/`open`/`read`) and per-directory
(via `os.walk(onerror=…)`) during the walk. Maintain a `skipped` list in the
output JSON with `{path, error_class, errno, message}`. Continue baselining the
rest of the tree. Non-zero exit only on catastrophic failure (zero files
hashed). Skipped count is printed to stderr so it is visible to the analyst.
Legacy top-level keys (`total_files`, `total_bytes`, `algorithm`,
`evidence_root`, `baseline_created_utc`) are retained alongside the new
`mount_point`/`baseline_timestamp_utc`/`skipped`/`summary` keys so `--verify`
and the evidence-layer integration test remain green.
**Alternatives:** Crash on first error (rejected — incompatible with real
evidence); silently skip without recording (rejected — chain-of-custody
requires accountability for every file in the source tree). Re-mounting via
`ntfs-3g` to decompress the EINVAL files (out of scope here — the evidence
layer mount path is IMMUTABLE per ARCHITECTURE.md §7.3 and not edited by this
task; logged below as a known limitation).
**Rationale:** Forensic baselining is a tamper-detection mechanism, not an
integrity gate. Files that cannot be hashed today must be recorded as such so
any future change (including the file later becoming readable) is detectable.
**Known limitation (flagged, not fixed here):** 18,611 NTFS/WOF-compressed
system files are unhashed under the `ntfs3` mount. They are *accounted for* in
`skipped` (chain of custody intact) but not yet *content-baselined*. A future
decision should evaluate an `ntfs-3g` re-mount or a WOF-aware reader to close
this gap; this is a driver limitation, not a defect in `baseline_evidence.py`.
**Related:** ARCHITECTURE.md §7.3; `scripts/baseline_evidence.py`; verified
end-to-end on `rocba_test` (**206,679 hashed, 18,618 skipped, 57,804,944,481
bytes hashed**, 649.9 s, exit 0).

---

<!-- Append new decisions below this line. Do not edit entries above. -->

## 2026-05-17 — WOF reparse-point clarification (correction to prior entry)

Context: After committing the per-file I/O error tolerance fix, deeper
investigation revealed the actual nature of the 18,611 skipped files.
The previous entry described them as "transparently NTFS/WOF-compressed
system files." This framing implies the files are *content-compressed*
on the volume — implying a decompressor would solve the problem.
Empirical evidence:
- On ntfs-3g mount of the same volume, these files appear as 34-byte
  symbolic links reporting "unsupported reparse tag 0x80000017".
- stat output: "unsupported reparse tag 0x80000017" — this is
  IO_REPARSE_TAG_WOF, the Windows Overlay Filter reparse tag.
- WOF reparse points are NOT compressed file content stored in NTFS.
  They are *pointers* to a separate WIM (Windows Imaging Format) backing
  store. Actual file content lives in that backing store, indexed by
  the reparse point's metadata.
- Reading these files requires (a) Windows' kernel WOF driver, or
  (b) a Linux WOF decompressor library that locates the WIM backing
  store and decompresses the indexed bytes using Microsoft's XPRESS
  compression variants. No mature Linux implementation exists for (b).
- Dual-FUSE strategy (ntfs3 primary + ntfs-3g secondary mount) was
  empirically tested and DOES NOT help — both drivers fail at the
  same WOF reparse-tag layer.
Decision: Document the correct root cause. The baseline limitation is
a fundamental Linux NTFS-driver constraint, not an Ojuri defect.
Roadmap path forward is a native Windows port of Ojuri, not a Linux
workaround.
Alternatives explored and rejected:
- ntfs-3g -o force,ro as primary mount: rejected — force flag bypasses
  volume validation that exists for tamper detection; chain-of-custody
  question outweighs the marginal benefit.
- Dual-FUSE mount (ntfs3 + ntfs-3g): empirically tested; ntfs-3g hits
  same wall on WOF reparse points. No benefit.
- Native Linux WOF decompressor library: out of scope; no mature
  production-grade implementation exists; building one is 200-500
  hours of engineering effort.
- Native filesystem access via Python NTFS library instead of mounted
  volume: substantial new architecture replacing the kernel-mount
  read-only enforcement; out of scope.
Rationale: The skipped files are system DLLs, MSIX bundle contents,
and Windows catalog files. Empirical analysis of the rocba_test
baseline confirmed: of 18,618 skipped paths, 0 are in user document
directories. The IP-theft demo case's analytical evidence (NTUSER.DAT,
SYSTEM hive, MFT, Prefetch, OneDrive/Dropbox/iCloud content
directories) all hashed successfully.
Related: ARCHITECTURE.md §7.3 (corrected); §12 roadmap (native
Windows port added); scripts/baseline_evidence.py (no code change —
the per-file tolerance is exactly right regardless of cause).

---

## 2026-05-17 — Evidence discovery primitive (mandatory first call)

Context: The first three primitives (registry/prefetch/MFT) require explicit
paths to artifacts. The orchestrator was passing these via CLI flags
(--ntuser-hive, --prefetch-dir, --mft-file). This couples the orchestrator
to case-specific knowledge and prevents the agent from autonomously discovering
evidence on new cases. Per ARCHITECTURE.md §8 (Reasoning Layer) and the
Find Evil! "autonomous execution quality" criterion, the agent should
discover its own evidence paths.
Decision: Implement list_evidence_artefacts as the 4th MCP primitive.
Output schema includes user profiles, system hives, prefetch directories,
and MFT files. Mandatory: the Investigator system prompt requires this
primitive be called first on every case. The orchestrator's CLI now
requires --evidence-root (replacing --ntuser-hive/--prefetch-dir/--mft-file).
Alternatives: Optional discovery (rejected — leaves the door open for the
Investigator to skip discovery and miss artifacts); scripted helper that
prints paths (rejected — outside the audit chain; not chain-of-custody
compliant); discovery as part of evidence layer (rejected — would couple
evidence opening to NTFS knowledge; better as a separate primitive).
Rationale: Pure-Python walk, no subprocess, tolerant of partial failures.
This is the fourth backend pattern (in addition to subprocess+regex,
direct library, subprocess+CSV).
Related: ARCHITECTURE.md §5.2, §8; ojuri/mcp_server/primitives/list_evidence_artefacts.py;
ojuri/agents/loop.py main(); verified end-to-end on rocba_test.

## 2026-05-18 — Permission model: --allowedTools per agent
Context: First real agent run (run1, evidence rocba_test) failed with
Investigator unable to call any MCP primitive. Empirical investigation
showed claude -p (non-interactive) defaults to DENYING tool calls
because there's no human to approve them. Permission denial returned
immediately without surfacing as a JSON parse error — instead Claude
returned a polite "tool was blocked" message in the result field.
Decision: Use --allowedTools <list> per agent rather than the broader
--dangerously-skip-permissions:
- Investigator: mcp__ojuri__list_evidence_artefacts, mcp__ojuri__get_registry_autostarts,
  mcp__ojuri__get_prefetch_entries, mcp__ojuri__get_mft_timeline, Write
- Auditor: Read, Write (plus existing --strict-mcp-config)
The Investigator can call only the 4 forensic primitives plus file Write;
it cannot call Bash, Edit, web fetch, or any other built-in tool. The
Auditor cannot call MCP tools at all (allowed list excludes them; also
--strict-mcp-config means none are loaded).
Alternatives:
- --dangerously-skip-permissions: works but bypasses all permission
  checks. Too broad. If the prompt is somehow manipulated to invoke
  Bash, it would execute. The narrower --allowedTools defends against
  prompt-injection escalation.
- Use Claude Code interactive mode (no -p flag): requires human approval
  per tool call. Incompatible with autonomous orchestrator.
- Pre-approve tools in .claude/settings.local.json: works but mixes
  test-environment trust with orchestrator-environment trust; less
  auditable.
Rationale: Surgical permission per agent matches the existing trust
boundary design (Pattern B in §8). The Investigator has access to
exactly what it needs; the Auditor has even less.
Related: ojuri/agents/loop.py (run_investigator, run_auditor cmd lists);
ARCHITECTURE.md §8 (Reasoning Layer; add note about --allowedTools);
first real agent run on rocba_test.

## 2026-05-18 — User-scope persistence primitive (get_user_autostarts)
Context: First real agent run (run2) revealed F-002 — no Ojuri primitive
parses NTUSER.DAT (per-user / HKCU), so user-account-scoped login
persistence is invisible. The case question "what persistence is
configured for the fredr account?" cannot be answered by HKLM data alone.
Decision: Add get_user_autostarts(ntuser_hive_path) as the 5th primitive.
Mirrors get_registry_autostarts (same rip.pl backend, same 'run' plugin
— rip.pl auto-detects hive root). Returns Run/RunOnce/RunOnceEx entries
from the user hive. Investigator's discovery output already provides
NTUSER.DAT paths per user.
Alternatives: Extend get_registry_autostarts with an optional
ntuser_hive parameter (rejected — conflates HKLM and HKCU scopes in one
tool, harder for Investigator to reason about); separate output schema
would still be needed.
Rationale: Separate primitive with clear scope. Backend strategy A
(subprocess+regex) reused. Investigator can choose HKLM, HKCU, or both
based on the case question.
Out of scope for v0: Winlogon (Shell, Userinit), Shell Folders Startup,
and other user-scope persistence vectors — roadmap.
Related: ARCHITECTURE.md §5.2 (new spec); ojuri/mcp_server/primitives/user_autostarts.py;
ojuri/agents/investigator/system_prompt.md (HKCU guidance added).

---

## 2026-05-19 — Audit architecture: hash-only log + per-call output files (Option B)

**Context:** The first real agent runs (run3, run4) revealed the audit log's
integrity model conflicts with the Auditor's verification mandate. The log
stores only `input_hash` and `output_hash`; the Auditor needs to verify
Investigator citations like `entries[0].name == 'GrpConv'` against actual
payload content. Run3 disputed all findings on this basis (payload-level
citations are unprovable against a hash-only log). Run4 crashed when an
Auditor explanation exceeded the 500-char `VerdictReason.detail` limit —
itself a symptom of the Auditor writing long explanations for citations it
structurally could not verify.
**Decision:** Option B — the audit log stays **hash-only** (cryptographic
chain, court-defensible, append-only, small) but each MCP tool call ALSO
writes its full output payload to `<log_parent>/outputs/seq-{N:03d}.json`.
The file holds the exact canonical bytes that were hashed into `output_hash`
(sorted keys, compact separators, no indent), so re-hashing the literal file
reproduces the logged hash. The Auditor reads these files to verify
payload-level citations; `verify_chain.py` optionally re-hashes them and
confirms each matches the record's `output_hash` (new exit code `4` = output
tamper). Output-file write failure logs a warning and continues — the chain
is the integrity guarantee, the output file is a verification aid. Legacy
runs without an `outputs/` dir remain fully chain-verifiable.
**Alternatives:**
- *Option A — store payloads inside the audit log itself.* Rejected: the log
  balloons to potentially GBs (MFT outputs are 100 MB+), with performance
  cost and a far harder-to-inspect chain.
- *Option C — restrict Investigator claims to what hashes alone can prove.*
  Rejected: defeats the point of producing useful findings; the analyst
  would have to re-run every tool by hand to see what was found.
**Rationale:** Separation of concerns. The cryptographic chain stays small,
linear, and append-only (court-defensible properties); the payload storage
is a verification aid that is itself tamper-evident via `output_hash`. Two
layers, each doing one job, both independently auditable.
**Related:** `ojuri/mcp_server/audit/__init__.py` (`record()` writes
`outputs/` files); `ojuri/agents/auditor/system_prompt.md` (Auditor reads
outputs to verify citations); `ojuri/agents/loop.py` (Auditor `--add-dir`
for `outputs/`); `scripts/verify_chain.py` (output cross-check, exit 4);
also bumped `VerdictReason.detail` from 500 → 3000 chars
(`ojuri/agents/auditor_verdict.py`); ARCHITECTURE.md §6.5, §8.

## 2026-05-19 — Three follow-on fixes from run6

Context: Run6 (architectural Option B in place, all 3 prior bug fixes
committed) produced 1/2 VERIFIED in iteration 1 — F-001 (HKLM autostarts)
verified cleanly via the new outputs/ files. F-002 (claimed HKCU was
denied) was correctly DISPUTED by the Auditor: the Investigator
hallucinated permission-denial language without a citable audit record.
The orchestrator then crashed reading iter2 findings due to two
empirically-too-small Pydantic max_length caps.

Root cause of the hallucination: get_user_autostarts was missing from
ojuri/agents/loop.py's --allowedTools list. When the primitive was added
in commit 521024f, the wire-in to the Investigator's allowed-tools list
was missed. Claude Code's permission layer denied the call; the
Investigator's response interpreted the denial but produced no valid
citation.

Decision: Three fixes in one commit:
- Add mcp__ojuri__get_user_autostarts to --allowedTools in loop.py
- Bump FindingCitation.excerpt max_length 200 → 500 (real registry-
  output JSON exceeds 200)
- Bump FindingClaim.summary max_length 200 → 500 (nuanced summaries
  need room)

Related: ojuri/agents/loop.py (allowedTools); ojuri/agents/finding.py
(schema bumps); tests/unit/test_finding.py.

## 2026-05-19 — Bump FindingClaim.detail 2000 → 5000 (follow-up to run6)
Context: After commit 3e4c503 (which bumped excerpt and summary 200→500),
a follow-up run hit findings.0.claim.detail > 2000 chars. The Investigator
was explaining iteration-rebinding logic in the detail field and exceeded
the 2000-char cap.
Decision: Bump max_length 2000 → 5000. Same empirical pattern as the
prior bumps. Comment in the schema notes the run6 follow-up surfaced this.
Rationale: Iteration-rebinding language (where the Investigator explains
how the current iteration's audit evidence supersedes prior iterations')
adds 500-1500 chars beyond a normal forensic detail. 5000 provides
sufficient room without unbounded growth.
Related: ojuri/agents/finding.py (FindingClaim.detail); tests/unit/test_finding_schema.py
(2 new boundary tests).

## 2026-05-19 — Systematic char-limit audit: narrative-field safety ceiling
Context: Four successive runs each surfaced a different narrative-field
max_length crash (VerdictReason.detail 500, FindingCitation.excerpt 200,
FindingClaim.summary 200, FindingClaim.detail 2000). Each fix-and-bump
commit felt sufficient; the next run found another field. The pattern:
tight caps on narrative LLM output are a brittleness, not a defense.
Decision: Apply a principled distinction across all agents schemas:
- NARRATIVE fields (summary, detail, excerpt, message, etc.): single
  safety ceiling of 20000 chars. Large enough that no real forensic
  output triggers it; small enough to catch a runaway LLM producing
  100KB of garbage. The ceiling is for protection, not correctness.
- IDENTIFIER fields (finding_id, tool_name, primitive_name, path
  patterns, hashes): keep existing constraints. They're structured;
  length matters.
Alternatives considered:
- Remove max_length entirely on narrative fields. Rejected — no upper
  bound risks context-window blow-up if an LLM produces extreme output.
- Higher ceiling (50000 or 100000). Rejected — 20000 is a comfortable
  margin and matches typical LLM output budgets per turn.
- Keep bumping field-by-field. Rejected — that pattern produced 4
  consecutive empirical bumps and would have produced more.
Rationale: The original 200/500/2000 limits encoded an assumption that
never matched LLM reality. The systematic fix encodes the right
abstraction: narrative caps exist as safety ceilings, not content
limits.
Related: ojuri/agents/finding.py; ojuri/agents/auditor_verdict.py;
tests/unit/test_finding_schema.py; tests/unit/test_auditor_verdict_schema.py.

---

## 2026-05-22 — Execution-evidence primitive (get_userassist)
Context: get_user_autostarts (the 5th primitive, 2026-05-18) answers what is
*configured* to autostart for a user, but nothing in the catalogue answered
what the user *actually ran*. UserAssist
(HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist) records
every program launched from the Explorer shell (Start menu, double-click)
with a run count and last-execution time — the per-user execution counterpart
to the per-user configuration that get_user_autostarts already covers. It was
catalogue row #6 (§5.1), previously designed-not-built.
Decision: Add get_userassist(ntuser_hive_path) as the 6th implemented
primitive. Same SIFT backend (SiftRegistryBackend, new method), same rip.pl
subprocess pattern, plugin 'userassist' (which ROT13-decodes the value names).
Input is a single NTUSER.DAT hive (called once per user); output mirrors
get_user_autostarts: typed entries with primitive_name anti-spoof literal,
total_entries, username derived from the hive path's parent directory.
Parser: a bare-timestamp line ("YYYY-MM-DD HH:MM:SSZ") sets the execution
time for the indented "<program> (<count>)" lines beneath it; the tolerant
scan skips lines it cannot parse (including the "no time stamps" session
counters, which are bookkeeping not executions).
Note on dating: the task brief specified a "2026-05-19" entry, but the
decision is recorded with the actual current date (2026-05-22) to keep the
log truthful — backdating a decision log is the wrong precedent.
Out of scope for v0: focus_time_ms is always None — the 'userassist' plugin
(v.20170204) does not emit per-entry focus time; the field exists so a
focus-time-aware backend can populate it later.
Same allowedTools bug as run6 avoided: mcp__ojuri__get_userassist was added
to run_investigator()'s --allowedTools in loop.py at creation time.
Rationale: Highly complementary to get_user_autostarts for the demo
narrative (configured vs. actually-run) and to get_prefetch_entries
(per-user vs. machine-wide execution). Backend strategy A (subprocess+regex)
now carries three primitives, reinforcing that a strategy is not 1:1 with a
primitive.
Related: ARCHITECTURE.md §5.1, §5.2.6, §5.3;
ojuri/mcp_server/primitives/userassist.py;
ojuri/mcp_server/backends/sift/registry.py (get_userassist + parser);
ojuri/mcp_server/backends/base.py (ABC method);
ojuri/mcp_server/server.py (tool entry + dispatch);
ojuri/agents/loop.py (--allowedTools);
ojuri/agents/investigator/system_prompt.md (execution-evidence guidance);
tests/unit/test_userassist.py; tests/integration/test_userassist.py.

---

## 2026-05-22 — Scheduled-tasks primitive (get_scheduled_tasks), Strategy E

**Context:** The MVP had six primitives covering registry/HKCU persistence,
execution evidence, prefetch, MFT and discovery — but no coverage of Windows
Scheduled Tasks, which are a *primary* attacker persistence vector and are
frequently **stealthier than Run keys** (a task can fire on
logon/boot/idle/schedule and run an arbitrary command as SYSTEM). On disk each
task is a self-describing XML document under `Windows/System32/Tasks/`
(no extension, optionally nested in subfolders).
**Decision:** Add `get_scheduled_tasks(tasks_directory_path)` as the 7th
implemented primitive. Parse the task XML with the **Python stdlib
`xml.etree.ElementTree`** — no subprocess, no external tool. Extract task name
(from the file's path relative to `Tasks/`), exec actions, trigger types,
run-as principal + run level, registration date, author, description, and
enabled flag. Tolerant of malformed XML: skip-and-record (mirrors
`get_prefetch_entries`), never abort the sweep.
**Alternatives considered:**
- *RegRipper / a registry plugin* — rejected: scheduled-task definitions live
  as on-disk XML, not (only) in the registry; the XML is the authoritative,
  court-vetted source and needs no third-party tool.
- *Subprocess to `schtasks`/PowerShell* — rejected: requires a live Windows
  host, breaks the offline read-only evidence model, and adds a dependency.
- *Reuse `SiftEvidenceDiscoveryBackend`* — rejected: discovery *locates*
  artefact paths; parsing task content is a separate concern. A new
  `SiftScheduledTasksBackend` keeps the boundary clean and matches the existing
  one-backend-per-domain naming convention.
**New backend strategy:** This is **Strategy E (pure-Python XML parse)** —
Strategy D's filesystem walk extended with stdlib XML parsing. Called out
separately from D because the *output* is parsed artefact content rather than a
list of paths, and it lives in its own backend. Strategy count: 4 → 5;
implemented primitives: 6 → 7; remaining roadmap: 24 → 23.
**Discovery gap closed:** `list_evidence_artefacts` did not previously surface
the Tasks directory. It now returns `tasks_directories: list[str]` (the
canonical `Windows/System32/Tasks` if present and non-empty) plus a
`tasks_directories` count in `summary`, so the orchestrator can feed the path
to `get_scheduled_tasks`.
**Same allowedTools bug as run6 avoided:** `mcp__ojuri__get_scheduled_tasks`
was added to `run_investigator()`'s `--allowedTools` in loop.py at creation
time (placed between `get_userassist` and `get_prefetch_entries`).
**Verification:** integration test against `rocba_test` parses **225 tasks, 0
skipped** from the real `…/System32/Tasks` tree (>100 default Windows tasks);
17 unit tests cover input validation, schema constraints, and the parser
(basic task, multiple triggers, multiple actions, GroupId principal, nested
task names, malformed-XML tolerance, deterministic sort). Full suite green.
**Related:** ARCHITECTURE.md §5.1, §5.2.4 (discovery extension), §5.2.7, §5.3
(Strategy E); REQUIREMENTS.md (per-primitive table, stdlib-only);
ojuri/mcp_server/primitives/scheduled_tasks.py;
ojuri/mcp_server/backends/sift/scheduled_tasks.py (new backend);
ojuri/mcp_server/backends/sift/evidence.py (tasks-dir discovery);
ojuri/mcp_server/primitives/list_evidence_artefacts.py (tasks_directories);
ojuri/mcp_server/backends/base.py (ScheduledTasksBackend ABC + helpers);
ojuri/mcp_server/server.py (tool entry + dispatch + registration);
ojuri/agents/loop.py (--allowedTools);
ojuri/agents/investigator/system_prompt.md (persistence guidance);
tests/unit/test_scheduled_tasks.py; tests/integration/test_scheduled_tasks.py.

---

## 2026-05-22 — Browser-artefacts primitive (`get_browser_artifacts`), Strategy F

**Context:** The MVP's seven primitives covered persistence, execution,
prefetch, MFT, scheduled tasks, and discovery — but no coverage of browser
activity. Browser history/downloads are critical evidence for IP-theft and
data-exfiltration investigations (the Rocba demo case): where did the user
browse, what files did they download, what cloud services did they access?
**Decision:** Add `get_browser_artifacts(profile_path)` as the 8th implemented
primitive. Parse the `History` database (SQLite) with the Python stdlib
`sqlite3` module — no subprocess, no external tool. Extract the `urls` (visits)
and `downloads` tables. Copy the DB to `/tmp` before opening to avoid WAL-mode
lock contention; the source is read-only mounted anyway so this is forensically
safe (and the copy lives only for the call duration).
**Alternatives considered:**
- `sqlite3` command-line subprocess — rejected: stdlib `sqlite3` is cleaner, no
  subprocess overhead, typed result rows.
- Direct read of the original DB without copy — rejected: WAL-mode DBs created
  by running browsers can have inconsistent lock state even on cold evidence;
  copy-then-open is the standard forensic SQLite practice.
- Pyscca-style C extension — rejected: stdlib `sqlite3` already exists and
  handles everything we need.
**New backend strategy:** Strategy F (pure-Python SQLite). Distinct from
Strategy B (pyscca/C extension) because `sqlite3` is stdlib with no compiled
binding dependency. Distinct from D/E because the data source is a database, not
files or XML.
**Discovery gap closed:** `list_evidence_artefacts` now returns
`browser_profiles: list[BrowserProfile]` with one entry per Chrome/Edge profile
detected.
**Same allowedTools bug avoided:** `mcp__ojuri__get_browser_artifacts` added to
`run_investigator()`'s `--allowedTools` at creation time.
**Empirical evidence (`rocba_test` `fredr` Edge profile):** real downloads
recovered including `WorkingFiles.zip` from a SharePoint endpoint (likely staged
data), a Dropbox installer downloaded twice (later uninstalled per UserAssist
Nov 14 evidence — install-use-uninstall arc), plus Teams/Zoom/Firefox/Windows
installers.
**Related:** ARCHITECTURE.md §5.1, §5.2.4 (discovery extension), §5.2.8, §5.3
(Strategy F); ojuri/mcp_server/primitives/browser_artifacts.py;
ojuri/mcp_server/backends/sift/browser_artifacts.py;
ojuri/mcp_server/backends/base.py (BrowserBackend ABC);
ojuri/mcp_server/server.py; ojuri/agents/loop.py.

---

## 2026-05-23 — First memory primitive (`get_memory_pslist`), Volatility via subprocess

**Context:** Ojuri's eight primitives all read **disk** artefacts; none could
say what was actually *running* when a machine was captured. The Rocba case has
an 18 GB raw memory image (Win10 19041, captured 2020-11-16 02:32 UTC) showing
processes — e.g. `iCloudDrive.ex` — that run in memory yet appear in **no**
on-disk autostart, a persistence-vector discrepancy the disk primitives cannot
detect alone. This primitive is also the foundation for the Correlator agent
(next commit).

**Decision 1 — subprocess to Volatility 3 (Strategy A), not the pip
`volatility3` library.** `SiftMemoryBackend` spawns `vol` and parses its TSV
output, exactly as the RegRipper primitives spawn `rip.pl`.
**Alternatives:** in-process `import volatility3` (rejected — Volatility's public
surface is built for its CLI/`automagic` plumbing, its library API is
under-documented and version-volatile, and an in-process framework that itself
shells out and writes a symbol cache is **harder to inspect for a forensic
audit** than a single subprocess with captured argv/stdout/stderr); a
third-party wrapper (rejected — dependency, not court-vetted).
**Rationale:** subprocess is the most inspectable, most defensible path and
reuses the proven Strategy-A pattern. It also keeps Volatility out of the
Python import graph, so the MCP server and tests load with no heavy dependency.

**Decision 2 — two-subprocess pattern (`windows.info` then `windows.pslist`).**
`windows.info` yields capture time (SystemTime) and OS build
(`NtMajor.NtMinor` + the build component of `Major/Minor` → `10.0.19041`);
`windows.pslist` yields the process rows. `windows.info` is best-effort (its
failure degrades to `capture_time_utc=None`/`os_build=None` but pslist still
runs); pslist tolerates a mid-stream crash (returns rows parsed before a
non-zero exit). Two calls, not one, because the capture metadata and the
process list are independent plugins and the metadata must not be able to abort
the substantive result.

**Decision 3 — `--memory-image` is an OPTIONAL orchestrator flag.** Not all
cases have memory, so unlike `--evidence-root` it is not required; when absent,
the loop is the unchanged two-agent loop and `get_memory_pslist` is simply never
called. Its path is validated for shell-safety/absoluteness but **not**
whitelisted to `/evidence/` — memory images live outside the evidence mount
(e.g. `/cases/<id>/<name>-Memory/<name>.raw`), and the discovery primitive does
not (yet) locate them. The memory-image input validator mirrors this: same
metacharacter/`$(`/`..` rejection, no `/evidence/` prefix requirement.

**Empirical / caveat — EPROCESS name truncation.** `image_file_name` comes from
the kernel's fixed 15-byte `EPROCESS.ImageFileName` buffer, so long names
truncate: `iCloudDrive.exe` appears as `iCloudDrive.ex`. The integration test
asserts the truncated form; the Correlator (next) must allow for truncation when
matching memory names to full on-disk paths. The Rocba run returned 2,186
process rows (many short-lived `Teams.exe` children), build `10.0.19041`,
capture `2020-11-16T02:32:38+00:00`.

**Symbol cache.** Volatility downloads kernel symbols to
`~/.volatility3/symbols/` on first contact with a build (slow once, cached
after); configurable via `OJURI_VOLATILITY_SYMBOLS`. Hence the 600 s pslist
timeout for a cold run (≈10 s warm on this instance).

**Next commit:** the Correlator agent — autonomous memory ↔ disk discrepancy
detection running after the Auditor, emitting a typed `CorrelationReport`
(ARCHITECTURE.md §8.1).

**Related:** ARCHITECTURE.md §5.1, §5.2.9, §5.3 (Strategy A, 4 primitives across
two tool families), §8.1, §12; ojuri/mcp_server/primitives/memory_pslist.py;
ojuri/mcp_server/backends/sift/memory_pslist.py;
ojuri/mcp_server/backends/base.py (MemoryBackend ABC);
ojuri/mcp_server/server.py; ojuri/agents/loop.py
(`--memory-image`); ojuri/agents/investigator/system_prompt.md.

---

## 2026-05-23 — Correlator: a separate, tool-less third agent that the Auditor re-verifies

**Context:** `get_memory_pslist` (same-day, prior entry) gave the Investigator
*runtime* evidence alongside the disk-persistence primitives. The Find Evil!
starter idea calls for "an agent that cross-references findings between the two
sources and flags discrepancies." A live process configured nowhere on disk
(no Run key, no scheduled task) — e.g. Rocba's `iCloudDrive.ex` under
explorer.exe — is exactly the cross-source signal a single-source primitive
cannot surface.

**Decision:** Implement the Correlator as a **dedicated third agent**
(`ojuri/agents/correlator/`), not a phase of the Investigator. It runs *after*
the Auditor verifies findings, and **only** when `--memory-image` was provided
and at least one finding was `VERIFIED`. It emits a typed `CorrelationReport` of
`CorrelationDiscrepancy` records (`process_not_persisted` HIGH,
`persisted_not_running` MEDIUM, `timing_mismatch` LOW/MED,
`name_mismatch_resolved` INFO). Zero discrepancies is a valid report.

**Decision — deny it MCP tools.** The Correlator is launched exactly like the
Auditor: `claude -p --strict-mcp-config --allowedTools Read,Write` from an empty
cwd. It has **zero tool access by construction** and consumes only
*already-audited* facts (the `VERIFIED` findings + the `outputs/` payloads),
inheriting the audit chain's defensibility without being able to fabricate new
raw evidence. Every discrepancy cites its sources by `primitive_name` +
`output_seq`, exactly like a `FindingCitation`.

**Decision — the Auditor verifies the Correlator too.** Because a
`CorrelationReport` makes new claims, the Auditor runs a **second pass** over it,
verifying each `CorrelationCitation`'s excerpt against `outputs/seq-{N:03d}.json`
with the identical payload-level mechanism used for findings. Discrepancies are
assigned positional `F-NNN` ids so the existing `AuditReport`/`FindingVerdict`
schema is reused unchanged; output is `correlator_verdicts_iterN.json`. The
final exit code reflects both finding and correlation verdicts.

**Alternatives:** (a) Fold correlation into the Investigator as a final
reasoning step (rejected — it would let an LLM mix fresh tool calls with
cross-source reasoning, blurring the "tool-less reasoner over audited facts"
boundary that makes the conclusion defensible; and it would not be independently
audited). (b) Give the Correlator read-only MCP access to re-pull memory
(rejected — duplicates the Investigator's job, breaks the "consume only audited
facts" invariant, and introduces un-audited tool calls). (c) A new verdict
schema for correlations (rejected — positional `F-NNN` reuse is simpler and the
Auditor logic is unchanged).

**Rationale:** Separation of duties end-to-end. The Investigator gathers, the
Auditor verifies, the Correlator reasons across — and is *itself* verified. This
satisfies the Find Evil! starter idea ("cross-references findings between the two
sources and flags discrepancies") while keeping the whole chain audit-grounded:
no agent both fetches evidence and adjudicates its own cross-source conclusions.

**Caveat — EPROCESS truncation (carried from the pslist entry).** The Correlator
matches the 15-byte-truncated memory name (`iCloudDrive.ex`) to on-disk
basenames that *start with* it (`iCloudDrive.exe`), and surfaces a successful
truncation-resolved match as `name_mismatch_resolved` so analysts trust the
correlation.

**Related:** ARCHITECTURE.md §8, §8.1, §12; ojuri/agents/correlator/correlation.py;
ojuri/agents/correlator/system_prompt.md; ojuri/agents/loop.py
(`run_correlator`, `run_correlation_phase`, `correlation_verified`, exit code 7);
ojuri/agents/auditor/system_prompt.md (two verify targets);
tests/unit/test_correlator.py; tests/unit/test_loop_correlator.py;
tests/integration/test_correlator_e2e.py.

---

## 2026-05-24 — Pre-flight evidence-mount check in orchestrator

**Context:** Across multiple sessions, `--evidence-root /evidence/<id>` would
pass validation (the directory existed as a stale mountpoint) but be empty --
the FUSE mount had released between sessions (system suspend, long idle,
`fusermount -u`). The agent discovered "nothing" and produced a (correct but
unhelpful) finding, costing a Claude run.

**Decision:** The orchestrator checks that `--evidence-root` contains at least
one canonical Windows marker (`Users/`, `Windows/`, `$MFT`) before spawning any
Claude subprocess. If empty, exit 2 with a remount instruction.

**Rationale:** Cheap (filesystem-only check, no Claude call). Catches the most
common operational error. The error message tells the analyst exactly what to do
to fix it (remount via `scripts/open_evidence.sh`, then re-run).

**Alternatives:** Run discovery silently and let the agent finding speak --
rejected because it costs money and produces analyst confusion.

**Related:** ojuri/agents/loop.py (new `_validate_evidence_root_is_mounted`,
called from `main()` before pre-flight chain verification);
tests/unit/test_loop_preflight.py.

---

## 2026-05-24 — Two-stage memory-image pre-flight (size + Volatility probe)

**Context:** `--memory-image` had only syntactic validation (absolute path, no
shell metacharacters, file exists). A 0-byte or corrupt file passed the check
and let the full agent loop run for several minutes before the memory primitive
surfaced the error. With Claude time being expensive, surfacing the error in the
orchestrator's first 30 seconds is the right pattern -- same as the
evidence-mount check.

**Decision:** Two-stage check before any Claude subprocess.
- *Stage 1 (cheap):* file size >= 100 MB (`OJURI_MIN_MEMORY_IMAGE_BYTES`
  overrideable). Real Windows memory dumps are RAM-sized; anything smaller is
  almost certainly wrong.
- *Stage 2 (authoritative):* run `vol windows.info` with a 300 s timeout. Reject
  on non-zero exit OR stdout missing `Major/Minor` and `SystemTime` markers. The
  Volatility probe is THE definitive parseability test -- if it cannot read the
  image, the memory primitive cannot either. Costs ~10 s on a warm symbol cache;
  `OJURI_SKIP_MEMORY_PROBE=1` is the test escape hatch (and a user override for
  environments without vol).

**Alternatives considered:**
- Magic-bytes / format detection (rejected: `.raw` has no magic; reimplementing
  what Volatility already does).
- Trust the memory primitive's own error to surface during the run (rejected:
  costs Claude time).
- A new exit code (rejected: `EXIT_INCONCLUSIVE` is semantically correct).

**Rationale:** Catches the most common operational errors (corrupt download,
wrong file, missing Volatility install, missing symbols) BEFORE committing to a
multi-minute agent run.

**Related:** ojuri/agents/loop.py (new `_validate_memory_image_size` and
`_validate_memory_image_parseable` helpers, called from `main()` after the
evidence-mount check); tests/unit/test_loop_memory_preflight.py.
