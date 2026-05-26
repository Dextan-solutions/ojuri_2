# Devpost Image Gallery + Video Script

This file lists the recommended screenshots for the Devpost image gallery (item 5 of the submission requirements: "JPG, PNG or GIF format, 5 MB max, 3:2 ratio for best results") and provides a script for the 5-minute demo video (item 2 of the final reminders).

---

## Part 1 — Image Gallery (5-6 screenshots)

Devpost lets you upload multiple images. Pick the **most visually persuasive** 5-6. Each should be a clean screenshot of a real terminal/file, **not** a mocked or staged composition. If a screenshot would be too long vertically, capture just the relevant section.

### Suggested order

The first image becomes the project's hero image on the Devpost listing page. Pick something that conveys "this is real software doing real work."

### Image 1 (hero — recommended)

**Subject:** Terminal showing the orchestrator running. The `[loop]` progress messages, the pre-flight memory probe passing, "iteration 1: 6/6 VERIFIED -> success", and "correlator produced 15 discrepancy(ies). correlation verdicts: 15/15 VERIFIED".

**How to capture:**
- Run a fresh investigation (or re-display the captured `/tmp/correlator_debug/rocba_e2e/run.log` if you saved it)
- Screenshot the relevant 30-40 lines
- Crop to a clean rectangle, ~3:2 aspect ratio

**Why it matters:** this is the moment that conveys "three agents ran, all of them agreed, the chain holds." It's the most visually convincing single artifact.

### Image 2: The audit chain verifier output

**Subject:** Terminal showing `python scripts/verify_chain.py /tmp/correlator_debug/rocba_e2e/audit.log` with the output:

```
Verifying audit chain: /tmp/correlator_debug/rocba_e2e/audit.log
Records verified: 6
CHAIN VALID — all chain integrity checks passed.
  output cross-check: 6 verified, 0 not stored, 0 tampered
```

Plus the `echo $?` showing exit code 0.

**How to capture:** ssh / terminal screenshot. Add a few lines above showing the working directory so it's clear where the script lives.

**Why it matters:** the cryptographic guarantee is abstract; this image makes it concrete. "Run a script, see PASS."

### Image 3: A finding with citations

**Subject:** Output of:

```
jq '.findings[] | select(.claim.finding_id == "F-003")' \
  /tmp/correlator_debug/rocba_e2e/findings.json
```

…showing F-003 (Apple iCloud suite) with its four citations.

**How to capture:** run the jq command, screenshot the output. Don't truncate — let it show the full finding including all four citations with `audit_sequence`, `tool_name`, `excerpt`.

**Why it matters:** this is the "every claim has receipts" idea, visible.

### Image 4: A discrepancy

**Subject:** Output of:

```
jq '.discrepancies[6]' /tmp/correlator_debug/rocba_e2e/correlations_iter1.json
```

That index (6) is the Slack.exe tree discrepancy with the full process tree narrative. Alternatively, use index 0 or 1 for an iCloud discrepancy — both equally good.

**How to capture:** run, screenshot, full output visible.

**Why it matters:** this is what cross-source analysis produces — typed records with both disk_evidence and memory_evidence citations.

### Image 5: The five-layer architecture diagram

**Subject:** A PNG rendering of the five-layer ASCII diagram from `ARCHITECTURE.md` §4 (or your custom diagram if you create one).

**How to capture:**
- If using the ASCII diagram: open `ARCHITECTURE.md` in a renderer that uses monospace (the GitHub view does), zoom in, screenshot
- If creating a custom diagram: use draw.io / Excalidraw / Figma to redraw with proper boxes, arrows, color-coded trust boundary
- Export at high resolution

**Why it matters:** Devpost item 3 (architecture diagram) needs this as a separate upload anyway. Use the same image here.

### Image 6 (optional but high-impact): The agent execution log header

**Subject:** Output of:

```
cat /tmp/correlator_debug/rocba_e2e/audit.log | jq -r '"\(.sequence)  \(.tool_name)  \(.timestamp_utc)"'
```

…showing six entries in order — every primitive call with its timestamp.

**Why it matters:** this is the literal execution log Devpost item 8 asks for. Make it visible.

### Tips

- Use a **dark terminal theme** for screenshots — better contrast against Devpost's light backgrounds.
- Crop tightly — no shell prompt clutter on lines we don't need.
- 3:2 aspect ratio is Devpost's preference; if your terminal is wider, that's fine, but cropping to 3:2 will display best in the gallery.
- Don't blur or annotate over the content. The text *is* the proof; annotations look defensive.

---

## Part 2 — Video Demo Script (5 minutes maximum)

Devpost requires:
- 5 minutes maximum
- Audio narration
- Screen capture of live terminal execution
- Real case data
- Includes at least one self-correction sequence
- Uploaded to YouTube or Vimeo at least 48 hours before deadline

### Equipment

- Screen recorder: OBS Studio (free, cross-platform) or QuickTime on macOS / Xbox Game Bar on Windows
- Microphone: built-in laptop mic is acceptable; USB mic if you have one
- Test the audio level before the real recording

### Pre-record setup

```bash
# Clean up any prior runs
rm -rf /tmp/demo_run_2026

# Start the recording, then run these in order
```

### Script timing target

| Section | Time | Cumulative |
|---|---|---|
| 1. The problem (30 s) | 0:30 | 0:30 |
| 2. The architecture (45 s) | 0:45 | 1:15 |
| 3. The run (90 s) | 1:30 | 2:45 |
| 4. The findings (60 s) | 1:00 | 3:45 |
| 5. The audit chain verification (40 s) | 0:40 | 4:25 |
| 6. Self-correction segment (30 s) | 0:30 | 4:55 |

Total: ~5:00. Leave a few seconds of breathing room.

### Section 1 — The problem (30 seconds, narrating over a terminal showing the README or a slide)

> "Most existing DFIR AI agents give the language model direct access to a shell. The only thing stopping the model from doing destructive things is a prompt asking it nicely. When the model hallucinates — and they do — that guardrail evaporates."

> "I built Ojuri to invert this. The AI in Ojuri has no shell. It can only call nine typed, read-only forensic primitives through an MCP server. Every call is hash-chained into an audit log. Every claim is verified by a second AI agent. And when memory analysis is in play, a third agent cross-references runtime state against on-disk persistence."

### Section 2 — The architecture (45 seconds, showing the ASCII layer diagram from ARCHITECTURE.md §4)

> "Five layers. The Reasoning Layer is three Claude agents — Investigator, Auditor, Correlator. The Capability Layer is the MCP server that exposes the nine primitives. It is the trust boundary."

> "Below it: the backend layer using established DFIR tools like RegRipper, MFTECmd, pyscca, and Volatility 3. The Evidence Layer is a kernel-enforced read-only mount of the disk image. And a standalone independent verifier sits beside everything, able to re-derive the entire audit chain from scratch."

> "Now let me show you a run."

### Section 3 — The run (90 seconds, live terminal)

```bash
# Show that the evidence is mounted
ls /evidence/rocba_test/Users/

# Activate venv and run
source ~/ojuri/.venv/bin/activate

python -m ojuri.agents.loop \
  --question "Identify any processes running in memory that are not configured via standard persistence mechanisms on disk." \
  --evidence-id rocba_test \
  --evidence-root /evidence/rocba_test \
  --memory-image /cases/rocba/Rocba-Memory/Rocba-Memory.raw \
  --output /tmp/demo_run_2026 \
  --max-iterations 1
```

> "I'm running this against the SANS FOR500 Rocba IP-theft case. Windows 10, two users, 67 gigabytes of disk evidence and 19 gigabytes of memory."

(Wait for the `[pre-flight]` lines)

> "First, the orchestrator validates inputs before spawning any Claude subprocess. The evidence mount is checked for Windows markers. The memory image goes through a two-stage check — size, then a Volatility windows.info probe. If anything fails, the run aborts in seconds with a clear error, instead of wasting 10 minutes of API time."

(Wait for the iteration to progress through Investigator and Auditor)

> "The Investigator just called six primitives — list_evidence_artefacts first, then memory pslist, registry autostarts, per-user autostarts twice, scheduled tasks. The Auditor is now verifying every citation."

> "Six findings produced, six verified."

(Correlator runs)

> "Now the third agent: the Correlator cross-references verified memory state against verified disk persistence. It has zero forensic tools — its working directory is empty, --strict-mcp-config is set. It can only reason over what was already audited."

> "Fifteen discrepancies emitted. The Auditor's second pass verified all fifteen citations. Total time: roughly twelve and a half minutes."

> **Note:** if the live recording is taking longer than budgeted, you can pre-record this section, fast-forward through the "minutes of silence while Claude works" portions, and narrate over.

### Section 4 — The findings (60 seconds)

```bash
# Show the headline finding
jq '.findings[] | select(.claim.finding_id == "F-003")' \
  /tmp/demo_run_2026/findings.json | head -25
```

> "Finding F-003: the full Apple iCloud suite. Six processes running under fredr's explorer, all started within four seconds of his logon. And — critically — no matching entry in either user's HKCU Run keys, no entry in HKLM Run, no scheduled task for Apple. In an IP-theft case where personal cloud sync is a plausible exfiltration channel, this is exactly the right thing to flag."

```bash
# Show the corresponding discrepancy
jq '.discrepancies[0]' /tmp/demo_run_2026/correlations_iter1.json | head -30
```

> "Here's the Correlator's matching discrepancy record. Typed — process_not_persisted, severity HIGH. Disk evidence: the four primitive outputs that prove the absence. Memory evidence: the live process record. Both verified by the Auditor."

### Section 5 — The audit chain verification (40 seconds)

```bash
# Run the verifier
python ~/ojuri/scripts/verify_chain.py /tmp/demo_run_2026/audit.log
echo "Exit code: $?"
```

> "Now the cryptographic guarantee. The verify_chain script is standalone — Python standard library only, no Ojuri imports. It re-derives every hash from scratch."

> "CHAIN VALID. Six output payloads verified. Zero tampered. Exit code zero. Any reviewer with access to this output directory can run this same script and get the same result. The findings are not a story; they are a derivation from the evidence."

### Section 6 — Self-correction demonstration (30 seconds)

The Devpost reminder explicitly requires showing at least one self-correction sequence. The Rocba run produced 6/6 VERIFIED so there's no real-time dispute to show.

**Option A — show a stored example from unit tests:**

```bash
# Show a unit test demonstrating the dispute-correct cycle
python -m pytest tests/integration/test_agent_loop.py::test_two_iteration_self_correction -v 2>&1 | head -20
```

> "Even when the Auditor doesn't find anything wrong on the first pass — as in the Rocba run — the self-correction loop is the safety net. Here it's a unit test demonstrating the cycle: the Investigator over-claims, the Auditor disputes with reason `claim_beyond_evidence`, the Investigator corrects in the next iteration, the Auditor verifies. The default is three iterations; bad findings can't slip through silently."

**Option B — show the Auditor schema enforcement:**

```bash
# Show that the Auditor schema requires a reason for any DISPUTED verdict
grep -A 3 "non.*VERIFIED.*reasons" ojuri/agents/auditor_verdict.py
```

> "And the Auditor can't rubber-stamp. The schema requires a structured reason — one of six specific codes — for any non-VERIFIED verdict. Enforced by Pydantic, not by prompt."

### Closing line (last 5-10 seconds)

> "Ojuri: forensically defensible AI for DFIR. Source on GitHub at Dextan-solutions slash ojuri. Thanks for watching."

### Post-recording

1. Trim dead time / silence
2. Add a 2-second title card at the start ("Ojuri — Forensically Defensible AI for DFIR")
3. Add a 2-second end card with the GitHub URL
4. Export as MP4 (H.264, 1080p)
5. Upload to YouTube as **Unlisted** (judges can access via link, public discovery off)
6. Upload at least 48 hours before the 15 June deadline
7. Paste the YouTube link into the Devpost "Video demo link" field

### Common video pitfalls

- **Don't run from a freshly-cleared symbol cache** — Volatility will pause to download symbols mid-recording. Run a throwaway investigation an hour before recording to warm the cache.
- **Don't read this script word-for-word** — the narration should sound natural, not recited.
- **Don't show your home directory clutter** — `cd ~/ojuri` and stay there.
- **Speak slowly enough to be understood at 1x playback** — judges may not have headphones.
- **Test audio levels before the real take.** A clipped recording is unrecoverable.
