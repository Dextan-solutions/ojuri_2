# Troubleshooting

This guide covers problems you might hit while **running** Ojuri (as opposed to installing it). For install-time issues, see [`02-installation.md`](02-installation.md) §8.

Each section names the symptom, explains the likely cause, and gives concrete commands to fix it.

---

## Table of contents

1. [Pre-flight failures](#1-pre-flight-failures)
2. [Mount-related errors](#2-mount-related-errors)
3. [Memory image errors](#3-memory-image-errors)
4. [Claude Code errors](#4-claude-code-errors)
5. [MCP server errors](#5-mcp-server-errors)
6. [Audit chain verification failures](#6-audit-chain-verification-failures)
7. [Findings issues](#7-findings-issues)
8. [Performance problems](#8-performance-problems)
9. [How to file a useful bug report](#9-how-to-file-a-useful-bug-report)

---

## 1. Pre-flight failures

Ojuri's orchestrator validates inputs before spawning any AI subprocess. Pre-flight failures exit with code **2** (`EXIT_INCONCLUSIVE`) and print an actionable error to stderr. Each pre-flight error has a known cause.

### "Evidence root appears empty or not a Windows volume"

Full message:

```
Evidence root /evidence/practice_case appears empty or not a Windows volume.
Likely cause: the FUSE/loopback mount has released (system suspend,
long idle, or fusermount -u). Remount with:
    sudo ~/ojuri/scripts/open_evidence.sh <evidence-id> <path-to-image>
Then re-run.
```

**Cause:** the mount point exists but the disk image is no longer mounted. Common causes:

- The VM was suspended/resumed, and the FUSE handle released
- Someone (you or another process) ran `fusermount -u` or `umount`
- A reboot cleared the mount
- The mount silently failed on a previous attempt

**Fix:**

```bash
# Confirm the mount is empty
ls /evidence/practice_case/
# If empty, re-mount:
sudo ~/ojuri/scripts/open_evidence.sh practice_case /path/to/your-image.e01
# Verify Users/ appears
ls /evidence/practice_case/Users/
```

If `ls` shows Windows directories, retry the agent.

### "--memory-image is too small"

Full message:

```
--memory-image is too small: /path/to/memory.raw is 0.2 MB,
minimum is 100 MB.
A real Windows memory dump is at least RAM-sized (typically several GB).
This is likely a corrupt download, a placeholder, or the wrong file.
If you intentionally want a smaller minimum, set
OJURI_MIN_MEMORY_IMAGE_BYTES (in bytes).
```

**Cause:** the file you passed to `--memory-image` is smaller than 100 MB. Real memory dumps are several gigabytes.

**Fix:** verify the file size:

```bash
ls -lh /path/to/memory.raw
```

If it's tiny:
- It may be a partial download — re-download
- It may be the wrong file — check you have a `.raw`/`.mem`/`.dmp`, not a metadata file
- Need to confirm `7z`/`unzip` actually extracted the contents (a 5 KB file is usually metadata)

If you intentionally want a smaller threshold (for testing):

```bash
export OJURI_MIN_MEMORY_IMAGE_BYTES=$((10 * 1024 * 1024))   # 10 MB
python -m ojuri.agents.loop ...
```

### "--memory-image is not parseable by Volatility 3"

Full message (truncated):

```
--memory-image is not parseable by Volatility 3:
  command: vol -s /home/.../symbols -f /path/to/image.raw windows.info
  exit code: 1
  stderr (last 500 chars):
    ...Volatility error output...
If the image is valid but a different kernel build, Volatility
may need its symbol cache populated. See
https://volatility3.readthedocs.io/en/latest/
```

**Cause:** the image exists and is large enough, but Volatility couldn't read it. The most common reasons:

1. **Symbol cache is missing or unreadable.** Volatility needs kernel symbol tables to interpret the memory layout. On first contact with a new Windows build, it downloads them automatically to `~/.volatility3/symbols/`.

2. **The image is corrupt** or for a Windows version Volatility doesn't support.

3. **The image is not a memory dump.** A hibernation file `hiberfil.sys` or a swap file looks like a big binary but Volatility 3 doesn't parse them directly.

**Fix:**

Try Volatility manually with `-v` to see the full error:

```bash
vol -s ~/.volatility3/symbols -f /path/to/memory.raw -v windows.info
```

Common follow-up fixes:

- **Symbol cache permissions:** `chmod -R u+w ~/.volatility3/`
- **Missing symbol cache directory:** `mkdir -p ~/.volatility3/symbols`
- **Download taking forever:** be patient — the first download for a new build can be ~1 GB
- **Wrong kernel build:** confirm the image is from a Windows version Volatility supports (10, 11, recent Server)

If you've confirmed Volatility works with this image manually but the pre-flight probe still fails:

```bash
# Bypass the probe (you've already verified the image works)
export OJURI_SKIP_MEMORY_PROBE=1
python -m ojuri.agents.loop ... --memory-image /path/to/memory.raw
```

The agent run itself will fail visibly if Volatility actually can't parse it.

### "--memory-image probe timed out"

**Cause:** Volatility took longer than 300 seconds to run `windows.info`. Usually this is a cold first run downloading symbol tables for a new Windows build.

**Fix:** wait for the symbol download to complete, then retry:

```bash
# Run vol manually to let it download symbols
vol -s ~/.volatility3/symbols -f /path/to/memory.raw windows.info

# Once that succeeds, retry Ojuri — the cache is now warm
python -m ojuri.agents.loop ...
```

If you can't wait, bypass the probe:

```bash
export OJURI_SKIP_MEMORY_PROBE=1
```

### "--memory-image probe cannot run: Volatility 3 (vol) is not installed"

**Cause:** Ojuri couldn't find the `vol` binary on PATH or at `/usr/local/bin/vol`.

**Fix:** see [`02-installation.md`](02-installation.md) §3.4 for Volatility install instructions. If installed but not on PATH:

```bash
which vol
# If empty, find it and link:
sudo ln -sf /your/path/to/vol /usr/local/bin/vol
```

Or bypass the probe entirely (the agent run won't be able to use memory at all):

```bash
export OJURI_SKIP_MEMORY_PROBE=1
# Then don't pass --memory-image; run disk-only
python -m ojuri.agents.loop --question "..." --evidence-id ... --evidence-root ... --output ...
```

---

## 2. Mount-related errors

### "open_evidence.sh: already mounted"

**Cause:** you previously mounted this evidence ID and didn't unmount it.

**Fix:**

```bash
# Unmount the mounts in reverse order
sudo umount /evidence/practice_case
sudo umount /var/lib/ojuri/raw/practice_case
sudo umount /var/lib/ojuri/ewf/practice_case   # only if E01

# Try again
sudo ~/ojuri/scripts/open_evidence.sh practice_case /path/to/image.e01
```

If `umount` says "target is busy":

```bash
# Find what's keeping the mount open
sudo lsof /evidence/practice_case
# Kill any straggling processes, then unmount
```

### "open_evidence.sh: unrecognised image format"

**Cause:** you passed a file extension Ojuri doesn't support.

**Supported:** `.E01`/`.e01` (EnCase), `.dd`/`.img`/`.raw` (raw images).
**Roadmap stubs (clear error):** `.aff`/`.aff4`, `.vmdk`, `.vhdx`.

**Fix:**

- Convert your image to a supported format. `ewfacquire` can convert raw → E01.
- For VMDK: convert via `qemu-img convert -O raw input.vmdk output.dd`
- For AFF4: convert via `aff4_convert.py` (separate tool) — not yet wired into Ojuri.

### Mount succeeded but `Users/` directory is missing

**Cause:** the disk image isn't a Windows system disk. It might be a data partition, a Linux disk, or a multi-partition full-disk image where Ojuri only mounted the first partition.

**Fix:**

- Confirm it's the right image (`file /path/to/image.E01` for E01s)
- For multi-partition images, use `mmls` (from sleuthkit) to find the partition offset, then mount with that offset (this isn't yet automated in `open_evidence.sh` — manual workaround)

```bash
mmls /path/to/your-disk.dd
# Note the start sector of the Windows partition (typically the larger NTFS one)
# Then mount with offset = start_sector * 512:
sudo mount -o ro,loop,offset=...,noexec,nodev,nosuid /path/to/your-disk.dd /your/mount/point
```

For E01 multi-partition images, you'd need to extract the partition with `ewfexport` first.

### Mount succeeded but the agent reports "no user profiles found"

**Cause:** the `Users/` directory exists but is empty, or contains only `Public`/`Default`/`Default User`. There are no actual user profiles to analyze.

**Fix:** verify the evidence is from a system that was actually used:

```bash
ls /evidence/practice_case/Users/
```

Expected: directories like `Administrator`, `fredr`, `srl-h`, etc. — actual user accounts.

If only `Public` / `Default` are there, the image is from a freshly-installed Windows that never had a user log in. Probably not a useful forensic target.

---

## 3. Memory image errors

(See [§1](#1-pre-flight-failures) for pre-flight memory failures — they catch most issues.)

### Volatility runs but reports "Cannot find a suitable kernel signature"

**Cause:** Volatility can't identify the kernel build from the image. The image might be corrupt, or for a Windows version Volatility doesn't support.

**Fix:**

```bash
# Verify Volatility can ID the OS at all
vol -s ~/.volatility3/symbols -f /path/to/memory.raw windows.info
# If this errors, the image is unsupported or corrupt
```

Check the Volatility supported-versions list at https://volatility3.readthedocs.io/.

### "ProtectionError" during Volatility run

**Cause:** Volatility detected an inconsistency in the memory image — sometimes happens with VirtualBox or live-acquired dumps where memory was changing during capture.

**Fix:** if the image is truly corrupt, you can't analyze it. If it's a known-good image and Volatility is being overly strict, try with the `--single-location` flag manually:

```bash
vol -s ~/.volatility3/symbols -f /path/to/memory.raw --single-location windows.pslist
```

If that works manually but Ojuri's primitive fails, file a bug.

---

## 4. Claude Code errors

### "claude: command not found"

**Cause:** Claude Code isn't installed or isn't on PATH.

**Fix:**

```bash
which claude
# If empty:
npm install -g @anthropic-ai/claude-code
# Or, if you got EACCES:
sudo npm install -g @anthropic-ai/claude-code
```

### "Anthropic API authentication failed"

**Cause:** your Claude Code session is not authenticated, or the API key has expired.

**Fix:**

```bash
claude /login
```

This opens a browser for re-authentication. If on a headless server, see [`02-installation.md`](02-installation.md) §8.

### "Rate limit exceeded" mid-run

**Cause:** you've hit Anthropic's rate limit, either:

- Your Claude Pro/Team plan's quota was exhausted
- Your API key's per-minute or per-day cap was hit
- Anthropic is shedding load during high traffic

**Fix:**

```bash
# Wait the cooldown period (usually 5 minutes for short-window limits,
# up to several hours for daily limits)
# Check your usage at https://console.anthropic.com/

# Then retry. The run starts fresh; previous partial output is in your
# --output directory.
```

### Claude Code session ends with "context_too_large"

**Cause:** the agent's conversation context grew too large, usually because one MCP primitive returned a huge output (e.g. `get_mft_timeline` on a 50 GB disk = millions of records).

**Fix:**

- Use a smaller / more focused case question to reduce the number of MCP calls
- For very large MFTs, consider whether your question really needs the full timeline — narrower questions trigger more focused primitive calls
- This is a known limitation; future versions may add streaming or summarization

### Output JSON parse failure

The orchestrator prints something like:

```
[loop] FATAL: investigator subprocess returned non-JSON or empty output
```

**Cause:** Claude Code crashed, was killed, or hit its usage limit mid-run.

**Fix:**

- If usage limit: wait, then re-run
- If crashed: re-run; if it crashes again with the same input, file a bug
- Partial output is still in your `--output` directory; you can inspect what got done

---

## 5. MCP server errors

### "MCP tool not available" in the run output

**Cause:** the MCP server didn't register, or Claude Code couldn't connect to it.

**Fix:**

```bash
# Verify .mcp.json exists at the repo root
ls -la ~/ojuri/.mcp.json

# Verify the server can start standalone
cd ~/ojuri
source .venv/bin/activate
python -m ojuri.mcp_server.server &
sleep 2
kill %1
# If the server printed startup logs without errors, it works
```

If `.mcp.json` is missing, the project-scoped MCP registration is broken. Re-clone the repo or restore the file from git.

### "ToolError" during a specific primitive

You'll see an error specific to the primitive — e.g. "rip.pl not found" for registry primitives, or "MFTECmd error" for MFT.

**Fix:**

- The relevant DFIR tool isn't installed or isn't on PATH
- See [`02-installation.md`](02-installation.md) §3 for install instructions for each tool
- Use the verification commands in §2 of that file to confirm each tool works

### "Path validation failed"

The Investigator passed a path that didn't match Ojuri's strict whitelist (no shell metacharacters, absolute path, etc.).

**Cause:** usually means the AI tried to construct a path from user input that contained unsafe characters. The defense is working — but the question or evidence may have an unusual filename.

**Fix:** rare in practice. If you hit it repeatedly with normal evidence, file a bug.

---

## 6. Audit chain verification failures

These come from `scripts/verify_chain.py`. See [`04-verifying-the-audit-chain.md`](04-verifying-the-audit-chain.md) for full coverage. Quick summary:

### "CHAIN INVALID — record N hash mismatch"

**Cause:** the audit log itself was modified after the run. A record's recomputed hash doesn't match its claimed hash.

**Fix:** the audit log is no longer trustworthy. Re-run the investigation from scratch. Investigate who/what modified the log if security is a concern.

### "OUTPUT TAMPER DETECTED — seq N output TAMPERED"

**Cause:** a payload file under `outputs/` was modified after the run. The chain itself is intact, but the payload's hash no longer matches.

**Fix:**

- If you accidentally edited a payload (e.g. for debugging), restore from backup
- If you didn't edit anything, something else modified the file. Investigate
- The findings that depend on the tampered seq can't be trusted; re-run if needed

### Verification passes, exit code 0, but findings look wrong

**Cause:** the chain is intact and the payloads weren't tampered with, but a finding's content seems off.

**Fix:** read the citation:

```bash
# Find the citation
jq '.findings[] | select(.claim.finding_id == "F-007") | .citations' findings.json
# Open the cited payload
cat outputs/seq-NNN.json | python -m json.tool
# Does the excerpt actually appear there in context that supports the claim?
```

If yes: the finding is correct, you might just be interpreting it differently. If no: the Auditor should have disputed it. If the Auditor didn't, that's worth filing as a bug.

---

## 7. Findings issues

### "All findings DISPUTED"

**Cause:** every finding the Investigator produced failed the Auditor's citation check. Could mean:

- The Investigator hallucinated (rare but possible — that's exactly what the Auditor catches)
- The case question was ambiguous and the Investigator extrapolated beyond evidence
- The cited evidence really doesn't say what the Investigator claimed

**Fix:**

- Read each finding and its citation. Open the cited output file. Does the cited excerpt actually appear?
- If yes and the Auditor still disputed: file a bug (might be an Auditor bug)
- If no: the Investigator made things up. Run again with `--max-iterations 3` so the Investigator gets a chance to correct itself

### "0 findings produced"

**Cause:** the Investigator found nothing relevant to the question, or the question was too broad/vague.

**Fix:**

- Refine the question. "Find the bad guy" is bad; "What persistence mechanisms are configured for the user fredr?" is good
- See [`03-your-first-investigation.md`](03-your-first-investigation.md) §3 for question crafting tips
- Verify the evidence actually has content — if `Users/` is empty, of course there's nothing to find

### "Inconclusive: X of N findings DISPUTED"

**Cause:** max iterations reached, but the Auditor still disputed some findings.

**Fix:** the disputed findings are NOT silently dropped — they appear in the verdicts file with the dispute reason. Read them:

```bash
jq '.verdicts[] | select(.verdict == "DISPUTED")' verdicts_iter3.json
```

You can:

- Treat the disputed findings as untrustworthy (the safe option)
- Inspect the citations and form your own judgment
- Refine your question and re-run

### Correlator surfaced something I expected NOT to be a discrepancy

**Cause:** Ojuri's primitives don't enumerate **every** possible Windows persistence mechanism. Specifically excluded:

- Shell Startup folder shortcuts (`%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\`)
- Winlogon Shell/Userinit values
- Services registry full ImagePath enumeration
- COM/CLSID hijacks
- Image File Execution Options
- WMI subscriptions

If a process is launched via one of these, the Correlator may flag it as `process_not_persisted` because it's absent from the enumerated baseline. Read the Correlator's `summary` field — it explicitly says what was checked and what wasn't.

This is **intentional and honest.** The Correlator's prose makes clear that "absent from enumerated mechanisms" doesn't mean "no persistence" — it means we couldn't find persistence with the tools we have.

---

## 8. Performance problems

### Run took 30+ minutes for a small disk

**Cause:** usually one of:

- Cold Volatility symbol cache (first run downloads ~500 MB - 2 GB)
- Very large MFT (one primitive output dominates)
- High `--max-iterations` with many disputed findings forcing re-investigation
- Network latency to Anthropic API
- A primitive taking a long time on degraded I/O (slow disk image, network mount)

**Fix:**

- For repeated runs against the same memory image, the Volatility cache stays warm — subsequent runs are dramatically faster
- For very large evidence, consider whether your question really requires `get_mft_timeline` (it's the slowest primitive)
- Set `--max-iterations 1` for development; raise to 3 only for production runs

### Out of disk space mid-run

**Cause:** large output payloads (`get_mft_timeline` on big disks), Volatility symbol cache, or `/tmp` full.

**Fix:**

```bash
# Check disk
df -h
df -h /tmp

# Clean up Volatility temp if huge
du -sh ~/.volatility3/

# Use a different --output on a bigger disk
python -m ojuri.agents.loop ... --output /mnt/bigdisk/my_case/
```

### High Claude API cost per run

**Cause:** lots of primitive calls, large outputs that bloat the context, or many iterations.

**Fix:**

- Use `--max-iterations 1` for exploration, only raise for trusted runs
- Be specific in case questions to reduce unnecessary primitive calls
- For very large evidence, narrow the question (specific user, specific time window)

See [`03-your-first-investigation.md`](03-your-first-investigation.md) §11 for full cost-and-time discussion.

---

## 9. How to file a useful bug report

If you've hit something that isn't in this guide and you think it's a bug, open an issue at https://github.com/Dextan-solutions/ojuri/issues.

Include:

### 1. What you did

```bash
# The exact command you ran
python -m ojuri.agents.loop --question "..." --evidence-id ... ...
```

### 2. What happened

The error message, the unexpected behavior, etc. Copy-paste verbatim — screenshots are okay but harder to search.

### 3. Environment

```bash
# Run this and paste the output
lsb_release -a
python --version
node --version
dotnet --version
vol -h 2>&1 | head -1
rip.pl 2>&1 | head -1
MFTECmd 2>&1 | head -1
git -C ~/ojuri log --oneline -1
```

### 4. Output files (if applicable)

If a run produced files in `--output`, attach the smallest reproduction:

- `status.json` (always small)
- `verdicts_iter*.json` (small)
- `audit.log` (usually < 100 KB)
- `outputs/seq-*.json` only if relevant to the bug

Don't attach large files (`findings_iter*.json` from a big run, or full `outputs/`) unless requested — link to them via your own file share instead.

### 5. What you expected

A one-sentence description of what you thought would happen.

---

## What's next

You've reached the end of the user guide. From here:

- [`01-concepts.md`](01-concepts.md) — back to plain-English concepts if anything wasn't clear
- [`docs/architecture/ARCHITECTURE.md`](../architecture/ARCHITECTURE.md) — the full technical design (for engineers and reviewers)
- [`docs/architecture/DECISIONS.md`](../architecture/DECISIONS.md) — every design decision and why we made it
- [`REQUIREMENTS.md`](../../REQUIREMENTS.md) — per-tool platform support and dependencies
