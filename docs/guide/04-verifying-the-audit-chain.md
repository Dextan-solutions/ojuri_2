# Verifying the Audit Chain

This guide shows how to use `verify_chain.py` to prove an Ojuri investigation's audit log was not tampered with. The verifier is a standalone script — it uses only the Python standard library, imports nothing from Ojuri, and can be run on any system to audit a log file from any Ojuri run.

If you're new to the concept of a hash-chained audit log, read [`01-concepts.md`](01-concepts.md) §6 first — it explains the cryptography in plain English.

---

## Table of contents

1. [Why verify the chain](#1-why-verify-the-chain)
2. [What gets verified](#2-what-gets-verified)
3. [Running the verifier](#3-running-the-verifier)
4. [Reading the output](#4-reading-the-output)
5. [Exit codes](#5-exit-codes)
6. [What a PASS looks like](#6-what-a-pass-looks-like)
7. [What tampering looks like](#7-what-tampering-looks-like)
8. [Verbose mode](#8-verbose-mode)
9. [Running on a colleague's audit log](#9-running-on-a-colleagues-audit-log)
10. [In a CI / automated context](#10-in-a-ci--automated-context)

---

## 1. Why verify the chain

Every Ojuri investigation produces an audit log: a JSONL file where each line records one MCP primitive call. Each record contains a SHA-256 hash of the previous record, chaining them all together.

This makes the log **tamper-evident**: if anyone modifies an earlier record, every subsequent hash breaks. If anyone modifies an output payload file under `outputs/`, its hash no longer matches the value recorded in the audit log.

The verifier reads the log, re-computes all hashes from scratch, and confirms nothing has been altered since the run.

**Why you'd run it:**

- After your own run, to confirm everything is intact
- Before relying on a report from a colleague — verify their audit log before reading their findings
- In court or audit scenarios — provide the verifier alongside the report as part of the evidentiary package
- In CI/CD or scheduled checks — run on archived investigations to confirm long-term integrity
- For peace of mind during forensically sensitive work

The verifier is **standalone**. It uses only Python's standard library. It does not import Ojuri itself. This is deliberate: drift between writer and reader is detectable, and the verifier can be run on a machine that has never had Ojuri installed.

---

## 2. What gets verified

There are **two layers** of integrity to check, and `verify_chain.py` checks both:

### Layer 1: Chain integrity

Each record in `audit.log` contains a `this_record_hash` and a `previous_record_hash`. The verifier:

1. Reads every record in the log
2. Re-computes each record's hash from its canonicalised JSON content
3. Confirms each record's `previous_record_hash` matches the prior record's `this_record_hash`

If any record was modified, deleted, or inserted, this check fails. The first record's `previous_record_hash` is a sentinel value of all zeros — confirming the log starts cleanly.

### Layer 2: Output payload integrity (the cross-check)

Each audit record contains an `output_hash` — the SHA-256 of the actual tool output that was returned to the AI. The actual output JSON is stored in `outputs/seq-NNN.json` (e.g. `outputs/seq-004.json`) next to the audit log.

If your audit log has an adjacent `outputs/` directory, the verifier also:

1. Reads each `outputs/seq-NNN.json`
2. Re-hashes its raw bytes
3. Confirms the hash matches the `output_hash` field in audit record N

If any output payload file was modified after the run, this check fails — even though the chain itself remains internally consistent (because nobody touched the audit log records). This is what "output tamper detected" means.

Older Ojuri runs may not have an `outputs/` directory (this is a Week 3+ feature). In that case the cross-check reports "not stored" and is a no-op — the chain integrity check still runs as normal.

---

## 3. Running the verifier

The verifier is at `scripts/verify_chain.py` in the Ojuri repo.

```bash
cd ~/ojuri
python scripts/verify_chain.py /path/to/your_analysis/audit.log
```

You don't strictly need to be inside the Ojuri repo or have the venv activated — the script is standalone. But if you've followed the install guide, you already have everything set up.

### Minimal example

```bash
python scripts/verify_chain.py /tmp/practice_case_analysis/audit.log
```

That's the entire command. The script reads the log, performs both layers of verification, and prints the result.

### With verbose output

Add `-v` (or `--verbose`) to see one line per record:

```bash
python scripts/verify_chain.py -v /tmp/practice_case_analysis/audit.log
```

This is useful when you want to see which primitives were called and in what order.

### Help text

```bash
python scripts/verify_chain.py --help
```

```
usage: verify_chain.py [-h] [-v] log_path

Independently verify the integrity of an Ojuri audit log.

positional arguments:
  log_path       path to audit.log

options:
  -h, --help     show this help message and exit
  -v, --verbose  print one line per record during verification
```

---

## 4. Reading the output

A normal verifier run prints four kinds of lines:

```
Verifying audit chain: /tmp/practice_case_analysis/audit.log
Records verified: 6
CHAIN VALID — all chain integrity checks passed.
  output cross-check: 6 verified, 0 not stored, 1 tampered
```

What each line means:

| Line | Meaning |
|---|---|
| `Verifying audit chain: <path>` | The verifier is starting on this log file |
| `Records verified: N` | N records were read and their chain hashes checked |
| `CHAIN VALID — all chain integrity checks passed.` | The audit log records are internally consistent. No record was modified, deleted, or inserted. |
| `output cross-check: A verified, B not stored, C tampered` | Of N total records, A had their output payload re-hashed successfully, B had no payload file (legacy or missing), C had a payload file whose hash no longer matches |

If chain integrity fails, you see `CHAIN INVALID` instead of `CHAIN VALID`, and the verifier prints the specific records that broke.

If output tampering is detected, you see an additional block listing the specific seq numbers whose payload files were modified.

---

## 5. Exit codes

The verifier returns a specific exit code so you can use it in scripts and CI:

| Exit code | Meaning |
|---|---|
| `0` | Chain valid, and (if outputs/ exists) all payloads match their hashes |
| `1` | Chain invalid — at least one record's hash didn't match (the log itself was tampered with) |
| `2` | File or argument error (log not found, invalid command line) |
| `4` | Output tamper detected — chain is valid, but at least one outputs/seq-N.json file has been modified since the run |

Check the exit code:

```bash
python scripts/verify_chain.py /tmp/practice_case_analysis/audit.log
echo "Exit code: $?"
```

**Important:** when piping the output through another command (e.g. `... | head -20`), `$?` returns the LAST command's exit code, not the verifier's. To capture the verifier's exit code through a pipe, use `${PIPESTATUS[0]}` instead, or run the verifier without piping when you need the exit code.

---

## 6. What a PASS looks like

This is the output from a clean, untampered Ojuri run:

```
$ python scripts/verify_chain.py /tmp/practice_case_analysis/audit.log
Verifying audit chain: /tmp/practice_case_analysis/audit.log
Records verified: 6
CHAIN VALID — all chain integrity checks passed.
  output cross-check: 6 verified, 0 not stored, 0 tampered
$ echo "Exit code: $?"
Exit code: 0
```

Interpretation:

- 6 records in the audit log, all linked correctly by their hash chain
- 6 output payload files were also checked, all match their recorded hashes
- Nothing tampered with anywhere

This is what you should see when verifying a fresh Ojuri investigation. **Exit code 0 means the entire evidentiary package is intact.**

---

## 7. What tampering looks like

There are two distinct failure cases. Both are useful to understand.

### Output payload tampering

Someone (or something) modified an `outputs/seq-NNN.json` file after the investigation completed. The audit log records themselves are untouched, but the recorded hash no longer matches the file on disk.

This is the most common form of tampering to catch — an attacker might modify a tool output to fake or hide evidence, hoping nobody re-hashes the file.

Example (a deliberately tampered demonstration):

```
$ python scripts/verify_chain.py /tmp/tampered_analysis/audit.log
Verifying audit chain: /tmp/tampered_analysis/audit.log
Records verified: 6
CHAIN VALID — all chain integrity checks passed.
  output cross-check: 5 verified, 0 not stored, 1 tampered
OUTPUT TAMPER DETECTED — 1 mismatch(es):
  - seq 1 output TAMPERED — seq-001.json hashes to sha256:70e229eb078a94a49... but audit record output_hash is sha256:74502270bc37b34e3... (file modified since the record was written)
$ echo "Exit code: $?"
Exit code: 4
```

Interpretation:

- The chain itself remains valid — nobody touched audit.log
- But payload file `outputs/seq-001.json` (the first MCP call's output) has been modified since the run
- The verifier names the specific sequence number, gives both hashes (actual vs expected), and explains the cause
- Exit code 4 distinguishes this from chain corruption (exit 1)

### Audit log tampering

Someone modified, deleted, or inserted records directly in `audit.log`. This breaks the chain itself.

Example failure (hypothetical — modify a record's tool name from `get_user_autostarts` to `get_registry_autostarts`):

```
$ python scripts/verify_chain.py /tmp/log_modified/audit.log
Verifying audit chain: /tmp/log_modified/audit.log
Records verified: 4
CHAIN INVALID — 1 integrity failure(s):
  - record 3 hash mismatch: claimed=sha256:a3f9c7e2... computed=sha256:b8d1a44e... (record content was modified)
$ echo "Exit code: $?"
Exit code: 1
```

Interpretation:

- Records 1 and 2 verified successfully
- Record 3's claimed hash doesn't match the hash we re-compute from its content — someone changed the record's contents
- The verifier aborts after reporting the first mismatch (you don't need to see more — one is enough to invalidate the log)
- Exit code 1 distinguishes chain corruption from output payload tampering

In either failure mode, the audit log can no longer be trusted as evidence of what the investigation actually did. The findings should be considered compromised pending a re-run from clean evidence.

---

## 8. Verbose mode

`-v` prints one line per record during verification. Useful for:

- Seeing which primitives were called and in what order
- Confirming the audit log contains what you expect
- Debugging when something is wrong but the summary doesn't tell you which record

Example:

```
$ python scripts/verify_chain.py -v /tmp/practice_case_analysis/audit.log
Verifying audit chain: /tmp/practice_case_analysis/audit.log
  record 1: tool=list_evidence_artefacts timestamp=2026-05-23T15:09:33.336485+00:00 hash=sha256:5755b682f0ec026af...
  record 2: tool=get_memory_pslist timestamp=2026-05-23T15:09:46.907507+00:00 hash=sha256:796bbee918d236887...
  record 3: tool=get_registry_autostarts timestamp=2026-05-23T15:10:04.703153+00:00 hash=sha256:7f02e9cd8537ad850...
  record 4: tool=get_user_autostarts timestamp=2026-05-23T15:10:04.984036+00:00 hash=sha256:0dd847c6934d37fe8...
  record 5: tool=get_user_autostarts timestamp=2026-05-23T15:10:05.689166+00:00 hash=sha256:bfcbf910dd82e9689...
  record 6: tool=get_scheduled_tasks timestamp=2026-05-23T15:10:06.280315+00:00 hash=sha256:15792280046926c37...
Records verified: 6
CHAIN VALID — all chain integrity checks passed.
  seq 1 output verified (seq-001.json)
  seq 2 output verified (seq-002.json)
  seq 3 output verified (seq-003.json)
  seq 4 output verified (seq-004.json)
  seq 5 output verified (seq-005.json)
  seq 6 output verified (seq-006.json)
  output cross-check: 6 verified, 0 not stored, 0 tampered
```

Verbose adds the per-record line at the start (during chain verification) and the per-seq line at the end (during output cross-check). Use it whenever you want full traceability.

---

## 9. Running on a colleague's audit log

Say a colleague sends you their Ojuri output directory. To verify it independently:

```bash
# Receive their entire output directory (e.g. via scp, USB, secure share)
# Layout should be:
#   their_analysis/
#     audit.log
#     findings.json
#     ...
#     outputs/
#       seq-001.json
#       seq-002.json
#       ...

# Run the verifier
cd ~/ojuri
python scripts/verify_chain.py /path/to/their_analysis/audit.log

# Confirm exit code
echo "Exit code: $?"
```

If the exit code is `0` and the output reads `CHAIN VALID` with no tampering detected, you can trust their findings file came from a clean investigation.

If you do NOT have Ojuri installed but your colleague sent you their `audit.log` and `outputs/` directory, you can still run the verifier — it's standalone Python with no Ojuri dependencies. Just download `scripts/verify_chain.py` from the GitHub repo and run it directly with the system Python.

---

## 10. In a CI / automated context

You can integrate the verifier into CI pipelines, scheduled archival checks, or any automated workflow.

### Bash exit-code check

```bash
#!/bin/bash
set -e

ANALYSIS_DIR="/srv/forensic_archive/case_2024_001"

if python scripts/verify_chain.py "${ANALYSIS_DIR}/audit.log"; then
    echo "OK: ${ANALYSIS_DIR} verified."
else
    rc=$?
    echo "FAIL: ${ANALYSIS_DIR} verification failed with exit code ${rc}."
    case $rc in
        1) echo "  Reason: chain itself was tampered with." ;;
        2) echo "  Reason: file or argument error." ;;
        4) echo "  Reason: output payload tampering detected." ;;
        *) echo "  Reason: unknown failure." ;;
    esac
    exit $rc
fi
```

### Cron-scheduled archive verification

```bash
# /etc/cron.weekly/verify_ojuri_archives
#!/bin/bash
ARCHIVE_ROOT=/srv/forensic_archive
for d in $ARCHIVE_ROOT/*/; do
    if [ -f "$d/audit.log" ]; then
        python /opt/ojuri/scripts/verify_chain.py "$d/audit.log" > /dev/null
        if [ $? -ne 0 ]; then
            mail -s "Ojuri archive verification FAILED: $d" admin@example.com < /dev/null
        fi
    fi
done
```

This catches silent corruption of archived investigations (filesystem rot, accidental edits, malicious tampering) over time.

---

## What's next

- [`05-understanding-output-files.md`](05-understanding-output-files.md) — file-by-file breakdown of everything in the output directory *(coming soon)*
- [`06-troubleshooting.md`](06-troubleshooting.md) — common errors during runs *(coming soon)*
- [`01-concepts.md`](01-concepts.md) §6 — the hash-chained audit log concept in plain English (back-reference)
- [`docs/architecture/ARCHITECTURE.md`](../architecture/ARCHITECTURE.md) §11 — the technical specification of the audit log format
