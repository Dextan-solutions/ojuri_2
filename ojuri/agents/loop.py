"""Ojuri dual-agent orchestrator loop.

Coordinates the Investigator (calls MCP primitives, produces a FindingsReport)
and the Auditor (reads the audit log only, verdicts each finding) across
bounded self-correction iterations until the Auditor verdicts everything
VERIFIED or the iteration budget is exhausted.

Architecture:
  * Investigator runs `claude -p` from the repository root, where .mcp.json
    grants Ojuri MCP tool access.
  * Auditor runs `claude -p` from an EMPTY working directory with NO
    .mcp.json and --strict-mcp-config, so it has zero MCP tools. The
    no-tool-access constraint is architecturally enforced, not prompted.
  * The Investigator tool list is DYNAMIC: it is derived from the running
    server module's list_tools(), so adding a primitive updates the prompt.
  * Both agents are launched with --allowedTools for a surgical permission
    grant (claude -p defaults to DENYING tool calls — there is no human to
    approve them). The Investigator may call the 9 Ojuri MCP primitives
    (list_evidence_artefacts, get_registry_autostarts, get_user_autostarts,
    get_userassist, get_scheduled_tasks, get_browser_artifacts,
    get_memory_pslist, get_prefetch_entries, get_mft_timeline) plus Write. The
    Auditor may only call Read and Write,
    and additionally runs with --strict-mcp-config so no MCP tools are even
    loaded. This prevents prompt-injection escalation into arbitrary tools.

Usage:
    python -m ojuri.agents.loop \\
        --question "What persistence is configured?" \\
        --evidence-id case_001 \\
        --output analysis/case_001/ \\
        --evidence-root /evidence/case_001 \\
        [--max-iterations 3]

The orchestrator no longer accepts per-artefact paths. The Investigator
discovers them itself by calling list_evidence_artefacts(evidence_root) as
its mandatory first MCP call.

When --memory-image is provided, a third agent — the Correlator — runs after
the Auditor verifies the findings, but only if at least one finding was
VERIFIED. The Correlator has NO MCP tools (like the Auditor: --strict-mcp-config,
--allowedTools Read,Write). It reads the verified findings + the per-call
outputs/ payloads and emits a CorrelationReport of cross-source
(memory↔disk) discrepancies. The Auditor then runs a SECOND time to verify the
Correlator's citations the same way it verifies finding citations. With no
memory image the loop is the unchanged two-agent (Investigator + Auditor) loop.

Exit codes:
    0  success           all finding verdicts (and, if run, all correlation
                         verdicts) VERIFIED in the final iteration
    2  inconclusive       max iterations reached with DISPUTED/INSUFFICIENT,
                         or the Correlator's discrepancies failed verification
    3  audit log invalid  pre-flight chain verifier failed
    4  investigator timeout
    5  auditor timeout
    6  configuration error (e.g. unparseable agent output / missing server)
    7  correlator timeout
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ojuri.agents.auditor_verdict import AuditReport, read_audit_report
from ojuri.agents.correlator.correlation import (
    CorrelationReport,
    read_correlation_report,
)
from ojuri.agents.finding import (
    FindingsReport,
    read_findings_report,
    write_findings_report,
)

MAX_ITERATIONS_HARD_CAP = 10
DEFAULT_MAX_ITERATIONS = 3
INVESTIGATOR_TIMEOUT_SEC = 1800  # 30 min
AUDITOR_TIMEOUT_SEC = 600  # 10 min
CORRELATOR_TIMEOUT_SEC = 600  # 10 min — correlation is text reasoning, not heavy

REPO_ROOT = Path(__file__).resolve().parents[2]
INVESTIGATOR_TEMPLATE = (
    REPO_ROOT / "ojuri" / "agents" / "investigator" / "system_prompt.md"
)
AUDITOR_TEMPLATE = REPO_ROOT / "ojuri" / "agents" / "auditor" / "system_prompt.md"
CORRELATOR_TEMPLATE = (
    REPO_ROOT / "ojuri" / "agents" / "correlator" / "system_prompt.md"
)
VERIFY_CHAIN = REPO_ROOT / "scripts" / "verify_chain.py"

# Exit codes (also documented in the module docstring).
EXIT_SUCCESS = 0
EXIT_INCONCLUSIVE = 2
EXIT_AUDIT_INVALID = 3
EXIT_INVESTIGATOR_TIMEOUT = 4
EXIT_AUDITOR_TIMEOUT = 5
EXIT_CONFIG_ERROR = 6
EXIT_CORRELATOR_TIMEOUT = 7


class AgentError(Exception):
    """Carries an orchestrator exit code for a non-recoverable agent failure."""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code


# --------------------------------------------------------------------------- #
# Argument parsing
# --------------------------------------------------------------------------- #
def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    """Parse CLI args and environment.

    --max-iterations (CLI) overrides OJURI_MAX_ITERATIONS (env), which
    overrides DEFAULT_MAX_ITERATIONS. The result is hard-capped at
    MAX_ITERATIONS_HARD_CAP regardless of input.
    """
    parser = argparse.ArgumentParser(
        prog="ojuri.agents.loop",
        description="Investigator/Auditor bounded self-correction loop.",
    )
    parser.add_argument("--question", required=True, help="Analyst case question.")
    parser.add_argument("--evidence-id", required=True, help="Evidence/case id.")
    parser.add_argument("--output", required=True, help="Output directory.")
    parser.add_argument(
        "--max-iterations",
        type=int,
        default=None,
        help=f"Max iterations (default {DEFAULT_MAX_ITERATIONS}, hard cap "
        f"{MAX_ITERATIONS_HARD_CAP}).",
    )
    parser.add_argument(
        "--evidence-root",
        required=True,
        help=(
            "Absolute path to the mounted evidence root (under /evidence/ or "
            "/var/lib/ojuri/raw/). The Investigator discovers artefact paths "
            "from this via list_evidence_artefacts."
        ),
    )
    parser.add_argument(
        "--memory-image",
        default=None,
        help=(
            "Optional absolute path to a Windows memory image (.raw/.mem/.dmp) "
            "for get_memory_pslist. NOT all cases have memory, so this is "
            "optional. Unlike --evidence-root it is NOT restricted to the "
            "/evidence/ mount: memory images live elsewhere (e.g. "
            "/cases/<id>/<name>-Memory/<name>.raw)."
        ),
    )
    args = parser.parse_args(argv)

    # Resolve max iterations: CLI > env > default, then hard-cap.
    if args.max_iterations is not None:
        resolved = args.max_iterations
    else:
        env_val = os.environ.get("OJURI_MAX_ITERATIONS")
        resolved = int(env_val) if env_val else DEFAULT_MAX_ITERATIONS
    if resolved < 1:
        resolved = 1
    if resolved > MAX_ITERATIONS_HARD_CAP:
        resolved = MAX_ITERATIONS_HARD_CAP
    args.max_iterations = resolved

    # Validate --output directory is creatable.
    out = Path(args.output).expanduser().resolve()
    try:
        out.mkdir(parents=True, exist_ok=True)
    except OSError as e:
        parser.error(f"--output directory not creatable: {e}")
    args.output = str(out)

    # Validate --evidence-root: same whitelist as the discovery primitive,
    # plus it must exist as a directory.
    from ojuri.mcp_server.primitives.list_evidence_artefacts import (
        ALLOWED_EVIDENCE_PREFIXES,
        _path_is_whitelisted,
    )

    ev = args.evidence_root
    if not ev.startswith("/"):
        parser.error(f"--evidence-root must be an absolute path: {ev!r}")
    if ".." in ev or any(c in ev for c in (";", "|", "&", "`", "$", "(", ")", "\n", "\r")):
        parser.error(f"--evidence-root contains unsafe characters: {ev!r}")
    if not _path_is_whitelisted(ev):
        parser.error(
            f"--evidence-root must be under "
            f"{' or '.join(ALLOWED_EVIDENCE_PREFIXES)}: {ev!r}"
        )
    if not Path(ev).is_dir():
        parser.error(f"--evidence-root is not an existing directory: {ev!r}")

    # Validate --memory-image if provided. Same shell-metachar rejection as the
    # evidence root, but deliberately NOT whitelisted to /evidence/: memory
    # images live outside the evidence mount (e.g. /cases/<id>/Memory/).
    if args.memory_image is not None:
        mi = args.memory_image
        if not mi.startswith("/"):
            parser.error(f"--memory-image must be an absolute path: {mi!r}")
        if ".." in mi or any(
            c in mi for c in (";", "|", "&", "`", "$", "(", ")", "\n", "\r")
        ):
            parser.error(f"--memory-image contains unsafe characters: {mi!r}")
        if not Path(mi).is_file():
            parser.error(f"--memory-image is not an existing file: {mi!r}")

    return args


def _validate_evidence_root_is_mounted(path: str) -> str | None:
    """Check the evidence root looks like a real mounted Windows volume.

    A stale/empty FUSE or loopback mountpoint still passes the directory-exists
    check in parse_args(): the mount point exists, it is just empty because the
    mount has released (system suspend, long idle, fusermount -u). Spawning the
    Investigator against it wastes a whole Claude run that can only discover
    "nothing here". This is a cheap filesystem-only guard that catches the most
    common operational error before any subprocess is launched.

    Returns None if the path contains at least one canonical Windows NTFS marker
    (Users/, Windows/, or $MFT); otherwise returns an analyst-facing error
    message explaining the likely cause and how to remount.
    """
    root = Path(path)
    markers = ("Users", "Windows", "$MFT")
    if any((root / marker).exists() for marker in markers):
        return None
    return (
        f"Evidence root {path} appears empty or not a Windows volume.\n"
        "Likely cause: the FUSE/loopback mount has released (system suspend,\n"
        "long idle, or fusermount -u). Remount with:\n"
        "    sudo ~/ojuri/scripts/open_evidence.sh <evidence-id> <path-to-image>\n"
        "Then re-run."
    )


# --------------------------------------------------------------------------- #
# Pre-flight: optional memory-image semantic validation (two stages)
# --------------------------------------------------------------------------- #
MIN_MEMORY_IMAGE_BYTES = int(os.environ.get(
    "OJURI_MIN_MEMORY_IMAGE_BYTES", str(100 * 1024 * 1024)
))
MEMORY_PROBE_TIMEOUT_SEC = 300  # generous cold-cache symbol download


def _validate_memory_image_size(path: str) -> str | None:
    """Stage 1: reject obviously-wrong memory images instantly via file size.

    A real Windows memory dump is at least RAM-sized (typically 4 GB+).
    Anything under 100 MB is overwhelmingly likely to be wrong -- a
    partially-downloaded file, a placeholder, a notes file, etc.

    Threshold configurable via OJURI_MIN_MEMORY_IMAGE_BYTES (bytes).

    Returns None if the size is plausible; otherwise an analyst-facing
    error string.
    """
    try:
        size = Path(path).stat().st_size
    except OSError as exc:
        return f"--memory-image cannot be read: {path}: {exc}"
    if size < MIN_MEMORY_IMAGE_BYTES:
        mb_size = size / (1024 * 1024)
        mb_min = MIN_MEMORY_IMAGE_BYTES / (1024 * 1024)
        return (
            f"--memory-image is too small: {path} is {mb_size:.1f} MB, "
            f"minimum is {mb_min:.0f} MB.\n"
            "A real Windows memory dump is at least RAM-sized "
            "(typically several GB). This is likely a corrupt download, "
            "a placeholder, or the wrong file.\n"
            "If you intentionally want a smaller minimum, set "
            "OJURI_MIN_MEMORY_IMAGE_BYTES (in bytes)."
        )
    return None


def _validate_memory_image_parseable(path: str) -> str | None:
    """Stage 2: probe with `vol windows.info`. Authoritative parseability check.

    Runs Volatility's windows.info plugin. If exit code != 0 or stdout
    lacks the expected Windows-info markers, reject. Costs ~10 s on a
    warm symbol cache, up to ~300 s on a cold first run for a new build.

    Skipped entirely when OJURI_SKIP_MEMORY_PROBE is set (test escape
    hatch for new pre-flight tests; production runs always probe).

    Returns None on parseable; error string on rejection.
    """
    if os.environ.get("OJURI_SKIP_MEMORY_PROBE"):
        return None

    # Locate vol binary (same logic as SiftMemoryBackend).
    vol = shutil.which("vol") or "/usr/local/bin/vol"
    if not Path(vol).exists():
        return (
            "--memory-image probe cannot run: Volatility 3 (`vol`) is not "
            "installed or not on PATH. Install vol or set OJURI_SKIP_MEMORY_PROBE=1 "
            "to bypass the probe (image will be validated by the agent run "
            "instead)."
        )

    symbols_dir = os.environ.get(
        "OJURI_VOLATILITY_SYMBOLS",
        str(Path.home() / ".volatility3" / "symbols"),
    )
    cmd = [vol, "-s", symbols_dir, "-f", path, "windows.info"]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=MEMORY_PROBE_TIMEOUT_SEC,
        )
    except subprocess.TimeoutExpired:
        return (
            f"--memory-image probe timed out after {MEMORY_PROBE_TIMEOUT_SEC}s.\n"
            "If this is a cold first run, Volatility may still be downloading "
            "kernel symbols. Try again, or set OJURI_SKIP_MEMORY_PROBE=1 "
            "to bypass the probe (the agent run will validate the image)."
        )

    if proc.returncode != 0:
        return (
            f"--memory-image is not parseable by Volatility 3:\n"
            f"  command: {' '.join(cmd)}\n"
            f"  exit code: {proc.returncode}\n"
            f"  stderr (last 500 chars):\n"
            f"    {proc.stderr.strip()[-500:]}\n"
            "If the image is valid but a different kernel build, Volatility "
            "may need its symbol cache populated. See "
            "https://volatility3.readthedocs.io/en/latest/"
        )

    # Confirm it actually looks like Windows info output (defense against
    # vol exiting 0 on some edge case but not producing the expected keys).
    if "Major/Minor" not in proc.stdout or "SystemTime" not in proc.stdout:
        return (
            f"--memory-image probe ran but stdout lacks expected Windows-info "
            f"markers ('Major/Minor', 'SystemTime'). The image may not be a "
            f"Windows memory dump.\n"
            f"  stdout (last 500 chars):\n    {proc.stdout.strip()[-500:]}"
        )

    return None


# --------------------------------------------------------------------------- #
# Pre-flight: independent audit-chain verification
# --------------------------------------------------------------------------- #
async def pre_flight(audit_log_path: Path) -> bool:
    """Verify the audit chain via scripts/verify_chain.py.

    On the first run the audit log does not exist yet (no MCP calls have
    been made); there is no chain to verify, so this returns True.
    Returns False if the verifier exits non-zero.
    """
    audit_log_path = Path(audit_log_path)
    if not audit_log_path.exists() or audit_log_path.stat().st_size == 0:
        print(f"[pre-flight] No prior audit log at {audit_log_path}; nothing to verify.")
        return True

    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        str(VERIFY_CHAIN),
        str(audit_log_path),
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    stdout, stderr = await proc.communicate()
    ok = proc.returncode == 0
    print(f"[pre-flight] verify_chain.py exit={proc.returncode}")
    if not ok:
        sys.stderr.write(stdout.decode("utf-8", "replace"))
        sys.stderr.write(stderr.decode("utf-8", "replace"))
    return ok


# --------------------------------------------------------------------------- #
# Dynamic tool list (Design Decision 1)
# --------------------------------------------------------------------------- #
async def get_tool_list() -> list[str]:
    """Return formatted MCP tool descriptions from the server module.

    Implementation: introspect the running server module's list_tools()
    handler. This keeps the Investigator prompt's tool list DYNAMIC —
    adding a primitive in server.py automatically updates the prompt.
    (Future: dynamic introspection via a live MCP stdio session.)
    """
    try:
        from ojuri.mcp_server import server as mcp_server

        tools = await mcp_server.list_tools()
    except Exception as e:  # pragma: no cover - defensive
        raise AgentError(
            EXIT_CONFIG_ERROR, f"cannot introspect MCP server tools: {e}"
        ) from e

    lines: list[str] = []
    for tool in tools:
        schema = tool.inputSchema or {}
        params = list((schema.get("properties") or {}).keys())
        first_sentence = (tool.description or "").strip().split(". ")[0].strip()
        lines.append(f"- {tool.name}({', '.join(params)}) — {first_sentence}.")
    return lines


# --------------------------------------------------------------------------- #
# Prompt construction
# --------------------------------------------------------------------------- #
async def build_investigator_prompt(
    template_path: Path,
    iteration: int,
    max_iterations: int,
    tool_list: list[str],
    case_question: str,
    evidence_paths: dict,
    prior_findings_path: Path | None,
    prior_verdicts_path: Path | None,
    findings_out_path: Path | None = None,
) -> str:
    """Load the template, substitute placeholders, append a run addendum."""
    template = Path(template_path).read_text(encoding="utf-8")
    body = (
        template.replace("{TOOL_LIST}", "\n".join(tool_list))
        .replace("{ITERATION}", str(iteration))
        .replace("{MAX_ITERATIONS}", str(max_iterations))
    )

    addendum = [
        "",
        "---",
        "## THIS RUN",
        "",
        f"CASE QUESTION: {case_question}",
        f"EVIDENCE PATHS: {json.dumps(evidence_paths, sort_keys=True)}",
    ]
    if iteration > 1:
        addendum.append(
            f"PRIOR FINDINGS: see {prior_findings_path}. "
            f"PRIOR VERDICTS: see {prior_verdicts_path}. "
            "Address every DISPUTED/INSUFFICIENT verdict."
        )
    if findings_out_path is not None:
        addendum.append(
            f"WRITE YOUR FINDINGS REPORT TO THIS EXACT PATH: {findings_out_path}"
        )
    return body + "\n".join(addendum) + "\n"


async def build_auditor_prompt(
    template_path: Path,
    iteration: int,
    audit_log_path: Path,
    findings_path: Path,
    verdicts_out_path: Path,
    target_kind: str = "findings",
) -> str:
    """Load the Auditor template and append the concrete file paths.

    `target_kind` selects what is being audited: "findings" (the Investigator's
    FindingsReport, the default) or "correlations" (the Correlator's
    CorrelationReport, on the Auditor's second pass). Both are verified by the
    same payload-level citation mechanism; only the input file and schema differ.
    """
    template = Path(template_path).read_text(encoding="utf-8")
    body = template.replace("{ITERATION}", str(iteration))
    if target_kind == "correlations":
        target_line = f"CORRELATOR REPORT (read, verify CorrelationDiscrepancy citations): {findings_path}"
    else:
        target_line = f"INVESTIGATOR FINDINGS (read): {findings_path}"
    addendum = [
        "",
        "---",
        "## THIS RUN",
        "",
        f"VERIFY TARGET: {target_kind}",
        f"AUDIT LOG (read): {audit_log_path}",
        target_line,
        f"WRITE YOUR AUDIT REPORT TO THIS EXACT PATH: {verdicts_out_path}",
    ]
    return body + "\n".join(addendum) + "\n"


async def build_correlator_prompt(
    template_path: Path,
    iteration: int,
    case_question: str,
    memory_image_path: str,
    evidence_root: str,
    audit_log_path: Path,
    findings_path: Path,
    verdicts_path: Path,
    correlations_out_path: Path,
) -> str:
    """Load the Correlator template and append the concrete run paths."""
    template = Path(template_path).read_text(encoding="utf-8")
    body = template.replace("{ITERATION}", str(iteration))
    addendum = [
        "",
        "---",
        "## THIS RUN",
        "",
        f"CASE QUESTION: {case_question}",
        f"CORRELATOR ITERATION: {iteration}",
        f"MEMORY IMAGE PATH: {memory_image_path}",
        f"EVIDENCE ROOT: {evidence_root}",
        f"AUDIT LOG (read): {audit_log_path}",
        f"INVESTIGATOR FINDINGS (read, use VERIFIED only): {findings_path}",
        f"AUDITOR VERDICTS (read, to select VERIFIED findings): {verdicts_path}",
        f"WRITE YOUR CORRELATION REPORT TO THIS EXACT PATH: {correlations_out_path}",
    ]
    return body + "\n".join(addendum) + "\n"


# --------------------------------------------------------------------------- #
# Subprocess helpers
# --------------------------------------------------------------------------- #
def _extract_report_json(stdout: bytes) -> str | None:
    """Best-effort: pull a JSON object out of `claude --output-format json`.

    The envelope looks like {"type":"result","result":"<text>", ...}; the
    report JSON is usually inside `result`. Fall back to the first balanced
    {...} span anywhere in stdout.
    """
    text = stdout.decode("utf-8", "replace").strip()
    if not text:
        return None
    candidates: list[str] = []
    try:
        env = json.loads(text)
        if isinstance(env, dict) and isinstance(env.get("result"), str):
            candidates.append(env["result"])
        elif isinstance(env, dict):
            candidates.append(text)
    except json.JSONDecodeError:
        candidates.append(text)
    for cand in candidates:
        start = cand.find("{")
        end = cand.rfind("}")
        if start != -1 and end > start:
            return cand[start : end + 1]
    return None


async def _run_claude(
    cmd: list[str],
    cwd: Path,
    env: dict[str, str],
    timeout: int,
    timeout_code: int,
    label: str,
) -> bytes:
    """Spawn `claude`, enforce a timeout, return stdout bytes."""
    proc = await asyncio.create_subprocess_exec(
        *cmd,
        cwd=str(cwd),
        env=env,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(), timeout=timeout
        )
    except asyncio.TimeoutError as e:
        try:
            proc.kill()
            await proc.wait()
        except ProcessLookupError:
            pass
        raise AgentError(
            timeout_code, f"{label} exceeded {timeout}s timeout"
        ) from e
    if proc.returncode not in (0, None):
        sys.stderr.write(stderr.decode("utf-8", "replace"))
    return stdout or b""


async def run_investigator(prompt: str, output_dir: Path, iteration: int) -> Path:
    """Run the Investigator from the repo root (has .mcp.json for MCP tools)."""
    output_dir = Path(output_dir)
    findings_path = output_dir / f"findings_iter{iteration}.json"

    env = dict(os.environ)
    # Route MCP audit records to this run's audit log so pre-flight and the
    # Auditor see the same chain.
    env["OJURI_AUDIT_LOG"] = str(output_dir / "audit.log")

    cmd = [
        "claude",
        "-p",
        prompt,
        "--output-format",
        "json",
        # Surgical permission grant: the Investigator may call exactly the 9
        # Ojuri MCP primitives plus Write (to record findings_iterN.json).
        # claude -p defaults to DENYING tool calls (no human to approve), so
        # the allowed list is mandatory, not optional hardening.
        "--allowedTools",
        "mcp__ojuri__list_evidence_artefacts",
        "mcp__ojuri__get_registry_autostarts",
        "mcp__ojuri__get_user_autostarts",
        "mcp__ojuri__get_userassist",
        "mcp__ojuri__get_scheduled_tasks",
        "mcp__ojuri__get_browser_artifacts",
        "mcp__ojuri__get_memory_pslist",
        "mcp__ojuri__get_prefetch_entries",
        "mcp__ojuri__get_mft_timeline",
        "Write",
    ]
    stdout = await _run_claude(
        cmd,
        cwd=REPO_ROOT,
        env=env,
        timeout=INVESTIGATOR_TIMEOUT_SEC,
        timeout_code=EXIT_INVESTIGATOR_TIMEOUT,
        label="investigator",
    )

    if findings_path.exists():
        return findings_path

    # Fallback: parse the structured stdout for the report JSON.
    extracted = _extract_report_json(stdout)
    if extracted is None:
        raise AgentError(
            EXIT_CONFIG_ERROR,
            f"investigator produced no findings file and no parseable "
            f"JSON on stdout (iteration {iteration})",
        )
    findings_path.parent.mkdir(parents=True, exist_ok=True)
    findings_path.write_text(extracted, encoding="utf-8")
    return findings_path


async def run_auditor(
    prompt: str,
    output_dir: Path,
    iteration: int,
    audit_log_path: Path,
    verdicts_filename: str | None = None,
) -> Path:
    """Run the Auditor from an EMPTY dir with NO .mcp.json (no MCP tools).

    --strict-mcp-config plus an empty cwd means zero MCP servers are loaded
    regardless of any discoverable configuration: architectural enforcement
    of the Auditor's no-tool-access constraint.

    `verdicts_filename` overrides the default output name. The default verifies
    the Investigator's findings (`verdicts_iterN.json`); the second pass over the
    Correlator's output passes `correlator_verdicts_iterN.json`.
    """
    output_dir = Path(output_dir)
    if verdicts_filename is None:
        verdicts_filename = f"verdicts_iter{iteration}.json"
    verdicts_path = output_dir / verdicts_filename

    sandbox = Path(f"/tmp/ojuri_auditor_{os.getpid()}_{iteration}_{verdicts_path.stem}")
    sandbox.mkdir(parents=True, exist_ok=True)

    env = dict(os.environ)
    cmd = [
        "claude",
        "-p",
        prompt,
        "--output-format",
        "json",
        # Surgical permission grant: the Auditor may only Read (audit log /
        # findings) and Write (verdicts). No MCP tools in the allowed list;
        # --strict-mcp-config below also ensures none are even loaded.
        "--allowedTools",
        "Read",
        "Write",
        "--strict-mcp-config",  # zero MCP servers (none passed via --mcp-config)
        "--add-dir",
        str(Path(audit_log_path).parent),
        "--add-dir",
        str(output_dir),
        # Per-call output payloads (Option B, DECISIONS 2026-05-19): the Auditor
        # reads outputs/seq-N.json to verify payload-level citations. --add-dir
        # already covers subdirectories of the audit-log parent, but the outputs
        # dir is granted explicitly so the access is unambiguous in the audit
        # trail and unaffected if either parent path changes.
        "--add-dir",
        str(Path(audit_log_path).parent / "outputs"),
    ]
    stdout = await _run_claude(
        cmd,
        cwd=sandbox,
        env=env,
        timeout=AUDITOR_TIMEOUT_SEC,
        timeout_code=EXIT_AUDITOR_TIMEOUT,
        label="auditor",
    )

    if verdicts_path.exists():
        return verdicts_path

    extracted = _extract_report_json(stdout)
    if extracted is None:
        raise AgentError(
            EXIT_CONFIG_ERROR,
            f"auditor produced no verdicts file and no parseable JSON on "
            f"stdout (iteration {iteration})",
        )
    verdicts_path.parent.mkdir(parents=True, exist_ok=True)
    verdicts_path.write_text(extracted, encoding="utf-8")
    return verdicts_path


async def run_correlator(
    prompt: str, output_dir: Path, iteration: int, audit_log_path: Path
) -> Path:
    """Run the Correlator from an EMPTY dir with NO MCP tools.

    Like the Auditor, the Correlator runs with --strict-mcp-config and only
    Read/Write in --allowedTools: it has zero tool access by construction. Its
    inputs are the verified findings, the verdicts, the audit log, and the
    per-call payloads under outputs/; its output is correlations_iterN.json.
    """
    output_dir = Path(output_dir)
    correlations_path = output_dir / f"correlations_iter{iteration}.json"

    sandbox = Path(f"/tmp/ojuri_correlator_{os.getpid()}_{iteration}")
    sandbox.mkdir(parents=True, exist_ok=True)

    env = dict(os.environ)
    cmd = [
        "claude",
        "-p",
        prompt,
        "--output-format",
        "json",
        # The Correlator consumes only already-audited findings; it needs no MCP
        # tools, only Read (findings/verdicts/audit log/outputs) and Write
        # (correlations_iterN.json). --strict-mcp-config loads zero MCP servers.
        "--allowedTools",
        "Read",
        "Write",
        "--strict-mcp-config",
        "--add-dir",
        str(Path(audit_log_path).parent),
        "--add-dir",
        str(output_dir),
        "--add-dir",
        str(Path(audit_log_path).parent / "outputs"),
    ]
    stdout = await _run_claude(
        cmd,
        cwd=sandbox,
        env=env,
        timeout=CORRELATOR_TIMEOUT_SEC,
        timeout_code=EXIT_CORRELATOR_TIMEOUT,
        label="correlator",
    )

    if correlations_path.exists():
        return correlations_path

    extracted = _extract_report_json(stdout)
    if extracted is None:
        raise AgentError(
            EXIT_CONFIG_ERROR,
            f"correlator produced no correlations file and no parseable JSON "
            f"on stdout (iteration {iteration})",
        )
    correlations_path.parent.mkdir(parents=True, exist_ok=True)
    correlations_path.write_text(extracted, encoding="utf-8")
    return correlations_path


# --------------------------------------------------------------------------- #
# Termination & final report
# --------------------------------------------------------------------------- #
def decide_termination(
    verdicts: AuditReport, iteration: int, max_iterations: int
) -> tuple[bool, str]:
    """Decide whether to stop. Returns (should_terminate, reason)."""
    all_verified = bool(verdicts.verdicts) and all(
        v.verdict == "VERIFIED" for v in verdicts.verdicts
    )
    if all_verified:
        return True, "success"
    if iteration >= max_iterations:
        return True, "inconclusive"
    return False, "continue"


def correlation_verified(verdicts: AuditReport) -> bool:
    """Whether the Auditor's second pass cleared the Correlator's output.

    Zero verdicts means the Correlator reported zero discrepancies — a VALID
    outcome ("memory and disk are consistent"), so there is nothing to dispute
    and the correlation is considered verified. Otherwise every discrepancy
    verdict must be VERIFIED.
    """
    return all(v.verdict == "VERIFIED" for v in verdicts.verdicts)


def write_final_report(
    output_dir: Path, last_findings_path: Path, status: str
) -> Path:
    """Copy the last findings to findings.json (final=True) + write status.json."""
    output_dir = Path(output_dir)
    report = read_findings_report(last_findings_path)
    report.final = True
    final_path = output_dir / "findings.json"
    write_findings_report(report, final_path)

    status_doc = {
        "status": status,
        "evidence_findings_count": len(report.findings),
        "iterations_run": report.iteration,
        "final_report": str(final_path),
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    (output_dir / "status.json").write_text(
        json.dumps(status_doc, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )
    return final_path


async def run_correlation_phase(
    output_dir: Path,
    iteration: int,
    audit_log_path: Path,
    case_question: str,
    memory_image_path: str,
    evidence_root: str,
    findings_path: Path,
    verdicts_path: Path,
) -> tuple[CorrelationReport, AuditReport]:
    """The third agent + the Auditor's second pass.

    Spawns the Correlator over the verified findings, then re-runs the Auditor
    against the Correlator's CorrelationReport to verify its citations the same
    way it verifies finding citations. Returns the parsed
    (CorrelationReport, correlator AuditReport).
    """
    corr_prompt = await build_correlator_prompt(
        CORRELATOR_TEMPLATE,
        iteration,
        case_question,
        memory_image_path,
        evidence_root,
        audit_log_path,
        findings_path,
        verdicts_path,
        output_dir / f"correlations_iter{iteration}.json",
    )
    correlations_path = await run_correlator(
        corr_prompt, output_dir, iteration, audit_log_path
    )
    correlation: CorrelationReport = read_correlation_report(correlations_path)
    print(
        f"[loop] correlator produced {correlation.total_discrepancies} "
        f"discrepancy(ies)."
    )

    # Auditor's SECOND pass — verify the Correlator's citations.
    corr_aud_prompt = await build_auditor_prompt(
        AUDITOR_TEMPLATE,
        iteration,
        audit_log_path,
        correlations_path,
        output_dir / f"correlator_verdicts_iter{iteration}.json",
        target_kind="correlations",
    )
    corr_verdicts_path = await run_auditor(
        corr_aud_prompt,
        output_dir,
        iteration,
        audit_log_path,
        verdicts_filename=f"correlator_verdicts_iter{iteration}.json",
    )
    corr_verdicts: AuditReport = read_audit_report(corr_verdicts_path)
    return correlation, corr_verdicts


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #
async def main() -> int:
    args = parse_args()

    # Cheap pre-flight: reject a stale/empty evidence mount BEFORE spawning any
    # Claude subprocess. parse_args() already proved the directory exists; this
    # proves it actually holds a Windows volume. exit 2 with a remount hint.
    mount_error = _validate_evidence_root_is_mounted(args.evidence_root)
    if mount_error is not None:
        print(mount_error, file=sys.stderr)
        return EXIT_INCONCLUSIVE

    # Two-stage semantic validation of the OPTIONAL memory image, BEFORE any
    # Claude subprocess: a cheap size check first, then the authoritative
    # Volatility windows.info probe. Same exit-2 contract as the mount check.
    if args.memory_image is not None:
        size_error = _validate_memory_image_size(args.memory_image)
        if size_error is not None:
            print(size_error, file=sys.stderr)
            return EXIT_INCONCLUSIVE

        print(f"[pre-flight] probing memory image {args.memory_image}...")
        probe_error = _validate_memory_image_parseable(args.memory_image)
        if probe_error is not None:
            print(probe_error, file=sys.stderr)
            return EXIT_INCONCLUSIVE
        print("[pre-flight] memory image probe passed.")

    output_dir = Path(args.output)
    audit_log_path = output_dir / "audit.log"

    evidence_paths: dict[str, Any] = {
        "evidence_id": args.evidence_id,
        "evidence_root": args.evidence_root,
    }
    # Memory is optional — only surface the path to the Investigator when a
    # memory image was supplied. Its presence is what triggers get_memory_pslist.
    if args.memory_image is not None:
        evidence_paths["memory_image_path"] = args.memory_image

    print(
        f"[loop] evidence={args.evidence_id} max_iterations={args.max_iterations} "
        f"output={output_dir}"
    )

    try:
        if not await pre_flight(audit_log_path):
            print("[loop] pre-flight FAILED: audit chain invalid.")
            return EXIT_AUDIT_INVALID

        tool_list = await get_tool_list()
        print(f"[loop] {len(tool_list)} MCP tool(s) available to Investigator.")

        last_findings_path: Path | None = None
        last_verdicts: AuditReport | None = None
        last_iteration = 0
        last_verified_count = 0
        reason = "inconclusive"

        for iteration in range(1, args.max_iterations + 1):
            last_iteration = iteration
            print(f"\n[loop] ===== iteration {iteration}/{args.max_iterations} =====")
            findings_out = output_dir / f"findings_iter{iteration}.json"
            prior_findings = (
                output_dir / f"findings_iter{iteration - 1}.json"
                if iteration > 1
                else None
            )
            prior_verdicts = (
                output_dir / f"verdicts_iter{iteration - 1}.json"
                if iteration > 1
                else None
            )

            inv_prompt = await build_investigator_prompt(
                INVESTIGATOR_TEMPLATE,
                iteration,
                args.max_iterations,
                tool_list,
                args.question,
                evidence_paths,
                prior_findings,
                prior_verdicts,
                findings_out,
            )
            findings_path = await run_investigator(
                inv_prompt, output_dir, iteration
            )
            findings: FindingsReport = read_findings_report(findings_path)
            last_findings_path = findings_path

            if not findings.findings:
                print(
                    "[loop] WARNING: Investigator produced zero findings; "
                    "treating run as inconclusive."
                )
                reason = "inconclusive"
                break

            aud_prompt = await build_auditor_prompt(
                AUDITOR_TEMPLATE,
                iteration,
                audit_log_path,
                findings_path,
                output_dir / f"verdicts_iter{iteration}.json",
            )
            verdicts_path = await run_auditor(
                aud_prompt, output_dir, iteration, audit_log_path
            )
            verdicts: AuditReport = read_audit_report(verdicts_path)
            last_verdicts = verdicts

            should_terminate, reason = decide_termination(
                verdicts, iteration, args.max_iterations
            )
            verified = sum(
                1 for v in verdicts.verdicts if v.verdict == "VERIFIED"
            )
            last_verified_count = verified
            print(
                f"[loop] iteration {iteration}: {verified}/"
                f"{len(verdicts.verdicts)} VERIFIED -> {reason}"
            )
            if should_terminate:
                break

        if last_findings_path is None:
            print("[loop] No findings were produced at all.")
            return EXIT_CONFIG_ERROR

        # ---------------------------------------------------------------- #
        # Third agent: the Correlator (only when a memory image was given).
        # It runs AFTER the Auditor verifies findings and ONLY if at least
        # one finding was VERIFIED (correlating disputed noise is pointless).
        # The Auditor then runs a SECOND time over the Correlator's output.
        # ---------------------------------------------------------------- #
        correlation_ok = True  # vacuously true when the Correlator does not run
        if (
            args.memory_image is not None
            and last_verdicts is not None
            and last_verified_count > 0
        ):
            print(
                f"\n[loop] ===== correlation phase (iteration {last_iteration}) ====="
            )
            correlation, corr_verdicts = await run_correlation_phase(
                output_dir,
                last_iteration,
                audit_log_path,
                args.question,
                args.memory_image,
                args.evidence_root,
                last_findings_path,
                output_dir / f"verdicts_iter{last_iteration}.json",
            )
            correlation_ok = correlation_verified(corr_verdicts)
            corr_verified = sum(
                1 for v in corr_verdicts.verdicts if v.verdict == "VERIFIED"
            )
            print(
                f"[loop] correlation verdicts: {corr_verified}/"
                f"{len(corr_verdicts.verdicts)} VERIFIED -> "
                f"{'ok' if correlation_ok else 'disputed'}"
            )
        elif args.memory_image is not None:
            print(
                "[loop] correlator skipped: no VERIFIED findings to correlate."
            )

        # Final status reflects BOTH finding verdicts AND correlation verdicts.
        success = reason == "success" and correlation_ok
        status = "success" if success else "inconclusive"
        final_path = write_final_report(output_dir, last_findings_path, status)
        print(f"\n[loop] final report: {final_path} (status={status})")

        return EXIT_SUCCESS if success else EXIT_INCONCLUSIVE

    except AgentError as e:
        print(f"[loop] FATAL: {e}", file=sys.stderr)
        return e.code


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
