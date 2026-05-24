"""Unit tests for the orchestrator's two-stage --memory-image pre-flight.

parse_args() already validates the memory image syntactically (absolute path,
no shell metacharacters, file exists). main() then adds SEMANTIC validation
BEFORE any Claude subprocess:

  * Stage 1 (_validate_memory_image_size): file size >= MIN_MEMORY_IMAGE_BYTES
    (100 MB default). A real Windows memory dump is RAM-sized; a tiny file is
    almost certainly a corrupt download / placeholder / wrong file.
  * Stage 2 (_validate_memory_image_parseable): run `vol windows.info` and
    require a clean exit plus the expected Windows-info markers. This is the
    authoritative parseability test. Bypassed via OJURI_SKIP_MEMORY_PROBE.

The size tests use real (sparse) files. The probe tests MOCK subprocess.run —
no real Volatility is launched.
"""

from __future__ import annotations

import asyncio
import subprocess
import sys
from pathlib import Path

from ojuri.agents import loop


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _tiny_file(tmp_path: Path) -> str:
    p = tmp_path / "tiny.raw"
    p.write_bytes(b"\x00" * 1024)  # 1 KB
    return str(p)


def _large_sparse_file(tmp_path: Path, mb: int = 200) -> str:
    p = tmp_path / "big.raw"
    with open(p, "wb") as f:
        f.truncate(mb * 1024 * 1024)
    return str(p)


class FakeProc:
    """Stand-in for the CompletedProcess returned by subprocess.run."""

    def __init__(self, returncode: int, stdout: str = "", stderr: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


def _argv(out: Path, evidence_root: str, memory_image: str) -> list[str]:
    return [
        "ojuri.agents.loop",
        "--question",
        "What persistence is configured?",
        "--evidence-id",
        "mem_preflight_test",
        "--output",
        str(out),
        "--evidence-root",
        evidence_root,
        "--memory-image",
        memory_image,
        "--max-iterations",
        "1",
    ]


def _evidence_root(tmp_path: Path) -> str:
    ev = tmp_path / "evidence_root"
    (ev / "Users").mkdir(parents=True, exist_ok=True)  # canonical Windows marker
    return str(ev)


def _no_subprocess(*args, **kwargs):
    raise AssertionError("no subprocess should have been spawned")


GOOD_WINDOWS_INFO = (
    "Variable\tValue\n"
    "Kernel Base\t0xf80267a00000\n"
    "Major/Minor\t15.19041\n"
    "SystemTime\t2020-11-16 22:30:53\n"
)


# --------------------------------------------------------------------------- #
# Stage 1: size check
# --------------------------------------------------------------------------- #
def test_size_check_rejects_tiny_file(monkeypatch, tmp_path, capsys) -> None:
    # A 1 KB file passes parse_args() (it exists) but main() must reject it at
    # stage 1, exit 2, and never spawn a Claude subprocess.
    out = tmp_path / "out"
    argv = _argv(out, _evidence_root(tmp_path), _tiny_file(tmp_path))
    monkeypatch.setattr("asyncio.create_subprocess_exec", _no_subprocess)
    monkeypatch.setattr(
        "ojuri.mcp_server.primitives.list_evidence_artefacts._path_is_whitelisted",
        lambda v: True,
    )
    monkeypatch.setattr(sys, "argv", argv)

    code = asyncio.run(loop.main())

    assert code == loop.EXIT_INCONCLUSIVE
    assert "too small" in capsys.readouterr().err


def test_size_check_accepts_large_file(tmp_path) -> None:
    # A 200 MB (sparse) file clears stage 1: the helper returns None.
    assert loop._validate_memory_image_size(_large_sparse_file(tmp_path)) is None


def test_size_check_handles_unreadable(tmp_path) -> None:
    # A path .stat() cannot read (does not exist) yields a readable error,
    # not an exception.
    missing = str(tmp_path / "nope" / "ghost.raw")
    msg = loop._validate_memory_image_size(missing)
    assert msg is not None
    assert "cannot be read" in msg


# --------------------------------------------------------------------------- #
# Stage 2: Volatility probe
# --------------------------------------------------------------------------- #
def test_probe_skipped_with_env_var(monkeypatch, tmp_path) -> None:
    monkeypatch.setenv("OJURI_SKIP_MEMORY_PROBE", "1")
    monkeypatch.setattr(subprocess, "run", _no_subprocess)
    # which/run must never be consulted when the probe is skipped.
    assert loop._validate_memory_image_parseable(_large_sparse_file(tmp_path)) is None


def test_probe_succeeds_with_good_output(monkeypatch, tmp_path) -> None:
    monkeypatch.delenv("OJURI_SKIP_MEMORY_PROBE", raising=False)
    monkeypatch.setattr(loop.shutil, "which", lambda name: sys.executable)
    monkeypatch.setattr(
        subprocess, "run", lambda *a, **k: FakeProc(0, stdout=GOOD_WINDOWS_INFO)
    )
    assert loop._validate_memory_image_parseable(_large_sparse_file(tmp_path)) is None


def test_probe_fails_nonzero_exit(monkeypatch, tmp_path) -> None:
    monkeypatch.delenv("OJURI_SKIP_MEMORY_PROBE", raising=False)
    monkeypatch.setattr(loop.shutil, "which", lambda name: sys.executable)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *a, **k: FakeProc(1, stdout="", stderr="unsupported layout"),
    )
    msg = loop._validate_memory_image_parseable(_large_sparse_file(tmp_path))
    assert msg is not None
    assert "not parseable" in msg
    assert "exit code: 1" in msg


def test_probe_fails_missing_markers(monkeypatch, tmp_path) -> None:
    monkeypatch.delenv("OJURI_SKIP_MEMORY_PROBE", raising=False)
    monkeypatch.setattr(loop.shutil, "which", lambda name: sys.executable)
    # vol exits 0 but stdout lacks Major/Minor + SystemTime -> reject.
    monkeypatch.setattr(
        subprocess, "run", lambda *a, **k: FakeProc(0, stdout="Variable\tValue\n")
    )
    msg = loop._validate_memory_image_parseable(_large_sparse_file(tmp_path))
    assert msg is not None
    assert "Major/Minor" in msg and "SystemTime" in msg


def test_probe_timeout(monkeypatch, tmp_path) -> None:
    monkeypatch.delenv("OJURI_SKIP_MEMORY_PROBE", raising=False)
    monkeypatch.setattr(loop.shutil, "which", lambda name: sys.executable)

    def _raise_timeout(*a, **k):
        raise subprocess.TimeoutExpired(cmd="vol", timeout=loop.MEMORY_PROBE_TIMEOUT_SEC)

    monkeypatch.setattr(subprocess, "run", _raise_timeout)
    msg = loop._validate_memory_image_parseable(_large_sparse_file(tmp_path))
    assert msg is not None
    assert "timed out" in msg
    assert "OJURI_SKIP_MEMORY_PROBE" in msg


def test_probe_missing_vol_binary(monkeypatch, tmp_path) -> None:
    monkeypatch.delenv("OJURI_SKIP_MEMORY_PROBE", raising=False)
    # which finds no vol on PATH; the hardcoded fallback path also does not
    # exist -> the helper reports a clear "not installed" error and never runs.
    monkeypatch.setattr(loop.shutil, "which", lambda name: "/nonexistent/vol")
    monkeypatch.setattr(subprocess, "run", _no_subprocess)
    msg = loop._validate_memory_image_parseable(_large_sparse_file(tmp_path))
    assert msg is not None
    assert "Volatility 3" in msg
    assert "not" in msg and "PATH" in msg


if __name__ == "__main__":
    import pytest

    sys.exit(pytest.main([__file__, "-v"]))
