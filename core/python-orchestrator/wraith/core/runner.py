"""Subprocess execution utilities for the WRAITH engines.

Each engine (Go recon, Rust fuzz, C match) emits a single JSON document on
stdout and newline-delimited JSON progress events on stderr. These helpers
run the binaries, capture stdout, and stream stderr events to a callback so
the CLI/web UI can show live progress.

Failures are never raised as exceptions for missing binaries — the caller
gets an `EngineResult` with `ok=False` and an explanatory message, so a
partial toolchain still yields a partial report.
"""

from __future__ import annotations

import json
import os
import shlex
import subprocess
from dataclasses import dataclass, field
from typing import Any, Callable

# A progress callback receives one parsed event dict at a time.
ProgressCallback = Callable[[dict[str, Any]], None]


@dataclass
class EngineResult:
    """Outcome of running one engine binary."""

    ok: bool
    name: str
    json: dict[str, Any] | None = None
    stdout: str = ""
    stderr: str = ""
    returncode: int = 0
    error: str = ""

    def expect_json(self) -> dict[str, Any]:
        """Return the parsed JSON or raise RuntimeError."""
        if not self.ok or self.json is None:
            raise RuntimeError(f"{self.name} produced no JSON: {self.error or self.stderr[:200]}")
        return self.json


@dataclass
class CompletedProcess:
    returncode: int
    stdout: str
    stderr: str


def run_engine(
    binary: str,
    args: list[str],
    *,
    timeout: float | None = None,
    progress: ProgressCallback | None = None,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
) -> EngineResult:
    """Run an engine binary, streaming stderr events to `progress`.

    The function blocks until the process exits. stdout is captured in full
    (the engines emit one final JSON document); stderr is parsed line by line
    as NDJSON and each object is forwarded to `progress`.
    """
    if not binary or not os.path.exists(binary):
        return EngineResult(ok=False, name=os.path.basename(binary) or "engine", error=f"binary not found: {binary!r}")

    cmd = [binary, *args]
    full_env = {**os.environ, **(env or {})}
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=cwd,
            env=full_env,
            text=True,
            bufsize=1,
        )
    except OSError as e:
        return EngineResult(ok=False, name=os.path.basename(binary), error=f"failed to spawn: {e}")

    stderr_lines: list[str] = []
    assert proc.stderr is not None
    try:
        for line in proc.stderr:
            stderr_lines.append(line)
            stripped = line.strip()
            if not stripped:
                continue
            if progress:
                event = _try_parse_json(stripped)
                if event is not None:
                    progress(event)
                else:
                    progress({"type": "log", "message": stripped, "raw": True})
    finally:
        stdout, _ = proc.communicate(timeout=timeout)
    rc = proc.returncode
    stderr_text = "".join(stderr_lines)

    if rc != 0:
        return EngineResult(
            ok=False,
            name=os.path.basename(binary),
            stdout=stdout,
            stderr=stderr_text,
            returncode=rc,
            error=f"{binary} exited with code {rc}",
        )

    payload = _try_parse_json(stdout.strip())
    if payload is None:
        return EngineResult(
            ok=False,
            name=os.path.basename(binary),
            stdout=stdout,
            stderr=stderr_text,
            returncode=rc,
            error="stdout was not valid JSON",
        )
    return EngineResult(
        ok=True,
        name=os.path.basename(binary),
        json=payload,
        stdout=stdout,
        stderr=stderr_text,
        returncode=rc,
    )


def run_generic(
    cmd: list[str],
    *,
    timeout: float | None = None,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
) -> CompletedProcess:
    """Run an arbitrary command and return captured stdout/stderr/returncode."""
    full_env = {**os.environ, **(env or {})}
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=cwd,
            env=full_env,
            check=False,
        )
    except FileNotFoundError as e:
        return CompletedProcess(returncode=127, stdout="", stderr=str(e))
    return CompletedProcess(returncode=proc.returncode, stdout=proc.stdout, stderr=proc.stderr)


def _try_parse_json(text: str) -> dict[str, Any] | None:
    """Best-effort JSON object parse. Returns None on failure."""
    if not text:
        return None
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None
    return data if isinstance(data, dict) else None


def quote(cmd: list[str]) -> str:
    """Render a command list as a shell-quoted string (for logging)."""
    return " ".join(shlex.quote(c) for c in cmd)
