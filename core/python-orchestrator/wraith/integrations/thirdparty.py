"""Adapters for optional third-party CLI tools.

These are intentionally thin: they shell out to the tool, parse its output into
WRAITH models, and let the main pipeline decide what to do with the results.
None are required; absent binaries degrade gracefully.
"""

from __future__ import annotations

import json
import re
from typing import Any

from ..core import runner
from ..models import Finding, Severity


def _run_jsonl(cmd: list[str]) -> list[dict[str, Any]]:
    """Run a command and parse newline-delimited JSON from stdout."""
    proc = runner.run_generic(cmd, timeout=600)
    if proc.returncode != 0:
        return []
    out: list[dict[str, Any]] = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict):
            out.append(obj)
    return out


# ------------------------------------------------------------------
# nuclei
# ------------------------------------------------------------------


def run_nuclei(target: str, binary: str, *, templates: str | None = None) -> list[Finding]:
    """Run nuclei against `target` and convert findings.

    nuclei emits JSONL; we map the fields we care about onto WRAITH Findings.
    Since nuclei has its own templates and severity model, we keep confidence
    at stage-2 (55) — these are detections from a reputable scanner but not
    independently re-verified by WRAITH's pipeline.
    """
    cmd = [binary, "-u", target, "-jsonl", "-silent"]
    if templates:
        cmd.extend(["-t", templates])
    objs = _run_jsonl(cmd)
    findings: list[Finding] = []
    for o in objs:
        info = o.get("info", {})
        sev = _coerce(info.get("severity", "info"))
        findings.append(
            Finding(
                id=f"nuclei-{o.get('template-id', 'unknown')}",
                title=info.get("name", o.get("template-id", "nuclei finding")),
                severity=sev,
                confidence=55,
                module="nuclei",
                target=target,
                url=o.get("matched-at", o.get("host", target)),
                evidence={
                    "template": o.get("template-id"),
                    "matcher_name": o.get("matcher-name"),
                    "type": o.get("type"),
                },
                references=info.get("reference", []),
                cwe=info.get("classification", {}).get("cwe-id", ""),
                description=info.get("description", ""),
            )
        )
    return findings


# ------------------------------------------------------------------
# ffuf
# ------------------------------------------------------------------


def run_ffuf(
    target: str,
    binary: str,
    *,
    wordlist: str,
    mode: str = "dir",
    rate: int = 0,
) -> list[dict[str, Any]]:
    """Run ffuf and return raw result objects (already JSON).

    ffuf's -json output is one object per result; we return them as-is and let
    the caller decide. This keeps the adapter dumb and the policy in the
    orchestrator.
    """
    cmd = [binary, "-u", f"{target}/FUZZ" if mode == "dir" else target, "-w", wordlist, "-json"]
    if rate:
        cmd.extend(["-rate", str(rate)])
    return _run_jsonl(cmd)


# ------------------------------------------------------------------
# waybackurls
# ------------------------------------------------------------------


_URL_RE = re.compile(r"^https?://", re.IGNORECASE)


def run_waybackurls(target: str, binary: str) -> list[str]:
    """Run waybackurls and return the list of historical URLs."""
    proc = runner.run_generic([binary, target], timeout=120)
    if proc.returncode != 0:
        return []
    urls: list[str] = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if _URL_RE.match(line):
            urls.append(line)
    return urls


def _coerce(s: Any) -> Severity:
    try:
        return Severity(str(s).lower())
    except (ValueError, AttributeError):
        return Severity.INFO
