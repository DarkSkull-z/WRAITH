"""Multi-stage verification and confidence scoring.

This module is the anti-false-positive heart of WRAITH. Raw detections from
the matcher engine are *candidates*, not confirmed findings. Each candidate
passes through up to three stages:

  Stage 1 — initial detection (already done by the C matcher).
  Stage 2 — contextual re-test: re-fetch the URL and confirm the signal
            persists under controlled conditions.
  Stage 3 — oracle confirmation: an independent verification specific to the
            vulnerability class (timing oracle for time-based, error oracle
            for error-based, reflection check for XSS, etc.).

The output is a confidence score 0-100 and a severity label. Only candidates
that survive to stage 3 reach HIGH confidence; unverified candidates are still
reported but labelled UNVERIFIED so the operator can triage them.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Any

import httpx

from ..models import Finding, MatchRecord, Severity, score_label


# Baseline scores per stage reached.
SCORE_STAGE1 = 25   # raw matcher hit
SCORE_STAGE2 = 55   # confirmed on re-fetch
SCORE_STAGE3 = 90   # oracle-confirmed

# Bonus / penalty knobs
BONUS_SPECIFIC_WORD = 5
BONUS_LOW_FP_TEMPLATE = 5
PENALTY_WILDCARD_BODY = -15


@dataclass
class VerificationContext:
    """Context passed to stage-3 oracle verifiers."""

    url: str
    record: MatchRecord
    timeout: float = 10.0
    collaborator: str | None = None


def score_record(record: MatchRecord, stage: int, *, bonus: int = 0) -> int:
    """Compute a 0-100 confidence score for a record at a given stage."""
    base = {1: SCORE_STAGE1, 2: SCORE_STAGE2, 3: SCORE_STAGE3}.get(stage, SCORE_STAGE1)
    score = base + bonus
    # severity-weighted floor: a CRITICAL template that only reached stage 1
    # still gets a small bump so it isn't lost in the noise.
    sev = _coerce_severity(record.severity)
    if sev in {Severity.HIGH, Severity.CRITICAL} and stage == 1:
        score += 5
    return max(0, min(100, score))


def _coerce_severity(s: Any) -> Severity:
    if isinstance(s, Severity):
        return s
    try:
        return Severity(str(s))
    except ValueError:
        return Severity.INFO


# ------------------------------------------------------------------
# Stage 2: contextual re-fetch
# ------------------------------------------------------------------


def stage2_refetch(ctx: VerificationContext, client: httpx.Client) -> tuple[bool, dict[str, Any]]:
    """Re-fetch the URL and confirm the template's signal still appears.

    Returns (confirmed, evidence). We don't re-run the matcher (that would
    require shelling out again); instead we apply a lightweight signal check:
    the same status code, and the extracted string (if any) still present in
    the body. This catches transient false positives (rate-limit pages, random
    redirects) without a full re-match.
    """
    try:
        resp = client.get(ctx.url, timeout=ctx.timeout, follow_redirects=False)
    except httpx.HTTPError as e:
        return False, {"error": f"refetch failed: {e}"}

    evidence: dict[str, Any] = {
        "refetch_status": resp.status_code,
        "refetch_length": len(resp.content),
    }
    confirmed = True
    if ctx.record.status and resp.status_code != ctx.record.status:
        # status changed → suspicious, but not necessarily wrong (rate limiting).
        confirmed = False
        evidence["status_mismatch"] = f"{ctx.record.status} -> {resp.status_code}"
    if ctx.record.extracted:
        body = resp.text.lower()
        if ctx.record.extracted.lower() not in body:
            confirmed = False
            evidence["extracted_missing"] = ctx.record.extracted
    return confirmed, evidence


# ------------------------------------------------------------------
# Stage 3: oracle confirmation (per-class)
# ------------------------------------------------------------------

# Oracle verifiers keyed by the template id prefix. Each returns
# (confirmed, evidence, bonus).
OracleFn = callable  # type: ignore[type-alias]


def stage3_oracle(ctx: VerificationContext, client: httpx.Client) -> tuple[bool, dict[str, Any], int]:
    """Run the class-specific oracle for a candidate, if one is registered.

    Returns (confirmed, evidence, bonus_score). When no oracle matches, the
    candidate is left at stage-2 confidence (not penalized — we simply can't
    elevate it to HIGH without independent confirmation).
    """
    tid = ctx.record.template_id.lower()
    for prefix, fn in _ORACLES.items():
        if tid.startswith(prefix):
            return fn(ctx, client)
    return False, {"oracle": "none registered"}, 0


# --- concrete oracles ------------------------------------------------

# Time-based SQLi: send a payload that sleeps, measure delta vs baseline.
_SQLI_TIME_PAYLOAD = "' AND SLEEP(5)-- -"
_SQLI_TIME_THRESHOLD = 4.0  # seconds


def _oracle_sqli_time(ctx: VerificationContext, client: httpx.Client) -> tuple[bool, dict[str, Any], int]:
    base = _measure_url(ctx, client, ctx.url)
    if base is None:
        return False, {"error": "baseline request failed"}, 0
    test_url = _inject_query(ctx.url, "id", _SQLI_TIME_PAYLOAD)
    probed = _measure_url(ctx, client, test_url)
    if probed is None:
        return False, {"error": "probe request failed"}, 0
    delta = probed - base
    evidence = {"baseline_secs": round(base, 3), "probe_secs": round(probed, 3), "delta_secs": round(delta, 3)}
    if delta >= _SQLI_TIME_THRESHOLD:
        return True, evidence, BONUS_SPECIFIC_WORD
    return False, evidence, 0


# Reflected XSS: inject a canary marker and check it appears verbatim.
_XSS_CANARY = "wraithxsscanary9421"


def _oracle_xss_reflected(ctx: VerificationContext, client: httpx.Client) -> tuple[bool, dict[str, Any], int]:
    test_url = _inject_query(ctx.url, "q", _XSS_CANARY)
    try:
        resp = client.get(test_url, timeout=ctx.timeout, follow_redirects=True)
    except httpx.HTTPError as e:
        return False, {"error": str(e)}, 0
    reflected = _XSS_CANARY in resp.text
    evidence = {"canary": _XSS_CANARY, "reflected": reflected, "status": resp.status_code}
    if reflected:
        # context-aware check: is it inside an HTML body, attribute, or JS?
        context = _xss_context(resp.text, _XSS_CANARY)
        evidence["context"] = context
        return True, evidence, BONUS_SPECIFIC_WORD if context != "unknown" else 0
    return False, evidence, 0


def _xss_context(body: str, canary: str) -> str:
    idx = body.find(canary)
    if idx < 0:
        return "unknown"
    before = body[max(0, idx - 30) : idx]
    if '"' in before or "'" in before:
        # crude: nearest quote char before
        last_quote = max(before.rfind('"'), before.rfind("'"))
        if last_quote >= 0:
            return "attribute"
    if "<script" in body[max(0, idx - 100) : idx + len(canary) + 100].lower():
        return "js"
    return "html"


# Exposed source files: confirm the body parses as the expected format.
def _oracle_source_exposed(ctx: VerificationContext, client: httpx.Client) -> tuple[bool, dict[str, Any], int]:
    try:
        resp = client.get(ctx.url, timeout=ctx.timeout, follow_redirects=False)
    except httpx.HTTPError as e:
        return False, {"error": str(e)}, 0
    body = resp.text
    # .git/config starts with [core]; .env has KEY=VALUE; .git/HEAD has "ref: refs/"
    if ctx.url.endswith(".git/config") and body.lstrip().startswith("[core]"):
        return True, {"format": "git-config"}, BONUS_SPECIFIC_WORD
    if ctx.url.endswith(".git/HEAD") and ("ref:" in body or re.match(r"^[0-9a-f]{40}", body.strip())):
        return True, {"format": "git-head"}, BONUS_SPECIFIC_WORD
    if ctx.url.endswith(".env") and re.search(r"^[A-Z_]+=", body, re.MULTILINE):
        return True, {"format": "dotenv"}, BONUS_SPECIFIC_WORD
    if ctx.url.endswith(".aws/credentials") and "[default]" in body:
        return True, {"format": "aws-creds"}, BONUS_SPECIFIC_WORD
    return False, {"format": "unrecognized"}, 0


_ORACLES: dict[str, OracleFn] = {
    "sqli-time": _oracle_sqli_time,
    "xss-reflected": _oracle_xss_reflected,
    "git-exposed": _oracle_source_exposed,
    "env-exposed": _oracle_source_exposed,
    "aws-exposed": _oracle_source_exposed,
}


# ------------------------------------------------------------------
# helpers
# ------------------------------------------------------------------


def _measure_url(ctx: VerificationContext, client: httpx.Client, url: str) -> float | None:
    start = time.monotonic()
    try:
        client.get(url, timeout=ctx.timeout, follow_redirects=False)
    except httpx.HTTPError:
        return None
    return time.monotonic() - start


def _inject_query(url: str, key: str, value: str) -> str:
    sep = "&" if "?" in url else "?"
    return f"{url}{sep}{key}={value}"


# ------------------------------------------------------------------
# full pipeline
# ------------------------------------------------------------------


def verify_candidate(
    record: MatchRecord,
    *,
    client: httpx.Client,
    target: str,
    module: str,
    collaborator: str | None = None,
    do_stage2: bool = True,
    do_stage3: bool = True,
) -> Finding:
    """Run the full verification pipeline on one candidate record."""
    ctx = VerificationContext(url=record.matched_at, record=record, collaborator=collaborator)
    stage = 1
    evidence: dict[str, Any] = {"stage1": {"status": record.status, "extracted": record.extracted}}

    if do_stage2:
        ok2, ev2 = stage2_refetch(ctx, client)
        evidence["stage2"] = ev2
        if ok2:
            stage = 2

    bonus = 0
    if do_stage3 and stage >= 2:
        ok3, ev3, b3 = stage3_oracle(ctx, client)
        evidence["stage3"] = ev3
        if ok3:
            stage = 3
            bonus += b3

    score = score_record(record, stage, bonus=bonus)
    label = score_label(score)
    sev = _coerce_severity(record.severity)
    # If oracle failed to confirm, demote severity to UNVERIFIED but keep the
    # template's nominal severity in evidence for triage.
    if stage < 3 and sev in {Severity.HIGH, Severity.CRITICAL}:
        sev = Severity.UNVERIFIED

    return Finding(
        id=record.template_id,
        title=record.name,
        severity=sev,
        confidence=score,
        module=module,
        target=target,
        url=record.matched_at,
        evidence=evidence,
        description=f"Detected by template {record.template_id}; reached verification stage {stage} (label {label}).",
    )
