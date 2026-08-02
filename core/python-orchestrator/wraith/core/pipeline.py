"""The end-to-end scan pipeline.

Wires together: recon → fuzz → response collection → matcher → header audit →
multi-stage verification → filtered findings list. Emits progress events to an
optional callback so the CLI and web UI can show live updates.
"""

from __future__ import annotations

import datetime as dt
from typing import Any, Callable

import httpx

from ..models import (
    Finding,
    FuzzHit,
    MatchRecord,
    Module,
    RunReport,
    Severity,
)
from . import adapters, scoring
from .config import ScanConfig, discover, is_private_target
from .headers import audit_headers

ProgressCallback = Callable[[dict[str, Any]], None]


def run_scan(cfg: ScanConfig, *, progress: ProgressCallback | None = None) -> RunReport:
    """Execute a full scan according to `cfg` and return a RunReport."""
    started = dt.datetime.now(dt.UTC)
    bins = discover()
    findings: list[Finding] = []
    errors: list[str] = []

    def emit(phase: str, message: str, **extra: Any) -> None:
        if progress:
            progress({"type": "phase", "phase": phase, "message": message, **extra})

    # --- authorization guard ---
    if not cfg.confirm_target:
        errors.append("Scan not confirmed: pass --confirm-target to acknowledge authorization.")
        return RunReport(
            started_at=started,
            target=cfg.target,
            modules=cfg.modules,
            authorized=False,
            findings=[],
            errors=errors,
        )
    if is_private_target(cfg.target) and not cfg.allow_private:
        errors.append(
            f"Refusing to scan private target {cfg.target!r} without --allow-private."
        )
        return RunReport(
            started_at=started,
            target=cfg.target,
            modules=cfg.modules,
            authorized=False,
            findings=[],
            errors=errors,
        )

    missing = bins.missing_required()
    if missing:
        errors.append(f"Required binaries not found: {', '.join(missing)}. Run scripts/build-all.sh.")

    modules = set(cfg.modules) or {m.value for m in Module}
    threshold = cfg.normalized_threshold()

    # --- RECON ---
    recon = None
    if Module.SUBDOMAINS.value in modules or Module.DNS.value in modules or Module.PORTS.value in modules or Module.FINGERPRINT.value in modules:
        if bins.recon:
            emit("recon", "running wraith-recon")
            recon = adapters.run_recon(cfg, bins.recon, progress=_wrap(progress, "recon"))
            errors.extend(recon.errors)
            emit("recon", f"done: {len(recon.subdomains)} subdomains, {len(recon.open_ports)} ports")

    # --- FUZZ (dir/param) → collect responses for the matcher ---
    fuzz_reports: dict[str, Any] = {}
    responses: list[dict[str, Any]] = []
    if Module.DIRS.value in modules and bins.fuzz:
        emit("fuzz", "running wraith-fuzz (dirs)")
        fr = adapters.run_fuzz(cfg, bins.fuzz, "dir", progress=_wrap(progress, "fuzz"))
        fuzz_reports["dir"] = fr
        errors.extend(fr.errors)
        responses.extend(_hits_to_responses(fr.hits))
        emit("fuzz", f"done: {fr.stats.hits} dir hits")
    if Module.PARAMS.value in modules and bins.fuzz:
        emit("fuzz", "running wraith-fuzz (params)")
        fr = adapters.run_fuzz(cfg, bins.fuzz, "param", progress=_wrap(progress, "fuzz"))
        fuzz_reports["param"] = fr
        errors.extend(fr.errors)
        responses.extend(_hits_to_responses(fr.hits))

    # add the recon fingerprint target as a response too
    if recon and recon.fingerprint.url:
        responses.append(
            {
                "url": recon.fingerprint.url,
                "status_code": recon.fingerprint.status_code,
                "body": recon.fingerprint.title,  # minimal body for tech detection
            }
        )

    # --- MATCHER (vuln detection) ---
    matcher_report = None
    if Module.VULNS.value in modules and bins.match and responses:
        emit("match", f"running wraith-match over {len(responses)} responses")
        matcher_report = adapters.run_matcher(cfg, bins.match, responses, progress=_wrap(progress, "match"))
        errors.extend(matcher_report.errors)
        emit("match", f"done: {len(matcher_report.matches)} raw matches")

    # --- HEADER AUDIT ---
    if Module.HEADERS.value in modules:
        emit("headers", "auditing security headers")
        scheme = "https"
        url = cfg.target if cfg.target.startswith("http") else f"https://{cfg.target}/"
        try:
            with httpx.Client(http2=False, follow_redirects=True) as client:
                findings.extend(audit_headers(url, client, target=cfg.target))
        except Exception as e:  # noqa: BLE001
            errors.append(f"headers audit: {e}")
        emit("headers", f"done: {len(findings)} header findings")

    # --- MULTI-STAGE VERIFICATION ---
    if matcher_report and matcher_report.matches:
        emit("verify", f"verifying {len(matcher_report.matches)} candidates")
        with httpx.Client(http2=False, follow_redirects=False, verify=True) as client:
            for rec in matcher_report.matches:
                try:
                    f = scoring.verify_candidate(
                        rec,
                        client=client,
                        target=cfg.target,
                        module="vulns",
                        collaborator=cfg.collaborator,
                        do_stage2=not cfg.threshold == "UNVERIFIED",
                        do_stage3=True,
                    )
                    findings.append(f)
                except Exception as e:  # noqa: BLE001
                    errors.append(f"verify {rec.template_id}: {e}")
        emit("verify", f"done: {len(findings)} findings post-verification")

    # --- threshold filter ---
    kept = [f for f in findings if f.confidence >= threshold]
    dropped = len(findings) - len(kept)
    if dropped:
        emit("filter", f"dropped {dropped} findings below {cfg.threshold} threshold")

    kept.sort(key=lambda f: (-f.confidence, f.severity.value, f.url))

    finished = dt.datetime.now(dt.UTC)
    return RunReport(
        started_at=started,
        finished_at=finished,
        target=cfg.target,
        authorized=True,
        modules=sorted(modules),
        findings=kept,
        recon=recon,
        fuzz=fuzz_reports,
        matcher=matcher_report,
        stats={
            "total_findings": len(kept),
            "by_severity": _by_severity(kept),
            "by_confidence": _by_confidence(kept),
        },
        errors=errors,
    )


def _hits_to_responses(hits: list[FuzzHit]) -> list[dict[str, Any]]:
    """Convert fuzz hits into matcher response objects.

    The fuzzer reports a hit when a response survives filtering, but it does
    not keep the body. To run the matcher we need bodies, so we re-fetch each
    hit URL with a short timeout. Failures are silently skipped (the matcher
    simply won't see them).
    """
    out: list[dict[str, Any]] = []
    try:
        with httpx.Client(timeout=8.0, follow_redirects=True) as client:
            for hit in hits:
                if hit.likely_wildcard:
                    continue
                try:
                    resp = client.get(hit.url)
                    out.append(
                        {
                            "url": hit.url,
                            "status_code": resp.status_code,
                            "body": resp.text,
                        }
                    )
                except httpx.HTTPError:
                    continue
    except Exception:  # noqa: BLE001
        pass
    return out


def _wrap(progress: ProgressCallback | None, phase: str) -> ProgressCallback | None:
    """Wrap a progress callback so engine events get tagged with a phase."""
    if progress is None:
        return None

    def wrapped(event: dict[str, Any]) -> None:
        progress({**event, "phase": event.get("phase", phase)})

    return wrapped


def _by_severity(findings: list[Finding]) -> dict[str, int]:
    out: dict[str, int] = {}
    for f in findings:
        out[f.severity.value] = out.get(f.severity.value, 0) + 1
    return out


def _by_confidence(findings: list[Finding]) -> dict[str, int]:
    out: dict[str, int] = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNVERIFIED": 0}
    for f in findings:
        out[f.label] = out.get(f.label, 0) + 1
    return out
