"""Adapters that invoke the Go/Rust/C engines and parse their JSON output.

Each adapter builds the command-line arguments for one engine, runs it via
`wraith.core.runner`, and returns a typed Pydantic model. Adapters never raise
on engine-level errors — they return the model populated with whatever partial
data is available, and append diagnostics to the caller's error list.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..models import FuzzReport, MatcherReport, ReconReport
from . import runner
from .config import ScanConfig, templates_dir, wordlists_dir


def run_recon(cfg: ScanConfig, recon_bin: str, progress=None) -> ReconReport:
    """Invoke wraith-recon and return a parsed ReconReport."""
    args: list[str] = ["-t", cfg.target, "--no-progress"]
    modules = set(cfg.modules)
    if modules:
        args.append("--all=false")
        if "subdomains" in modules:
            args.append("--subdomains")
            if cfg.wordlist_subdomains:
                args.extend(["--brute-list", str(cfg.wordlist_subdomains)])
        if "dns" in modules:
            args.append("--dns")
        if "axfr" in modules:
            args.append("--axfr")
        if "ports" in modules:
            args.append("--ports")
        if "fingerprint" in modules:
            args.append("--fingerprint")
    args.extend(["--workers", str(cfg.workers), "--timeout", f"{cfg.timeout}s"])
    if cfg.allow_private:
        args.append("--allow-private")

    res = runner.run_engine(recon_bin, args, progress=progress)
    if not res.ok:
        return ReconReport(target=cfg.target, errors=[f"recon: {res.error}"])
    try:
        return ReconReport.model_validate(res.json)
    except Exception as e:  # noqa: BLE001
        return ReconReport(target=cfg.target, errors=[f"recon parse: {e}"])


def run_fuzz(cfg: ScanConfig, fuzz_bin: str, mode: str, progress=None) -> FuzzReport:
    """Invoke wraith-fuzz in the given mode (dir/param/vhost) and parse."""
    wordlist = _wordlist_for_mode(cfg, mode)
    if wordlist is None:
        return FuzzReport(target=cfg.target, mode=mode, errors=[f"no wordlist for mode {mode!r}"])

    target = cfg.target
    if mode in {"dir", "param"} and not target.startswith("http"):
        target = f"https://{target}"
    args = ["-t", target, "--mode", mode, "-w", str(wordlist)]
    args.extend(["--threads", str(cfg.workers), "--timeout", str(int(cfg.timeout))])
    if cfg.rate:
        args.extend(["--rate", str(cfg.rate)])
    if cfg.allow_private:
        args.append("--allow-private")
    args.append("--no-progress")

    res = runner.run_engine(fuzz_bin, args, progress=progress)
    if not res.ok:
        return FuzzReport(target=cfg.target, mode=mode, errors=[f"fuzz {mode}: {res.error}"])
    try:
        return FuzzReport.model_validate(res.json)
    except Exception as e:  # noqa: BLE001
        return FuzzReport(target=cfg.target, mode=mode, errors=[f"fuzz {mode} parse: {e}"])


def _wordlist_for_mode(cfg: ScanConfig, mode: str) -> Path | None:
    if mode == "dir":
        return cfg.wordlist_dirs or (wordlists_dir() / "dirs.txt")
    if mode == "param":
        return cfg.wordlist_params or (wordlists_dir() / "params.txt")
    if mode == "vhost":
        return cfg.wordlist_subdomains or (wordlists_dir() / "subdomains.txt")
    return None


def run_matcher(
    cfg: ScanConfig,
    match_bin: str,
    responses: list[dict[str, Any]],
    templates_path: Path | None = None,
    progress=None,
) -> MatcherReport:
    """Invoke wraith-match against a set of responses, return parsed report.

    Responses are written to a temp file as a JSON array, and the templates
    directory defaults to the repo's `templates/`.
    """
    import tempfile

    tdir = templates_path or cfg.templates or templates_dir()
    if not Path(tdir).is_dir():
        return MatcherReport(errors=[f"templates dir not found: {tdir}"])

    # write responses to a temp file (JSON array)
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
        json.dump(responses, tf)
        resp_path = tf.name

    args = ["--templates", str(tdir), "--responses", resp_path]
    res = runner.run_engine(match_bin, args, progress=progress)
    try:
        Path(resp_path).unlink(missing_ok=True)
    except OSError:
        pass
    if not res.ok:
        return MatcherReport(errors=[f"matcher: {res.error}"])
    try:
        return MatcherReport.model_validate(res.json)
    except Exception as e:  # noqa: BLE001
        return MatcherReport(errors=[f"matcher parse: {e}"])
