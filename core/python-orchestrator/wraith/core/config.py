"""Configuration and binary discovery for the WRAITH orchestrator.

The orchestrator shells out to three sibling binaries built from the Go, Rust
and C components. We locate them by:

  1. An explicit override via the `WRAITH_BIN_DIR` env var.
  2. The `bin/` directory at the repo root (next to `core/`).
  3. The system `PATH`.

The same logic applies to optional third-party integrations (nuclei, ffuf,
waybackurls): we probe `shutil.which` and gracefully degrade when they are
absent.
"""

from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, field
from pathlib import Path

# Binary names produced by the other components.
RECON_BIN = "wraith-recon"
FUZZ_BIN = "wraith-fuzz"
MATCH_BIN = "wraith-match"


def repo_root() -> Path:
    """Return the repository root, computed from this file's location.

    The orchestrator package lives at
    ``core/python-orchestrator/wraith/core/config.py``, so the repo root is
    three parents up.
    """
    return Path(__file__).resolve().parents[4]


def bin_dir() -> Path:
    """Return the directory where the built binaries are expected."""
    env = os.environ.get("WRAITH_BIN_DIR")
    if env:
        return Path(env).expanduser().resolve()
    return repo_root() / "bin"


def templates_dir() -> Path:
    """Return the default templates directory."""
    return repo_root() / "templates"


def wordlists_dir() -> Path:
    """Return the default wordlists directory."""
    return repo_root() / "wordlists"


@dataclass
class Binaries:
    """Resolved paths to the engine binaries (None if not found)."""

    recon: str | None = None
    fuzz: str | None = None
    match: str | None = None
    nuclei: str | None = None
    ffuf: str | None = None
    waybackurls: str | None = None

    def missing_required(self) -> list[str]:
        """Return the names of required binaries that are not available."""
        missing = []
        if not self.recon:
            missing.append(RECON_BIN)
        if not self.fuzz:
            missing.append(FUZZ_BIN)
        if not self.match:
            missing.append(MATCH_BIN)
        return missing

    def available_integrations(self) -> list[str]:
        """Return the names of optional integrations that ARE available."""
        avail = []
        if self.nuclei:
            avail.append("nuclei")
        if self.ffuf:
            avail.append("ffuf")
        if self.waybackurls:
            avail.append("waybackurls")
        return avail


def resolve_bin(name: str, *, search_bin_dir: bool = True) -> str | None:
    """Resolve a binary by checking the bin dir first, then PATH."""
    if search_bin_dir:
        candidate = bin_dir() / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return shutil.which(name)


def discover() -> Binaries:
    """Discover all engine binaries and optional integrations."""
    return Binaries(
        recon=resolve_bin(RECON_BIN),
        fuzz=resolve_bin(FUZZ_BIN),
        match=resolve_bin(MATCH_BIN),
        nuclei=resolve_bin("nuclei", search_bin_dir=False),
        ffuf=resolve_bin("ffuf", search_bin_dir=False),
        waybackurls=resolve_bin("waybackurls", search_bin_dir=False),
    )


@dataclass
class ScanConfig:
    """User-facing configuration for a single scan."""

    target: str
    modules: list[str] = field(default_factory=list)
    confirm_target: bool = False
    allow_private: bool = False
    threshold: str = "LOW"  # minimum confidence label to keep
    workers: int = 32
    timeout: float = 15.0
    rate: int = 0
    wordlist_dirs: Path | None = None
    wordlist_params: Path | None = None
    wordlist_subdomains: Path | None = None
    templates: Path | None = None
    output: Path | None = None
    output_format: str = "markdown"  # markdown | json | html
    collaborator: str | None = None  # for SSRF callbacks
    use_nuclei: bool = False
    use_ffuf: bool = False
    verbose: bool = False

    def normalized_threshold(self) -> int:
        """Return the minimum numeric confidence score for the threshold label."""
        order = {"UNVERIFIED": 0, "LOW": 30, "MEDIUM": 60, "HIGH": 85}
        return order.get(self.threshold.upper(), 0)


def is_private_target(target: str) -> bool:
    """Heuristic: refuse obvious private/loopback targets unless overridden.

    The engines also enforce this; the orchestrator repeats the check so a
    typo never reaches the network layer.
    """
    # Strip scheme and path. Use rpartition to avoid clobbering IPv6 colons.
    host = target
    if "://" in host:
        host = host.split("://", 1)[1]
    host = host.split("/", 1)[0]
    # strip a port suffix, but only for IPv4 / hostnames (not bare IPv6)
    if host.count(":") == 1:
        host = host.split(":", 1)[0]
    host = host.lower()
    if host in {"localhost", "ip6-localhost"}:
        return True
    if host in {"127.0.0.1", "::1", "0.0.0.0"}:
        return True
    parts = host.split(".")
    if len(parts) == 4 and all(p.isdigit() for p in parts):
        o1, o2 = int(parts[0]), int(parts[1])
        if o1 == 10:
            return True
        if o1 == 172 and 16 <= o2 <= 31:
            return True
        if o1 == 192 and o2 == 168:
            return True
        if o1 == 127:
            return True
    return False
