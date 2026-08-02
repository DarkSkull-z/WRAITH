"""WRAITH — phantom-grade web recon & vuln detection.

This package is the Python orchestrator. It coordinates the Go recon engine,
the Rust fuzzer, the C matcher, applies the multi-stage verification pipeline
and exposes a CLI and a FastAPI dashboard.
"""

__version__ = "0.1.0"
__all__ = ["__version__"]
