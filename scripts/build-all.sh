#!/usr/bin/env bash
# build-all.sh — build every WRAITH component and place binaries under bin/.
#
# Requirements (auto-detected, missing ones are skipped with a warning):
#   go >=1.21, cargo >=1.74, cc/gcc >=9, python3 >=3.10, make
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN_DIR="$ROOT/bin"
mkdir -p "$BIN_DIR"

green()  { printf '\033[38;5;48m%s\033[0m\n' "$*"; }
yellow() { printf '\033[38;5;227m%s\033[0m\n' "$*"; }
have()   { command -v "$1" >/dev/null 2>&1; }

green "WRAITH build-all — root: $ROOT"

# ---------------- Go recon ----------------
if have go; then
    green "[1/4] building wraith-recon (Go)…"
    (
        cd "$ROOT/core/go-recon"
        CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o "$BIN_DIR/wraith-recon" ./cmd/wraith-recon
    )
else
    yellow "[1/4] skipping Go recon: 'go' not installed"
fi

# ---------------- Rust fuzzer ----------------
if have cargo; then
    green "[2/4] building wraith-fuzz (Rust)…"
    (
        cd "$ROOT/core/rust-fuzzer"
        cargo build --release
        cp target/release/wraith-fuzz "$BIN_DIR/"
    )
else
    yellow "[2/4] skipping Rust fuzzer: 'cargo' not installed"
fi

# ---------------- C matcher ----------------
if have cc || have gcc; then
    green "[3/4] building wraith-match (C)…"
    (
        cd "$ROOT/core/c-matcher"
        make clean >/dev/null 2>&1 || true
        make all
        cp wraith-match "$BIN_DIR/"
        cp libwraithmatch.so "$BIN_DIR/" 2>/dev/null || true
    )
else
    yellow "[3/4] skipping C matcher: no compiler found"
fi

# ---------------- Python orchestrator ----------------
if have python3; then
    green "[4/4] setting up Python orchestrator…"
    PY="$ROOT/.venv/bin/python"
    if [ ! -x "$PY" ]; then
        green "  creating virtualenv at $ROOT/.venv"
        python3 -m venv "$ROOT/.venv"
        PY="$ROOT/.venv/bin/python"
        "$PY" -m pip install --quiet --upgrade pip
    fi
    "$PY" -m pip install --quiet -e "$ROOT/core/python-orchestrator[dev]"
    green "  orchestrator installed: $($PY -c 'import wraith; print(wraith.__version__)')"
else
    yellow "[4/4] skipping Python orchestrator: 'python3' not installed"
fi

# ---------------- summary ----------------
echo
green "Build complete. Binaries in $BIN_DIR:"
ls -la "$BIN_DIR" 2>/dev/null || true
echo
if [ -x "$ROOT/.venv/bin/wraith" ]; then
    green "Run the doctor to verify:"
    echo "  $ROOT/.venv/bin/wraith doctor"
fi
