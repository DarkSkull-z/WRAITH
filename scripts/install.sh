#!/usr/bin/env bash
# install.sh — one-shot setup for WRAITH on a fresh checkout.
#
# Detects the available toolchain, builds every component that can be built,
# sets up a Python virtualenv with the orchestrator, and prints next steps.
# Missing tools are reported but don't abort — you get a working subset.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

green()  { printf '\033[38;5;48m%s\033[0m\n' "$*"; }
yellow() { printf '\033[38;5;227m%s\033[0m\n' "$*"; }
red()    { printf '\033[38;5;203m%s\033[0m\n' "$*"; }

green "WRAITH installer — $ROOT"
echo

# --- toolchain detection ---
declare -A MISSING
check() {
    local tool="$1" label="$2"
    if command -v "$tool" >/dev/null 2>&1; then
        green "  ✓ $label ($(command -v "$tool"))"
    else
        yellow "  ✗ $label not found"
        MISSING[$tool]="$label"
    fi
}

green "Checking toolchain:"
check go       "Go (>=1.21)"
check cargo    "Rust / cargo (>=1.74)"
check cc       "C compiler (gcc/clang)"
check make     "make"
check python3  "Python (>=3.10)"
check git     "git"
echo

# --- option to install missing tools ---
if [ ${#MISSING[@]} -gt 0 ]; then
    yellow "Some tools are missing. WRAITH will build with whatever is available."
    yellow "Missing: ${MISSING[*]}"
    if [ "$(id -u)" -eq 0 ] || command -v apt-get >/dev/null 2>&1; then
        read -r -p "Attempt to install missing tools via apt-get? [y/N] " ans
        if [[ "$ans" =~ ^[Yy]$ ]]; then
            sudo apt-get update -qq
            sudo apt-get install -y golang-go rustc cargo build-essential python3 python3-venv python3-pip make git
            # re-check
            for tool in "${!MISSING[@]}"; do
                if command -v "$tool" >/dev/null 2>&1; then
                    green "  ✓ $tool now available"
                    unset "MISSING[$tool]"
                fi
            done
        fi
    fi
fi

# --- build components ---
green "Building components:"
bash "$ROOT/scripts/build-all.sh"
echo

# --- final check ---
if [ -x "$ROOT/.venv/bin/wraith" ]; then
    green "WRAITH is ready."
    echo
    echo "Next steps:"
    echo "  source $ROOT/.venv/bin/activate"
    echo "  wraith doctor"
    echo "  wraith scan example.com --confirm-target -o report.md"
    echo "  wraith web --port 8000   # launch the dashboard"
else
    red "The Python orchestrator could not be installed."
    yellow "Make sure python3 + venv + pip are available, then re-run this script."
fi
