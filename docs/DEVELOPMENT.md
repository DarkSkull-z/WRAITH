# WRAITH — Development

How to build, test, lint and extend each WRAITH component.

## Prerequisites

| Tool | Min version | Component |
|------|-------------|-----------|
| Go   | 1.21        | `core/go-recon` |
| Rust | 1.74 (edition 2021) | `core/rust-fuzzer` |
| GCC / Clang | 9 | `core/c-matcher` (C99, links libc only) |
| Python | 3.10 | orchestrator + web UI |
| Make | any | convenience targets |

Optional: `nuclei`, `ffuf`, `waybackurls` for the integration adapters.

## Per-component build

### Go recon

```bash
cd core/go-recon
go build -o ../../bin/wraith-recon ./cmd/wraith-recon
go test ./... -v
go vet ./...
```

The recon engine uses **only the Go standard library** (no external modules),
so there is no `go.sum` / dependency download step.

### Rust fuzzer

```bash
cd core/rust-fuzzer
cargo build --release
cargo test --release
cargo clippy -- -D warnings
```

The release profile in `Cargo.toml` enables LTO and strips the binary.

### C matcher

```bash
cd core/c-matcher
make all      # builds wraith-match + libwraithmatch.so
make test     # builds and runs the unit test binary
```

The matcher has **no external library dependency** — it uses POSIX ERE via
`<regex.h>` and libc only.

### Python orchestrator

```bash
cd core/python-orchestrator
pip install -e ".[dev]"
pytest -q
ruff check wraith tests
```

## All-in-one

From the repo root:

```bash
make test          # runs every component's tests
make build         # builds every component into bin/
make lint          # runs ruff + go vet + clippy where applicable
```

(The top-level `Makefile` is a thin dispatcher; see below.)

## Top-level Makefile

```make
.PHONY: build test lint clean

build:
	./scripts/build-all.sh

test:
	cd core/go-recon && go test ./...
	cd core/rust-fuzzer && cargo test
	cd core/c-matcher && make test
	cd core/python-orchestrator && pytest -q

lint:
	cd core/go-recon && go vet ./...
	cd core/rust-fuzzer && cargo clippy -- -D warnings
	cd core/python-orchestrator && ruff check wraith tests

clean:
	rm -rf bin/ .venv
	cd core/rust-fuzzer && cargo clean
	cd core/c-matcher && make clean
```

## Adding a detection template

1. Pick a category directory under `templates/` (`exposures/`, `misconfig/`,
   `technologies/`, `takeovers/`, `cves/`), or create a new one — the loader
   is recursive.
2. Write a YAML file following the simplified Nuclei format:

   ```yaml
   id: my-detection
   info:
     name: Human readable name
     severity: high
     description: One line.
   matchers:
     - type: status
       status: 200
     - type: word
       words: [unique-marker]
   ```

3. (Optional) Register a stage-3 oracle in `wraith/core/scoring.py` under
   `_ORACLES`, keyed by the template id prefix, to get HIGH-confidence
   confirmation.
4. Add a true-positive and a false-positive example in the template's header
   comment so reviewers can validate it.

## Adding a verification oracle

Oracles live in `wraith/core/scoring.py`. Each oracle is a function with the
signature `(VerificationContext, httpx.Client) -> (confirmed, evidence, bonus)`.

```python
def _oracle_my_class(ctx, client):
    # baseline + probe + compare
    ...
    return True, {"delta": 5.2}, BONUS_SPECIFIC_WORD

_ORACLES["myclass-"] = _oracle_my_class
```

Register under the template id **prefix** so all templates starting with that
prefix use the same oracle.

## Debugging the JSON contract

Each engine can be invoked directly to inspect its raw output:

```bash
bin/wraith-recon -t example.com --all=false --dns
bin/wraith-fuzz -t https://example.com -w wordlists/dirs.txt --mode dir
bin/wraith-match --templates templates --responses resp.json
```

`-v` / `--verbose` enables richer progress events on stderr for the Go and
Rust engines.

## Release checklist

- [ ] Bump `__version__` in `wraith/__init__.py` and `version` in `Cargo.toml`.
- [ ] Update the version strings in `README.md` badges.
- [ ] Run `make test` and `make lint` cleanly.
- [ ] Update `CHANGELOG.md` (if present).
- [ ] Tag the release: `git tag v0.X.Y && git push --tags`.

## Code style

- **Go**: `gofmt` + `go vet`; package comments on every package.
- **Rust**: `cargo fmt` + `cargo clippy -- -D warnings`.
- **C**: 4-space indent, K&R braces, `static` for file-local functions,
  header guards in `UPPER_CASE_H`.
- **Python**: `ruff` (line length 110), type hints on public functions,
  docstrings on modules and public classes/functions.
