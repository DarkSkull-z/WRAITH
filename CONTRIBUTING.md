# 🤝 Contributing to WRAITH

Thanks for your interest in making WRAITH better! This project is a
multi-language codebase (Go, Rust, C, Python) so contributing has a few extra
considerations. Please read this document before opening a PR.

## ✅ Code of conduct

Be excellent to each other. Harassment, personal attacks or gatekeeping of any
kind will not be tolerated. Security research is a broad church — newcomers,
students and self-taught hackers are all welcome.

## 🧭 Ground rules

- **Authorized scope only.** Any PR that adds payloads, modules or
  documentation clearly intended to facilitate **unauthorized** access will be
  rejected. Detection > exploitation. See [`SECURITY.md`](./SECURITY.md).
- **Detection-first.** WRAITH is a **detection and verification** tool. New
  detection templates are welcome. Generic exploit modules (auto-RCE, auto-shell)
  are out of scope for v1.
- **No false positives by default.** New detections must pass the multi-stage
  verification pipeline. A template that fires on benign responses will not be
  merged — bias toward recall is fine for `LOW/UNVERIFIED`, but `HIGH` must be
  oracle-confirmed.
- **Keep the language boundary clean.** Each component talks JSON over stdout
  or files. Do not introduce tight coupling between Go/Rust/C/Python beyond the
  documented contract (see `docs/ARCHITECTURE.md`).

## 🛠️ Development setup

### Prerequisites

| Tool | Min version | Used by |
|------|-------------|---------|
| Go   | 1.21        | `core/go-recon` |
| Rust | 1.74        | `core/rust-fuzzer` (edition 2021) |
| GCC / Clang | 9   | `core/c-matcher` (C99) |
| PCRE2 | any        | `core/c-matcher` regex engine |
| Python | 3.10      | orchestrator + web UI |
| Make  | any         | convenience targets |

### One-shot setup

```bash
git clone https://github.com/<your-fork>/wraith.git
cd wraith
./scripts/install.sh      # detects toolchain, builds all components, sets up venv
source .venv/bin/activate # or use the shims in ./bin
```

### Per-component build

```bash
# Go recon
cd core/go-recon && go build -o ../../bin/wraith-recon ./cmd/wraith-recon

# Rust fuzzer
cd core/rust-fuzzer && cargo build --release
cp target/release/wraith-fuzz ../../bin/

# C matcher
cd core/c-matcher && make
cp wraith-match ../../bin/ && cp libwraithmatch.so ../../bin/

# Python orchestrator
cd core/python-orchestrator && pip install -e ".[dev]"
```

## 🧪 Testing

Each component has its own tests. Run them all with:

```bash
make test
```

Individually:

```bash
make test-go      # go test ./...
make test-rust    # cargo test
make test-c       # make -C core/c-matcher test
make test-py      # pytest -q
```

**All PRs must pass CI** for all four languages. The GitHub Actions workflow
(`.github/workflows/ci.yml`) builds and tests every component on push/PR.

## 📦 What to contribute

### Always welcome ✨

- **New detection templates** under `templates/` (Nuclei-compatible YAML format).
  Include at least one true-positive example and one false-positive
  counter-example in the template's test corpus.
- **Performance / correctness** improvements to any of the four components.
- **Documentation** fixes (typos, clearer explanations, more examples).
- **Wordlist** refinements — smaller, higher-signal lists beat huge ones.
- **Integrations** with established tools (Nuclei, ffuf, waybackurls, katana,
  httpx) as opt-in adapters in the Python orchestrator.

### Needs discussion first 💬

- **New intrusive modules** (anything that sends more than a handful of
  requests per endpoint). Open an issue to discuss scope and safety first.
- **Breaking changes** to the JSON contract between components.
- **New languages** — four is already a lot, we need a strong reason to add a
  fifth.

### Out of scope for v1 🚫

- Auto-exploitation / auto-shell modules.
- Evasion features designed to bypass WAF/IDS on targets the operator does not
  own.
- Cryptominer scanners, OSINT on individuals, doxxing utilities.

## 📝 Pull request workflow

1. **Open an issue first** for anything beyond a small fix or new template.
   This avoids wasted work if the change doesn't fit the project direction.
2. Fork → feature branch (`feat/...`, `fix/...`, `docs/...`, `tpl/...`).
3. Keep PRs **focused** — one logical change per PR.
4. Add or update tests. CI is the source of truth; "works on my machine" is not
   a substitute.
5. Update the relevant doc (`docs/USAGE.md`, template README, etc.).
6. Write a clear PR description: **what**, **why**, **how to test**, **screenshots
   / sample output**.
7. Make sure `make test` and `make lint` pass locally.

### Commit messages

Follow [Conventional Commits](https://www.conventionalcommits.org/):

```
feat(go-recon): add AXFR zone-transfer probe
fix(rust-fuzzer): correct wildcard-response auto-calibration
tpl(sqli): add time-based MySQL oracle template
docs(architecture): document scoring pipeline
```

## 🐛 Reporting bugs

Open a GitHub issue with:

- WRAITH version (`wraith --version`) and how you installed it.
- OS and the versions of Go / Rust / GCC / Python you used.
- The exact command you ran and the **full** output (redact secrets).
- The expected vs. actual behaviour.
- A minimal reproducer. If it involves a target you don't own, describe the
  setup with a local lab (e.g. DVWA, Juice Shop) instead.

## 📜 Licensing

By contributing you agree that your contributions will be licensed under the
[MIT License](./LICENSE). If your contribution includes third-party code, it
must be compatible with MIT and properly attributed.

## 🙏 Attribution

This project stands on the shoulders of giants — the maintainers and
communities behind Nuclei, ffuf, httpx, dnsx, waybackurls, Wappalyzer, and the
wider OSSTMM / OWASP testing guides. We try to credit specific inspirations in
each module's docstring / README.
