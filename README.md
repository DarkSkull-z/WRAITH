<div align="center">

```
 _    __   __ ___ _      _
| |   \ \ / /| _ \ |    /_\  _ __  _ __
| |__  \ V / |  _/ |__ / _ \| ' \| '  \
|____|  \_/  |_| |____/_/ \_\_|_|_|_|_|_|
```

# **WRAITH**
### Phantom-grade web recon & vuln detection

[![License: MIT](https://img.shields.io/badge/License-MIT-00ff9c.svg?style=flat-square)](./LICENSE)
[![Go](https://img.shields.io/badge/Go-1.21+-00ADD8?style=flat-square&logo=go&logoColor=white)](https://go.dev)
[![Rust](https://img.shields.io/badge/Rust-1.74+-000000?style=flat-square&logo=rust&logoColor=white)](https://www.rust-lang.org)
[![C](https://img.shields.io/badge/C-99-A8B9CC?style=flat-square&logo=c&logoColor=white)](https://en.wikipedia.org/wiki/C99)
[![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org)
[![PRs Welcome](https://img.shields.io/badge/PRs-welcome-00ff9c.svg?style=flat-square)](./CONTRIBUTING.md)
[![Authorized Use Only](https://img.shields.io/badge/USE-Authorized%20Only-ff3b3b?style=flat-square)](./SECURITY.md)

</div>

> **WRAITH** is a multi-language web-pentest framework built for **authorized**
> security testing. It combines a Go recon engine, a Rust async fuzzer, a C
> template-matching engine and a Python orchestrator with a minimal FastAPI
> dashboard — designed to **maximize detection quality** with a multi-stage
> verification pipeline that keeps false positives low.

---

## ⚠️ Authorized use only

Before pointing WRAITH at any target you **must** have explicit, written
authorization from the asset owner, or the target must fall within a scope you
are legally permitted to test (signed pentest SOW, bug-bounty program in scope,
CTF platform, your own lab). See [`SECURITY.md`](./SECURITY.md) for the full
policy.

---

## ✨ Features

| Layer | Language | Highlights |
|-------|----------|------------|
| **Recon** | Go | Passive subdomain enum (crt.sh, Wayback, HackerTarget), DNS records, AXFR check, TCP port scan, tech fingerprinting, favicon hashing |
| **Fuzzing** | Rust | Async dir / param / vhost fuzzing with tokio + reqwest, configurable rate-limiting, wildcard-response auto-calibration, recursive mode |
| **Detection** | C | High-performance Nuclei-compatible template engine (regex / status / size matchers + extractors) over cached HTTP responses |
| **Verification** | Python | Multi-stage scoring (detect → re-test → oracle confirm) to suppress false positives; confidence labels `HIGH / MEDIUM / LOW / UNVERIFIED` |
| **Orchestration** | Python | Unified `wraith` CLI, optional FastAPI dashboard with SSE live updates, integrations with Nuclei / ffuf / waybackurls |
| **Reporting** | Python | Markdown, HTML and JSON reports, evidence-backed findings |

### Detection coverage (v1)

- **SQLi**: error-based (multi-DBMS oracles), boolean-based (response diff), time-based (timing)
- **XSS**: reflected, context-aware (HTML body / attribute / JS) with safe PoC payloads
- **SSTI**: error-based for Jinja2, Twig, FreeMarker, Velocity, Smarty, Mako
- **IDOR**: authenticated response-diff across resource IDs
- **SSRF**: out-of-band callback to a configurable collaborator
- **Open redirect**, **CORS misconfig**, **missing security headers**, **exposed sources** (`.git/`, `.env`, `.aws/`)

---

## 🏗️ Architecture

```
            ┌─────────────────────────────────────────────┐
            │            WRAITH Orchestrator (Python)      │
            │   CLI (click)  +  FastAPI dashboard (SSE)    │
            │           multi-stage scoring engine         │
            └────────┬─────────────┬─────────────┬─────────┘
                     │ JSON        │ JSON        │ JSON
            ┌────────▼─────┐ ┌─────▼──────┐ ┌────▼──────────┐
            │  wraith-recon│ │ wraith-fuzz│ │  wraith-match │
            │     (Go)     │ │   (Rust)   │ │      (C)      │
            │ subdomain/dns│ │ dir/param/ │ │  template     │
            │ ports/fp     │ │ vhost fuzz │ │  matching     │
            └──────────────┘ └────────────┘ └───────────────┘
```

Each component is an **independent binary** that emits **JSON over stdout**. The
Python orchestrator spawns them, parses results, and applies the verification
pipeline. Full design lives in [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md).

---

## 🚀 Quick start

### Prerequisites

| Tool | Version | Purpose |
|------|---------|---------|
| Go | ≥ 1.21 | recon engine |
| Rust | ≥ 1.74 | fuzzer engine |
| GCC / Clang | ≥ 9 | matcher engine (links **PCRE2**) |
| Python | ≥ 3.10 | orchestrator + web UI |
| Make | any | convenience targets |

### Install

```bash
git clone https://github.com/<your-fork>/wraith.git
cd wraith
./scripts/install.sh          # detects toolchain, builds all components, sets up venv
source .venv/bin/activate     # OR add ./bin to your PATH
```

### CLI usage

```bash
# Full pipeline (recon + fuzz + vuln detection) on an authorized target
wraith scan example.com --recon --fuzz --vulns --threshold HIGH \
    --confirm-target -o report.md

# Pick modules
wraith scan example.com --modules subdomains,headers,sqli -o report.json

# Launch the web dashboard
wraith web --host 127.0.0.1 --port 8000
```

### Web UI

```bash
wraith web
# → http://127.0.0.1:8000
```

A minimal terminal-green dashboard (no React, no build step) where you can:

- Launch scans and watch live results via Server-Sent Events.
- Filter findings by severity and confidence score.
- Export runs to Markdown / HTML / JSON.

```
┌─ WRAITH dashboard ─────────────────────────────────────┐
│ [ New scan ]                                            │
│ Target: [ example.com            ] [scan]               │
├────────────────────────────────────────────────────────┤
│ Job 3f9a · example.com · running · 12/40 findings       │
│  ├ HIGH   SQLi (time-based)   /api/user?id=1   score 92 │
│  ├ MED    Missing X-Frame     (all pages)      score 70 │
│  └ LOW    .git/HEAD readable  /.git/HEAD       score 45 │
└────────────────────────────────────────────────────────┘
```

---

## 🎯 Why WRAITH exists

Most web-scanning toolchains force a choice between **speed and accuracy**.
WRAITH's design bets on **accuracy-first detection, then high-throughput
recon/fuzz**:

1. **Detection is verification-based.** Every finding passes a 3-stage pipeline
   (initial match → contextual re-test → oracle confirmation) before being
   reported as `HIGH`. No more triaging 500 "potential XSS" hits.
2. **Each language does what it's best at.** Go for terse stdlib networking,
   Rust for safe async fuzzing, C for hot-loop regex matching, Python for
   orchestration glue.
3. **No vendor lock-in.** Templates are Nuclei-compatible YAML; integrations
   with ffuf / Nuclei / waybackurls are opt-in adapters, not hard dependencies.

---

## 📊 Confidence scoring (anti-false-positive pipeline)

```
                         ┌────────────────────┐
   raw template match ─▶│  Stage 1: detect   │
                         └─────────┬──────────┘
                                   │ candidate finding
                         ┌─────────▼──────────┐
                         │  Stage 2: re-test  │ contextual payload + baseline
                         └─────────┬──────────┘
                                   │ still candidate?
                         ┌─────────▼──────────┐
                         │  Stage 3: oracle   │ timing / error / reflection
                         └─────────┬──────────┘
                                   │
                         ┌─────────▼──────────┐
                         │   score 0–100      │
                         └────────────────────┘
   HIGH     ≥ 85   (oracle-confirmed)
   MEDIUM   60–84
   LOW      30–59
   UNVERIFIED < 30
```

---

## 📁 Project layout

```
wraith/
├── core/
│   ├── go-recon/          # wraith-recon (subdomain, dns, ports, fp)
│   ├── rust-fuzzer/       # wraith-fuzz (async dir/param/vhost fuzz)
│   ├── c-matcher/         # wraith-match (template engine, lib + CLI)
│   └── python-orchestrator/ # wraith CLI + FastAPI dashboard + scoring
├── web/app/               # Jinja2 templates + minimal CSS/JS
├── templates/             # Nuclei-compatible detection YAML
├── wordlists/             # curated, high-signal lists
├── scripts/               # install.sh, build-all.sh
├── docker/                # multi-stage Dockerfile + compose
├── docs/                  # ARCHITECTURE / USAGE / DEVELOPMENT
└── .github/workflows/     # CI for all 4 languages
```

---

## 🤝 Contributing

Pull requests welcome — see [`CONTRIBUTING.md`](./CONTRIBUTING.md). Detection
templates and correctness/perf fixes are the highest-value contributions right
now.

## 📜 License

MIT © Wraith Contributors. See [`LICENSE`](./LICENSE).
