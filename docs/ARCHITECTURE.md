# WRAITH — Architecture

This document describes the internal design of WRAITH: the component layout,
the data flow between the four language runtimes, the JSON contract that glues
them together, and the verification pipeline that keeps false positives low.

## High-level diagram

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
                     │             │              │
                     └─────────────┴──────────────┘
                                   │
                          parsed into Pydantic models
                                   │
                         ┌─────────▼──────────┐
                         │  verification      │
                         │  pipeline (3-stage)│
                         └─────────┬──────────┘
                                   │
                          RunReport + Findings
                                   │
                  Markdown / HTML / JSON renderers
```

## Design principles

1. **One language per concern.** Each runtime does what it's best at: Go for
   terse stdlib networking, Rust for safe high-throughput async I/O, C for a
   tight hot-loop regex matcher, Python for orchestration glue and a web UI.
2. **Processes over libraries.** Components communicate by spawning each other
   and exchanging JSON over stdout/stderr. This means:
   - each component can be built, tested and versioned independently,
   - a crash in one engine never takes down the orchestrator,
   - the same binaries are reusable from scripts or other tools.
3. **Detection-first, never exploit-first.** No component sends destructive
   payloads by default. Detection templates probe and observe; the verification
   pipeline re-tests and confirms.

## The JSON contract

Every engine emits a single JSON document to **stdout** on completion and
newline-delimited JSON events to **stderr** for live progress.

| Engine          | stdout shape            | defined in                                        |
|-----------------|-------------------------|---------------------------------------------------|
| `wraith-recon`  | `types.ReconReport`     | `core/go-recon/internal/types/types.go`           |
| `wraith-fuzz`   | `FuzzReport`            | `core/rust-fuzzer/src/types.rs`                   |
| `wraith-match`  | matcher report object   | `core/c-matcher/src/wraith_match.c` (`emit_json`) |

The Python orchestrator parses these into the Pydantic models in
`wraith/models.py` via the adapters in `wraith/core/adapters.py`. If an
engine's schema evolves, the adapter is the single place to update.

Progress events share a common shape across engines:

```json
{"type": "phase", "phase": "ports", "message": "12/40 ports probed", "time": "..."}
```

## The verification pipeline (anti-false-positive)

Raw detections from the matcher are **candidates**, not findings. Each
candidate passes through up to three stages:

| Stage | What it does                                              | Confidence on success |
|-------|-----------------------------------------------------------|-----------------------|
| 1     | Initial template match (status / word / regex / size)     | 25 (30 for HIGH/CRIT) |
| 2     | Contextual re-fetch: re-request and confirm the signal    | 55                    |
| 3     | Oracle confirmation: class-specific independent check      | 90                    |

- **Stage 2** catches transient false positives (rate-limit pages, random
  redirects, soft-404s) by re-fetching and verifying status + extracted
  strings persist.
- **Stage 3** runs a verifier specific to the vulnerability class:
  - **Time-based SQLi**: measures response-time delta between a baseline and a
    `SLEEP()` payload.
  - **Reflected XSS**: injects a canary and checks it appears verbatim, then
    classifies the injection context (HTML / attribute / JS).
  - **Exposed sources**: confirms the body parses as the expected format
    (`[core]` for `.git/config`, `KEY=VALUE` for `.env`, etc.).

A candidate that fails stage 3 is **demoted** from its template's nominal
severity to `UNVERIFIED`, so it is still reported for triage but not flagged as
confirmed. The operator filters by the `--threshold` flag.

Confidence labels derived from the 0–100 score:

| Score  | Label       |
|--------|-------------|
| ≥ 85   | HIGH        |
| 60–84  | MEDIUM      |
| 30–59  | LOW         |
| < 30   | UNVERIFIED  |

The pipeline lives in `wraith/core/scoring.py` and `wraith/core/pipeline.py`.

## Component reference

### `wraith-recon` (Go)

Packages under `core/go-recon/internal/`:

| Package         | Responsibility                                      |
|-----------------|-----------------------------------------------------|
| `types`         | JSON output contract (the `ReconReport` shape)      |
| `util`          | Apex-domain extraction, bounded concurrency helper  |
| `httpx`         | Shared HTTP client (timeouts, rate limit, UA)       |
| `subdomain`     | Passive enum (crt.sh, HackerTarget, Wayback) + brute|
| `dnsx`          | DNS lookups + AXFR probe (stdlib + minimal wire fmt)|
| `ports`         | TCP-connect port scan with banner grab              |
| `fingerprint`   | HTTP probe + Wappalyzer-style tech detection        |

CLI entry: `cmd/wraith-recon/main.go`.

### `wraith-fuzz` (Rust)

Crate `wraith_fuzz` under `core/rust-fuzzer/src/`:

| Module     | Responsibility                                             |
|------------|------------------------------------------------------------|
| `types`    | `FuzzReport` / `FuzzHit` / `FuzzStats` JSON shapes         |
| `config`   | CLI parsing (clap) → validated `Config`                    |
| `analyze`  | Body metrics, filters, wildcard auto-calibration           |
| `engine`   | Async worker pool, per-host token-bucket rate limiter      |

The fuzzer auto-calibrates a wildcard baseline (3 random-token probes) so that
"catch-all" 200 responses and soft-404s are flagged `likely_wildcard` instead
of reported as real hits.

### `wraith-match` (C)

Library + CLI under `core/c-matcher/src/`:

| File             | Responsibility                                             |
|------------------|------------------------------------------------------------|
| `wraith_match.h` | Public C API (`WMatchEngine*`)                             |
| `wraith_match.c` | Engine: templates, matchers, extractors, JSON emit         |
| `yaml.h/c`       | Minimal YAML subset parser (maps, seqs, flow-style, scalars)|
| `main.c`         | CLI: load templates dir + responses, run, emit JSON        |

Regex support uses POSIX ERE (`<regex.h>`), so there is **no external library
dependency** — the matcher links against libc only. Templates are a simplified
Nuclei-compatible YAML format.

### Python orchestrator

Package `wraith` under `core/python-orchestrator/`:

| Module                | Responsibility                                         |
|-----------------------|--------------------------------------------------------|
| `models.py`           | Pydantic data models (Finding, RunReport, …)           |
| `core/config.py`      | Binary discovery, ScanConfig, scope guards             |
| `core/runner.py`      | Subprocess execution + NDJSON progress streaming       |
| `core/adapters.py`    | Engine invocation → typed models                       |
| `core/pipeline.py`    | End-to-end scan orchestration                          |
| `core/scoring.py`     | 3-stage verification + confidence scoring              |
| `core/headers.py`     | Security-header audit (deterministic, stage-3)         |
| `integrations/`       | Optional nuclei / ffuf / waybackurls adapters          |
| `reports/renderers.py`| Markdown / JSON / HTML output                          |
| `cli/main.py`         | `wraith` CLI (scan / web / recon / fuzz / match / doctor) |
| `web/app.py`          | FastAPI dashboard with SSE live progress               |

## Extending WRAITH

- **Add a detection** → drop a YAML file under `templates/<category>/`. The
  recursive loader picks it up automatically. Add an oracle in `scoring.py`
  if you want stage-3 confirmation for a new class.
- **Add a fuzzing mode** → extend `wraith_fuzz::config::ModeArg` and the
  `build_job` match arm in `engine.rs`.
- **Add a recon source** → add a function in
  `core/go-recon/internal/subdomain/subdomain.go` and wire it into
  `Enumerate`.
- **Plug in a third-party tool** → add an adapter in
  `wraith/integrations/thirdparty.py` following the `nuclei` pattern.

## Scope and safety guards

- **`--confirm-target`** is required for any intrusive module. The CLI prompts
  interactively; the web UI requires a checkbox.
- **Private-target refusal**: RFC1918 / loopback / link-local ranges are
  rejected by both the orchestrator and each engine unless `--allow-private`
  is explicitly passed.
- **Rate limiting** is on by default in the fuzzer (configurable via `--rate`).
- **No destructive payloads**: detection templates observe; they do not modify
  remote state.
