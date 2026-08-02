# WRAITH — Usage

A practical guide to running WRAITH. Read [`SECURITY.md`](../SECURITY.md)
first: WRAITH is for **authorized** testing only.

## Install

```bash
git clone https://github.com/wraithsec/wraith.git
cd wraith
./scripts/install.sh        # detects toolchain, builds everything, sets up venv
source .venv/bin/activate
wraith doctor               # verify all binaries are available
```

If any toolchain is missing, `install.sh` reports it and offers to install via
`apt-get`. You can also run `scripts/build-all.sh` directly after installing
the toolchains yourself.

### Docker alternative

```bash
docker build -t wraith:latest -f docker/Dockerfile .
docker run --rm -p 8000:8000 wraith:latest           # dashboard on :8000
docker run --rm wraith:latest doctor                  # toolchain check
```

## CLI commands

### `wraith scan` — full pipeline

The main entry point. Runs recon → fuzz → matcher → header audit → multi-stage
verification, and prints/ writes a report.

```bash
# full scan, all modules, default threshold (LOW = 30+ confidence)
wraith scan example.com --confirm-target -o report.md

# only specific modules
wraith scan example.com --confirm-target \
    --module subdomains --module dirs --module vulns --module headers

# only HIGH-confidence findings
wraith scan example.com --confirm-target --threshold HIGH -o report.html -f html

# allow scanning a private-range target (e.g. in your own lab)
wraith scan 192.168.1.10 --confirm-target --allow-private

# rate-limited (polite) scan
wraith scan example.com --confirm-target --rate 20 --workers 20
```

**Module choices:** `subdomains`, `dns`, `axfr`, `ports`, `fingerprint`,
`dirs`, `params`, `vhost`, `vulns`, `headers`.

**Output formats:** `markdown` (default), `json`, `html`.

**Threshold choices:** `UNVERIFIED` (0+), `LOW` (30+), `MEDIUM` (60+), `HIGH`
(85+). Findings below the threshold are dropped from the report.

### `wraith web` — dashboard

Launches the FastAPI dashboard with live progress via SSE.

```bash
wraith web --host 127.0.0.1 --port 8000
# → open http://127.0.0.1:8000
```

From the dashboard you can: launch scans, watch live progress, browse findings
filtered by severity/score, and export runs to Markdown/HTML/JSON.

### `wraith recon` — recon only

Runs the Go recon engine and prints its raw JSON (useful for piping).

```bash
wraith recon example.com > recon.json
```

### `wraith fuzz` — fuzzer only

Runs the Rust fuzzer in one mode and prints raw JSON.

```bash
wraith fuzz https://example.com -w wordlists/dirs.txt --mode dir > fuzz.json
wraith fuzz https://example.com/search -w wordlists/params.txt --mode param > params.json
```

### `wraith match` — matcher only

Runs the C matcher over a JSON file of responses against the templates tree.

```bash
wraith match --templates templates --responses responses.json
```

The responses file is a JSON array of objects with `url`, `status_code` and
`body` fields.

### `wraith doctor` — toolchain check

Verifies that every required binary is discoverable and prints the optional
integrations (nuclei, ffuf, waybackurls) if present.

```bash
wraith doctor
```

## Understanding the output

Every finding carries:

- **Severity** — the template's nominal severity (`critical`/`high`/`medium`/
  `low`/`info`/`unverified`). HIGH/CRITICAL findings that fail stage-3
  verification are demoted to `unverified`.
- **Confidence (0–100)** — how far the candidate got through the verification
  pipeline. See [`ARCHITECTURE.md`](ARCHITECTURE.md#the-verification-pipeline).
- **Label** — HIGH (≥85) / MEDIUM (60–84) / LOW (30–59) / UNVERIFIED (<30).
- **Module** — which engine produced it (`vulns`, `headers`, `nuclei`, …).
- **Evidence** — the raw signals captured at each verification stage, so you
  can audit why a finding was reported.

### Reading the Markdown report

```
### 1. 🔴 [HIGH] Exposed .git/config File
- **Confidence:** 95/100 (HIGH)
- **Module:** `vulns`
- **URL:** `https://example.com/.git/config`
- **CWE:** CWE-538
- **Evidence:**
  ```json
  { "stage3": { "format": "git-config" } }
  ```
```

The numbered list is sorted by severity then confidence, so the most
interesting findings are at the top.

## Configuration

WRAITH resolves engine binaries in this order:

1. `WRAITH_BIN_DIR` environment variable,
2. `bin/` at the repo root,
3. the system `PATH`.

So you can point at a custom build without touching the repo:

```bash
WRAITH_BIN_DIR=/opt/wraith/bin wraith scan example.com --confirm-target
```

## Tips

- **Start wide, then narrow.** Run with `--threshold UNVERIFIED` first to see
  everything, identify the noise, then re-run at `--threshold LOW` or
  `--threshold MEDIUM`.
- **The matcher needs bodies.** `wraith-fuzz` reports hits without response
  bodies; the orchestrator re-fetches each hit to feed the matcher. If your
  target is slow or rate-limited, prefer fewer workers.
- **Custom wordlists.** Point `--wordlist-dirs`, `--wordlist-params` or
  `--wordlist-subdomains` at your own lists (SecLists works great).
- **Collaborator for SSRF.** Pass `--collaborator <host>` so the SSRF oracle
  can confirm out-of-band callbacks (you supply the collaborator; WRAITH does
  not run one for you).
