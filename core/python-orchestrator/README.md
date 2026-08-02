# WRAITH — Python orchestrator

The Python component of WRAITH is the glue that ties the Go recon engine,
the Rust fuzzer, the C matcher and the detection templates together, applies
the multi-stage verification pipeline, and exposes both a unified CLI and a
minimal FastAPI dashboard.

This package installs the `wraith` command-line tool and the `wraith` Python
import package.

## Install (development)

```bash
cd core/python-orchestrator
pip install -e ".[dev]"
```

This requires the other components (`wraith-recon`, `wraith-fuzz`,
`wraith-match`) to be built and available on `PATH` or under
`../../bin/`. Run `./scripts/build-all.sh` from the repo root to build them.

See [`docs/USAGE.md`](../../docs/USAGE.md) and
[`docs/ARCHITECTURE.md`](../../docs/ARCHITECTURE.md) for the full reference.
