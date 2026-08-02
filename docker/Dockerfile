# WRAITH — multi-stage Dockerfile.
#
# Builds all four components from source in separate stages, then copies the
# resulting binaries into a slim runtime image. The dashboard listens on 8000.
#
#   docker build -t wraith:latest -f docker/Dockerfile .
#   docker run --rm -p 8000:8000 wraith:latest            # dashboard
#   docker run --rm wraith:latest doctor                   # toolchain check
#   docker run --rm wraith:latest scan example.com --confirm-target
#
# Authorized use only. See SECURITY.md.

# ---------- stage 1a: Go recon ----------
FROM golang:1.22-bookworm AS go-builder
WORKDIR /src
COPY core/go-recon ./go-recon
RUN cd go-recon \
    && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" \
       -o /out/wraith-recon ./cmd/wraith-recon

# ---------- stage 1b: Rust fuzzer ----------
FROM rust:1.78-bookworm AS rust-builder
WORKDIR /src
COPY core/rust-fuzzer ./rust-fuzzer
RUN cd rust-fuzzer && cargo build --release \
    && cp target/release/wraith-fuzz /out/wraith-fuzz

# ---------- stage 1c: C matcher ----------
FROM gcc:13-bookworm AS c-builder
WORKDIR /src
COPY core/c-matcher ./c-matcher
RUN cd c-matcher && make all \
    && cp wraith-match /out/wraith-match \
    && cp libwraithmatch.so /out/libwraithmatch.so

# ---------- stage 2: runtime ----------
FROM python:3.12-slim-bookworm AS runtime
LABEL org.opencontainers.image.title="WRAITH"
LABEL org.opencontainers.image.description="Phantom-grade web recon & vuln detection"
LABEL org.opencontainers.image.licenses="MIT"
LABEL org.opencontainers.image.source="https://github.com/wraithsec/wraith"

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# copy built binaries in
COPY --from=go-builder   /out/wraith-recon     /usr/local/bin/wraith-recon
COPY --from=rust-builder /out/wraith-fuzz      /usr/local/bin/wraith-fuzz
COPY --from=c-builder    /out/wraith-match     /usr/local/bin/wraith-match
COPY --from=c-builder    /out/libwraithmatch.so /usr/local/lib/libwraithmatch.so
ENV LD_LIBRARY_PATH=/usr/local/lib
ENV WRAITH_BIN_DIR=/usr/local/bin

# copy the orchestrator package + assets and install it
COPY core/python-orchestrator ./core/python-orchestrator
COPY web ./web
COPY templates ./templates
COPY wordlists ./wordlists
RUN pip install --no-cache-dir -e ./core/python-orchestrator

EXPOSE 8000
ENTRYPOINT ["wraith"]
CMD ["web", "--host", "0.0.0.0", "--port", "8000"]
