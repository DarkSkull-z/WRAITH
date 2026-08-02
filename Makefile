# WRAITH top-level Makefile — thin dispatcher to the per-component tooling.
.PHONY: build test lint clean help

help:
	@echo "WRAITH make targets:"
	@echo "  build   - build every component into bin/ (via scripts/build-all.sh)"
	@echo "  test    - run every component's tests"
	@echo "  lint    - run linters (go vet, clippy, ruff) where applicable"
	@echo "  clean   - remove build artifacts and the local venv"

build:
	./scripts/build-all.sh

test:
	cd core/go-recon && go test ./...
	cd core/rust-fuzzer && cargo test
	cd core/c-matcher && $(MAKE) test
	cd core/python-orchestrator && pytest -q

lint:
	cd core/go-recon && go vet ./...
	cd core/rust-fuzzer && cargo clippy -- -D warnings
	cd core/python-orchestrator && ruff check wraith tests

clean:
	rm -rf bin/ .venv
	cd core/rust-fuzzer && cargo clean
	cd core/c-matcher && $(MAKE) clean
