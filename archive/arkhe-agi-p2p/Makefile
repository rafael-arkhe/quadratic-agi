.PHONY: all build test clean clippy fmt

all: build test

build:
	cargo build --workspace

test:
	cargo test --workspace

clippy:
	cargo clippy --workspace -- -D warnings

fmt:
	cargo fmt --all --check

clean:
	cargo clean
