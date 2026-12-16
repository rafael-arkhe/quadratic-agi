default:
    @just --list

build:
    cargo build --workspace

test:
    cargo test --workspace

clippy:
    cargo clippy --workspace -- -D warnings

fmt:
    cargo fmt --all --check

build-wasm:
    bash scripts/build-wasm.sh

simulate-bft:
    bash scripts/simulate-bft.sh
