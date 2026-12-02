set shell := ["bash", "-c"]

mod scripts "just/scripts.just"

check:
    cargo check --workspace
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings

test *args:
    cargo test --workspace -- {{ args }}

demo *args:
    cargo run -q -p anchor-demo --bin demo -- {{ args }}

python-build:
    maturin develop --manifest-path crates/python/Cargo.toml

python-test:
    cargo test -p anchor-python
    cd crates/python && ../../.venv-python/bin/python -m pytest tests/
