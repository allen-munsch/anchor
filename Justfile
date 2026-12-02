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

wasm-build:
    wasm-pack build crates/wasm --target web

wasm-test:
    wasm-pack test --node crates/wasm
