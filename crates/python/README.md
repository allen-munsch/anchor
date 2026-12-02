# anchor-python

Python bindings for [Anchor](../README.md), the distributed identity ledger behind Feron ID.

This crate exposes Anchor's identity API to Python via
[pyo3](https://pyo3.rs) + [maturin](https://maturin.rs), so Python code can
`import anchor` instead of shelling out to the Rust `demo` CLI.

## API

### Offline (no ledger needed)

| Function | Returns |
|---|---|
| `keygen()` | `{"seed", "public_key"}` (hex) |
| `public_key(seed)` | public key (hex) |
| `sign(seed, message)` | Ed25519 signature (hex, 64 bytes) |
| `prepare_inception(control_keys, next_keys, threshold=None, next_threshold=None)` | `{"identity_id", "did", "signing_target"}` |
| `verify_inception(control_keys, next_keys, signatures, threshold=None, next_threshold=None)` | identity id (hex) |
| `apply_inception(control_keys, next_keys, signer_seeds, threshold=None, next_threshold=None)` | `IdentityState` |
| `derive_device_id(public_key)` / `derive_assertion_key_id(public_key)` | id (hex) |
| `to_did(identity_id)` / `parse_did(did)` | `did:feron:...` / id (hex) |

`IdentityState` carries the KERI state machine as methods, each signing internally
with control-key seeds and returning the next state:

- `rotate_control(reveal_keys, next_keys, signer_seeds, reveal_threshold=None, next_threshold=None)`
- `authorize_device(device_key, signer_seeds)` / `revoke_device(device_id, signer_seeds)`
- `authorize_assertion_key(assertion_key, signer_seeds)` / `revoke_assertion_key(assertion_key_id, signer_seeds)`
- `commit_credential(credential_hash, signer_seeds)` / `revoke_credential(credential_hash, signer_seeds)`
- `commit_credential_with_assertion(credential_hash, assertion_key_seed)`
- `deactivate(signer_seeds)`
- `build_document()` → DID Document as pretty-printed JSON-LD

Properties: `identity_id`, `did`, `sequence`, `deactivated`, `control_threshold`,
`control_keys`, `commitment`, `latest_event_id`, `devices`, `assertion_keys`.

### Node-touching (needs a CometBFT node + a trusted genesis file)

| Function | Returns |
|---|---|
| `inception(node, genesis_path, signer_seeds, next_keys, threshold=None, next_threshold=None, ...)` | `{"identity_id", "did", "height"}` |
| `query(node, genesis_path, identity_id, ...)` | `{"height", "did", "state"}` (verified) |
| `history(node, genesis_path, identity_id, ...)` | `{"height", "state", "event_count", "events"}` |
| `resolve(node, genesis_path, did, ...)` | `{"status", "height", "document"?}` |
| `rotate_control` / `authorize_device` / `revoke_device` / `authorize_assertion_key` / `revoke_assertion_key` / `commit_credential` / `commit_credential_with_assertion` / `revoke_credential` / `deactivate` | commit height |

Each node function takes optional `max_header_age` and `max_clock_drift` (seconds).

## Build

```sh
python -m venv .venv-python
.venv-python/bin/pip install maturin pytest
.venv-python/bin/maturin develop --manifest-path crates/python/Cargo.toml
```

Note: the anchor workspace pins `rust-version = "1.100.0"`; make sure that
toolchain is active (e.g. `rustup default stable`).

## Test

```sh
# Python: offline surface + node error paths
cd crates/python && ../../.venv-python/bin/python -m pytest tests/

# Rust: verified-read + submission happy paths (mockito + the vectors/)
cargo test -p anchor-python
```

## Smoke test

```python
import anchor

key, nxt = anchor.keygen(), anchor.keygen()
state = anchor.apply_inception([key["public_key"]], [nxt["public_key"]], [key["seed"]])

device = anchor.keygen()
state = state.authorize_device(device["public_key"], [key["seed"]])
print(state.did, state.sequence, state.devices)
print(state.build_document())
```
