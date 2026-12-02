# anchor-wasm

WebAssembly bindings for [Anchor](../README.md), the distributed identity ledger
behind Feron ID.

This crate exposes Anchor's offline identity API to JavaScript via
[wasm-bindgen](https://rustwasm.github.io/wasm-bindgen/) and builds to a
browser or Node.js module with [wasm-pack](https://rustwasm.github.io/wasm-pack/).
It covers the offline flow from key generation and signing through the KERI
state machine and DID documents; no CometBFT node is required.

## API

### Offline primitives

| Function | Returns |
|---|---|
| `keygen()` | `{ seed, public_key }` (hex) |
| `public_key(seed)` | public key (hex) |
| `sign(seed, message)` | Ed25519 signature (hex, 64 bytes) |
| `prepare_inception(controlKeys, nextKeys, threshold?, nextThreshold?)` | `{ identity_id, did, signing_target }` |
| `verify_inception(controlKeys, nextKeys, signatureIndexes, signatures, threshold?, nextThreshold?)` | identity id (hex) |
| `apply_inception(controlKeys, nextKeys, signerSeeds, threshold?, nextThreshold?)` | `IdentityState` |
| `derive_device_id(publicKey)` / `derive_assertion_key_id(publicKey)` | id (hex) |
| `to_did(identityId)` / `parse_did(did)` | `did:feron:...` / id (hex) |

`IdentityState` carries the KERI state machine as methods, each signing
internally with control-key seeds and returning the next state:

- `rotate_control(revealKeys, nextKeys, signerSeeds, revealThreshold?, nextThreshold?)`
- `authorize_device(deviceKey, signerSeeds)` / `revoke_device(deviceId, signerSeeds)`
- `authorize_assertion_key(assertionKey, signerSeeds)` / `revoke_assertion_key(assertionKeyId, signerSeeds)`
- `commit_credential(credentialHash, signerSeeds)` / `revoke_credential(credentialHash, signerSeeds)`
- `commit_credential_with_assertion(credentialHash, assertionKeySeed)`
- `deactivate(signerSeeds)`
- `build_document()` -> DID Document as pretty-printed JSON-LD

Properties: `identity_id`, `did`, `sequence`, `deactivated`, `control_threshold`,
`control_keys`, `commitment`, `latest_event_id`, `devices`, `assertion_keys`.

`Option<u16>` arguments map to `number | undefined` in JavaScript.

## Build

```sh
wasm-pack build crates/wasm --target web
```

This writes `crates/wasm/pkg/` with the generated `.js`, `.wasm`, and `.d.ts`.
Use `--target nodejs` for a Node.js module.

## Test

```sh
wasm-pack test --node crates/wasm
```

## Smoke test

```js
import init, { keygen, apply_inception } from "./pkg/anchor_wasm.js";

await init();

const ctrl = keygen();
const next = keygen();
let state = apply_inception([ctrl.public_key], [next.public_key], [ctrl.seed]);

const device = keygen();
state = state.authorize_device(device.public_key, [ctrl.seed]);
console.log(state.did, state.sequence);
console.log(state.build_document());
```

## Scope

The node client (`query`, `history`, `resolve`, and event submission) is not in
this crate; it needs networking and is a separate target. This crate covers the
offline API only.
