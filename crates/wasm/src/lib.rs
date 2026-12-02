//! WebAssembly bindings for Anchor — the Feron ID distributed identity ledger.
//!
//! Exposes Anchor's offline identity API to JavaScript via `wasm-bindgen`: key
//! generation, signing, inception, the KERI state machine, and DID documents.
//! No CometBFT node is required.

mod identity;
mod primitives;

pub use identity::IdentityState;
pub use primitives::{
    apply_inception, derive_assertion_key_id, derive_device_id, keygen, parse_did,
    prepare_inception, public_key, sign, to_did, verify_inception,
};
pub use wasm_bindgen::JsValue;

use wasm_bindgen::prelude::*;

/// Converts a Rust error into a JavaScript `Error`.
pub(crate) fn js_error<E: std::fmt::Display>(error: E) -> JsValue {
    js_sys::Error::new(&error.to_string()).into()
}

/// Installs a panic hook so Rust panics surface with their message in the console.
#[wasm_bindgen]
pub fn init_panic_hook() {
    console_error_panic_hook::set_once();
}
