mod document;
mod error;
mod id;
mod json;
#[cfg(feature = "client")]
mod resolve;

pub use document::{assertion_key_id, build_document, control_key_id, device_key_id};
pub use error::DidError;
pub use id::{parse_did, to_did};
pub use json::to_json_pretty;
#[cfg(feature = "client")]
pub use resolve::{Resolution, resolve};
pub use ssi::dids::{DIDBuf, document::Document};
