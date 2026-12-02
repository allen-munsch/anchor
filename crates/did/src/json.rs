//! JSON-LD rendering for DID documents.

use ssi::dids::document::representation::{JsonLd, json_ld::Options};

use crate::{DidError, Document};

/// Renders a DID Document as pretty-printed JSON-LD.
pub fn to_json_pretty(document: &Document) -> Result<String, DidError> {
    let represented = JsonLd::new(document.clone(), Options::default());

    Ok(serde_json::to_string_pretty(&represented)?)
}
