//! Offline identity primitives: keys, signing, inception, and DID helpers.

use anchor_codec::hex;
use anchor_identity::{
    Inception, KeySet, KeySignature, PublicKey, Signature, SignedInception,
    derive_assertion_key_id as derive_assertion_key_id_impl,
    derive_device_id as derive_device_id_impl, derive_identity_id,
    derive_inception_signature_target, derive_next_key_commitment, verify_signed_inception,
};
use ed25519_dalek::{Signer, SigningKey};
use wasm_bindgen::prelude::*;

use crate::identity::IdentityState;
use crate::js_error;

/// Generate a fresh Ed25519 key, returning `{ seed, public_key }` (hex).
#[wasm_bindgen]
pub fn keygen() -> Result<JsValue, JsValue> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(js_error)?;
    let key = SigningKey::from_bytes(&seed);
    serde_wasm_bindgen::to_value(&Keypair {
        seed: hex::encode(&seed),
        public_key: hex::encode(&key.verifying_key().to_bytes()),
    })
    .map_err(js_error)
}

#[derive(serde::Serialize)]
struct Keypair {
    seed: String,
    public_key: String,
}

/// Derive the public key (hex) for an Ed25519 seed (hex).
#[wasm_bindgen]
pub fn public_key(seed: &str) -> Result<String, JsValue> {
    let key = load_signing_key(seed).map_err(js_error)?;
    Ok(hex::encode(&key.verifying_key().to_bytes()))
}

/// Sign a message (hex) with an Ed25519 seed (hex), returning the 64-byte signature (hex).
#[wasm_bindgen]
pub fn sign(seed: &str, message: &str) -> Result<String, JsValue> {
    let key = load_signing_key(seed).map_err(js_error)?;
    let message = hex::decode(message).map_err(js_error)?;
    Ok(hex::encode(&key.sign(&message).to_bytes()))
}

/// Derive a device ID (hex) from a device public key (hex).
#[wasm_bindgen]
pub fn derive_device_id(public_key: &str) -> Result<String, JsValue> {
    let key = parse_public_key(public_key).map_err(js_error)?;
    let id = derive_device_id_impl(&key).map_err(js_error)?;
    Ok(hex::encode(id.as_bytes()))
}

/// Derive an assertion key ID (hex) from an assertion public key (hex).
#[wasm_bindgen]
pub fn derive_assertion_key_id(public_key: &str) -> Result<String, JsValue> {
    let key = parse_public_key(public_key).map_err(js_error)?;
    let id = derive_assertion_key_id_impl(&key).map_err(js_error)?;
    Ok(hex::encode(id.as_bytes()))
}

/// Prepare an inception offline: derive id, `did:feron`, and signing target.
#[wasm_bindgen]
pub fn prepare_inception(
    control_keys: Vec<String>,
    next_keys: Vec<String>,
    threshold: Option<u16>,
    next_threshold: Option<u16>,
) -> Result<JsValue, JsValue> {
    let inception =
        build_inception(&control_keys, threshold, &next_keys, next_threshold).map_err(js_error)?;
    let id = derive_identity_id(&inception).map_err(js_error)?;
    let target = derive_inception_signature_target(&inception).map_err(js_error)?;

    serde_wasm_bindgen::to_value(&InceptionPrep {
        identity_id: hex::encode(id.as_bytes()),
        did: anchor_did::to_did(&id).to_string(),
        signing_target: hex::encode(target.as_bytes()),
    })
    .map_err(js_error)
}

#[derive(serde::Serialize)]
struct InceptionPrep {
    identity_id: String,
    did: String,
    signing_target: String,
}

/// Reconstruct an inception and verify its control-key signatures offline.
///
/// `signature_indexes` pairs each signature with the control key index that
/// produced it; the two arrays must have the same length.
#[wasm_bindgen]
pub fn verify_inception(
    control_keys: Vec<String>,
    next_keys: Vec<String>,
    signature_indexes: Vec<u16>,
    signatures: Vec<String>,
    threshold: Option<u16>,
    next_threshold: Option<u16>,
) -> Result<String, JsValue> {
    if signature_indexes.len() != signatures.len() {
        return Err(js_error(
            "signature_indexes and signatures must have the same length",
        ));
    }

    let inception =
        build_inception(&control_keys, threshold, &next_keys, next_threshold).map_err(js_error)?;

    let mut sigs = Vec::with_capacity(signatures.len());
    for (index, sig_hex) in signature_indexes.iter().zip(signatures.iter()) {
        let bytes = hex::decode(sig_hex).map_err(js_error)?;
        let sig: [u8; 64] = bytes
            .try_into()
            .map_err(|_| js_error("signature must be 64 bytes (128 hex chars)"))?;
        sigs.push(KeySignature::new(
            *index,
            Signature::from_ed25519_bytes(sig),
        ));
    }
    sigs.sort_by_key(KeySignature::key_index);

    let signed = SignedInception::new(inception, sigs).map_err(js_error)?;
    let id = verify_signed_inception(&signed).map_err(js_error)?;
    Ok(hex::encode(id.as_bytes()))
}

/// Build, sign, and apply an inception offline, returning the identity's genesis state.
#[wasm_bindgen]
pub fn apply_inception(
    control_keys: Vec<String>,
    next_keys: Vec<String>,
    signer_seeds: Vec<String>,
    threshold: Option<u16>,
    next_threshold: Option<u16>,
) -> Result<IdentityState, JsValue> {
    let control = build_keyset(threshold, &control_keys).map_err(js_error)?;
    let inception =
        build_inception(&control_keys, threshold, &next_keys, next_threshold).map_err(js_error)?;
    let target = derive_inception_signature_target(&inception).map_err(js_error)?;
    let signatures =
        sign_with_signers(target.as_bytes(), &control, &signer_seeds).map_err(js_error)?;

    let signed = SignedInception::new(inception, signatures).map_err(js_error)?;
    let event = anchor_identity::SignedIdentityEvent::inception(signed);
    let state = anchor_identity::apply_inception(&event).map_err(js_error)?;
    Ok(IdentityState { inner: state })
}

/// Format an identity id (hex) as a `did:feron` identifier.
#[wasm_bindgen]
pub fn to_did(identity_id: &str) -> Result<String, JsValue> {
    let bytes = hex::decode(identity_id).map_err(js_error)?;
    let id = anchor_identity::IdentityId::from_slice(&bytes)
        .ok_or_else(|| js_error("identity id must be 32 bytes"))?;
    Ok(anchor_did::to_did(&id).to_string())
}

/// Parse a `did:feron` identifier back into its identity id (hex).
#[wasm_bindgen]
pub fn parse_did(did: &str) -> Result<String, JsValue> {
    let id = anchor_did::parse_did(did).map_err(js_error)?;
    Ok(hex::encode(id.as_bytes()))
}

// ---- shared helpers (not exported to JavaScript) ----

pub(crate) fn parse_public_key(input: &str) -> Result<PublicKey, String> {
    let bytes = hex::decode(input).map_err(|e| e.to_string())?;
    match bytes.len() {
        32 => Ok(PublicKey::from_ed25519_bytes(
            bytes.try_into().expect("length checked"),
        )),
        33 => Ok(PublicKey::from_p256_bytes(
            bytes.try_into().expect("length checked"),
        )),
        n => Err(format!("public key must be 32 or 33 bytes, got {n}")),
    }
}

pub(crate) fn load_signing_key(seed: &str) -> Result<SigningKey, String> {
    let bytes = hex::decode(seed).map_err(|e| e.to_string())?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "seed must be 32 bytes (64 hex chars)".to_string())?;
    Ok(SigningKey::from_bytes(&seed))
}

pub(crate) fn build_keyset(threshold: Option<u16>, keys: &[String]) -> Result<KeySet, String> {
    let keys = keys
        .iter()
        .map(|k| parse_public_key(k))
        .collect::<Result<Vec<_>, _>>()?;
    let threshold = threshold.unwrap_or(keys.len() as u16);
    KeySet::new(threshold, keys).map_err(|e| e.to_string())
}

macro_rules! parse_tagged {
    ($name:ident, $ty:ty, $what:literal) => {
        pub(crate) fn $name(input: &str) -> Result<$ty, String> {
            let bytes = hex::decode(input).map_err(|e| e.to_string())?;
            <$ty>::from_slice(&bytes)
                .ok_or_else(|| format!("{} must be 32 bytes (64 hex chars)", $what))
        }
    };
}

parse_tagged!(parse_device_id, anchor_identity::DeviceId, "device id");
parse_tagged!(
    parse_assertion_key_id,
    anchor_identity::AssertionKeyId,
    "assertion key id"
);
parse_tagged!(
    parse_credential_hash,
    anchor_identity::CredentialHash,
    "credential hash"
);

fn build_inception(
    control_keys: &[String],
    threshold: Option<u16>,
    next_keys: &[String],
    next_threshold: Option<u16>,
) -> Result<Inception, String> {
    let control = build_keyset(threshold, control_keys)?;
    let next = build_keyset(next_threshold, next_keys)?;
    let commitment = derive_next_key_commitment(&next).map_err(|e| e.to_string())?;
    Ok(Inception::new(control, commitment))
}

pub(crate) fn sign_with_signers(
    target: &[u8],
    keyset: &KeySet,
    seeds: &[String],
) -> Result<Vec<KeySignature>, String> {
    let mut signatures = Vec::with_capacity(seeds.len());

    for seed in seeds {
        let key = load_signing_key(seed)?;
        let public = PublicKey::from_ed25519_bytes(key.verifying_key().to_bytes());
        let index = keyset
            .keys()
            .iter()
            .position(|k| *k == public)
            .ok_or_else(|| "signer key is not in the control set".to_string())?
            as u16;
        let signature = key.sign(target);
        signatures.push(KeySignature::new(
            index,
            Signature::from_ed25519_bytes(signature.to_bytes()),
        ));
    }

    signatures.sort_by_key(KeySignature::key_index);
    Ok(signatures)
}
