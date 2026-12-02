//! Shared helpers: hex parsing, key loading, key-set building, signing.

use anchor_codec::hex;
use anchor_identity::{
    AssertionKeyId, CredentialHash, DeviceId, IdentityId, KeySet, KeySignature, PublicKey,
    Signature,
};
use ed25519_dalek::{Signer, SigningKey};
use pyo3::PyErr;
use pyo3::exceptions::PyValueError;

/// Converts any `Display` error into a `PyValueError`.
pub fn value_err<E: std::fmt::Display>(e: E) -> PyErr {
    PyValueError::new_err(e.to_string())
}

/// Converts any `Display` error into a `String` (for internal `Result<T, String>` use).
pub fn serr<E: std::fmt::Display>(e: E) -> String {
    e.to_string()
}

/// Parse a hex string (32 bytes Ed25519 or 33 bytes P-256) into a `PublicKey`.
pub fn parse_public_key(input: &str) -> Result<PublicKey, String> {
    let bytes = hex::decode(input).map_err(serr)?;
    match bytes.len() {
        32 => Ok(PublicKey::from_ed25519_bytes(
            bytes.try_into().expect("length was checked"),
        )),
        33 => Ok(PublicKey::from_p256_bytes(
            bytes.try_into().expect("length was checked"),
        )),
        n => Err(format!("public key must be 32 or 33 bytes, got {n}")),
    }
}

/// Decode a 32-byte hex seed into an Ed25519 `SigningKey`.
pub fn load_signing_key(seed: &str) -> Result<SigningKey, String> {
    let bytes = hex::decode(seed).map_err(serr)?;
    let seed: [u8; 32] = bytes
        .try_into()
        .map_err(|_| "seed must be 32 bytes (64 hex chars)".to_string())?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Build a `KeySet` from hex-encoded public keys and an optional threshold.
pub fn build_keyset(threshold: Option<u16>, keys: &[String]) -> Result<KeySet, String> {
    let keys = keys
        .iter()
        .map(|k| parse_public_key(k))
        .collect::<Result<Vec<_>, _>>()?;
    let threshold = threshold.unwrap_or(keys.len() as u16);
    KeySet::new(threshold, keys).map_err(serr)
}

/// Decode a list of hex seeds into Ed25519 `SigningKey`s.
pub fn load_signers(seeds: &[String]) -> Result<Vec<SigningKey>, String> {
    seeds.iter().map(|s| load_signing_key(s)).collect()
}

macro_rules! parse_tagged {
    ($name:ident, $ty:ty, $what:literal) => {
        pub fn $name(input: &str) -> Result<$ty, String> {
            let bytes = hex::decode(input).map_err(serr)?;
            <$ty>::from_slice(&bytes)
                .ok_or_else(|| format!("{} must be 32 bytes (64 hex chars)", $what))
        }
    };
}

parse_tagged!(parse_identity_id, IdentityId, "identity id");
parse_tagged!(parse_device_id, DeviceId, "device id");
parse_tagged!(parse_assertion_key_id, AssertionKeyId, "assertion key id");
parse_tagged!(parse_credential_hash, CredentialHash, "credential hash");

/// Signs `target` with each seed, resolving each seed's public key to its index in `keyset`.
pub fn sign_with_signers(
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
