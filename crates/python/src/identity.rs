//! Offline identity primitives and the identity state machine.

use pyo3::prelude::*;
use pyo3::types::PyDict;

use anchor_codec::hex;
use anchor_identity::{
    AuthorizeAssertionKey, AuthorizeDevice, CommitCredential, EventAuthorization, IdentityAction,
    IdentityEvent, IdentityId, IdentityState, Inception, KeySet, PublicKey, RevokeAssertionKey,
    RevokeCredential, RevokeDevice, RotateControl, Signature, SignedIdentityEvent, SignedInception,
    SignedOrdinaryEvent, apply_inception as apply_inception_event, apply_ordinary_event,
    derive_assertion_key_id as derive_assertion_key_id_impl,
    derive_device_id as derive_device_id_impl, derive_event_signature_target, derive_identity_id,
    derive_inception_signature_target, derive_next_key_commitment, verify_signed_inception,
};
use ed25519_dalek::{Signer, SigningKey};

use crate::primitives::{build_keyset, parse_public_key, sign_with_signers, value_err};

/// Generate a fresh Ed25519 signing key.
#[pyfunction]
pub fn keygen(py: Python<'_>) -> PyResult<Py<PyDict>> {
    let key = SigningKey::generate(&mut rand::rng());
    let d = PyDict::new(py);
    d.set_item("seed", hex::encode(&key.to_bytes()))?;
    d.set_item("public_key", hex::encode(&key.verifying_key().to_bytes()))?;
    Ok(d.unbind())
}

/// Derive the public key (hex) for an Ed25519 seed (hex).
#[pyfunction]
pub fn public_key(seed: &str) -> PyResult<String> {
    let key = crate::primitives::load_signing_key(seed).map_err(value_err)?;
    Ok(hex::encode(&key.verifying_key().to_bytes()))
}

/// Sign a message (hex) with an Ed25519 seed (hex), returning the 64-byte signature (hex).
#[pyfunction]
pub fn sign(seed: &str, message: &str) -> PyResult<String> {
    let key = crate::primitives::load_signing_key(seed).map_err(value_err)?;
    let message = hex::decode(message).map_err(value_err)?;
    Ok(hex::encode(&key.sign(&message).to_bytes()))
}

/// Derive a device ID (hex) from a device public key (hex).
#[pyfunction]
pub fn derive_device_id(public_key: &str) -> PyResult<String> {
    let key = parse_public_key(public_key).map_err(value_err)?;
    let id = derive_device_id_impl(&key).map_err(value_err)?;
    Ok(hex::encode(id.as_bytes()))
}

/// Derive an assertion key ID (hex) from an assertion public key (hex).
#[pyfunction]
pub fn derive_assertion_key_id(public_key: &str) -> PyResult<String> {
    let key = parse_public_key(public_key).map_err(value_err)?;
    let id = derive_assertion_key_id_impl(&key).map_err(value_err)?;
    Ok(hex::encode(id.as_bytes()))
}

/// Prepare an inception offline (no ledger): derive id, `did:feron`, and signing target.
#[pyfunction]
#[pyo3(signature = (control_keys, next_keys, threshold = None, next_threshold = None))]
pub fn prepare_inception(
    py: Python<'_>,
    control_keys: Vec<String>,
    next_keys: Vec<String>,
    threshold: Option<u16>,
    next_threshold: Option<u16>,
) -> PyResult<Py<PyDict>> {
    let control = build_keyset(threshold, &control_keys).map_err(value_err)?;
    let next = build_keyset(next_threshold, &next_keys).map_err(value_err)?;
    let commitment = derive_next_key_commitment(&next).map_err(value_err)?;
    let inception = Inception::new(control, commitment);
    let id = derive_identity_id(&inception).map_err(value_err)?;
    let target = derive_inception_signature_target(&inception).map_err(value_err)?;

    let d = PyDict::new(py);
    d.set_item("identity_id", hex::encode(id.as_bytes()))?;
    d.set_item("did", anchor_did::to_did(&id).to_string())?;
    d.set_item("signing_target", hex::encode(target.as_bytes()))?;
    Ok(d.unbind())
}

/// Reconstruct an inception and verify its control-key signatures offline.
#[pyfunction]
#[pyo3(signature = (control_keys, next_keys, signatures, threshold = None, next_threshold = None))]
pub fn verify_inception(
    control_keys: Vec<String>,
    next_keys: Vec<String>,
    signatures: Vec<(u16, String)>,
    threshold: Option<u16>,
    next_threshold: Option<u16>,
) -> PyResult<String> {
    let inception = build_inception(&control_keys, threshold, &next_keys, next_threshold)?;

    let mut sigs = Vec::with_capacity(signatures.len());
    for (index, sig_hex) in signatures {
        let bytes = hex::decode(&sig_hex).map_err(value_err)?;
        let sig: [u8; 64] = bytes
            .try_into()
            .map_err(|_| value_err("signature must be 64 bytes (128 hex chars)"))?;
        sigs.push(anchor_identity::KeySignature::new(
            index,
            anchor_identity::Signature::from_ed25519_bytes(sig),
        ));
    }
    sigs.sort_by_key(anchor_identity::KeySignature::key_index);

    let signed = SignedInception::new(inception, sigs).map_err(value_err)?;
    let id = verify_signed_inception(&signed).map_err(value_err)?;
    Ok(hex::encode(id.as_bytes()))
}

/// Build + sign + apply an inception offline, returning the identity's genesis state.
#[pyfunction]
#[pyo3(signature = (control_keys, next_keys, signer_seeds, threshold = None, next_threshold = None))]
pub fn apply_inception(
    control_keys: Vec<String>,
    next_keys: Vec<String>,
    signer_seeds: Vec<String>,
    threshold: Option<u16>,
    next_threshold: Option<u16>,
) -> PyResult<PyIdentityState> {
    let control = build_keyset(threshold, &control_keys).map_err(value_err)?;
    let inception = build_inception(&control_keys, threshold, &next_keys, next_threshold)?;
    let target = derive_inception_signature_target(&inception).map_err(value_err)?;
    let signatures =
        sign_with_signers(target.as_bytes(), &control, &signer_seeds).map_err(value_err)?;

    let signed = SignedInception::new(inception, signatures).map_err(value_err)?;
    let event = SignedIdentityEvent::inception(signed);
    let state = apply_inception_event(&event).map_err(value_err)?;
    Ok(PyIdentityState { inner: state })
}

/// Format an identity id (hex) as a `did:feron` identifier.
#[pyfunction]
pub fn to_did(identity_id: &str) -> PyResult<String> {
    let bytes = hex::decode(identity_id).map_err(value_err)?;
    let id =
        IdentityId::from_slice(&bytes).ok_or_else(|| value_err("identity id must be 32 bytes"))?;
    Ok(anchor_did::to_did(&id).to_string())
}

/// Parse a `did:feron` identifier back into its identity id (hex).
#[pyfunction]
pub fn parse_did(did: &str) -> PyResult<String> {
    let id = anchor_did::parse_did(did).map_err(value_err)?;
    Ok(hex::encode(id.as_bytes()))
}

fn build_inception(
    control_keys: &[String],
    threshold: Option<u16>,
    next_keys: &[String],
    next_threshold: Option<u16>,
) -> PyResult<Inception> {
    let control = build_keyset(threshold, control_keys).map_err(value_err)?;
    let next = build_keyset(next_threshold, next_keys).map_err(value_err)?;
    let commitment = derive_next_key_commitment(&next).map_err(value_err)?;
    Ok(Inception::new(control, commitment))
}

/// Builds an ordinary event against `state`, signs it with `signer_seeds`, and applies it.
fn build_and_apply(
    state: &IdentityState,
    action: IdentityAction,
    signing_control: &KeySet,
    signer_seeds: &[String],
) -> PyResult<IdentityState> {
    let sequence = state
        .sequence()
        .checked_next()
        .ok_or_else(|| value_err("sequence exhausted"))?;
    let event = IdentityEvent::new(*state.id(), sequence, *state.latest_event(), action);
    let target = derive_event_signature_target(&event).map_err(value_err)?;
    let signatures =
        sign_with_signers(target.as_bytes(), signing_control, signer_seeds).map_err(value_err)?;

    let signed = SignedOrdinaryEvent::new_control(event, signatures).map_err(value_err)?;
    let identity_event = SignedIdentityEvent::ordinary(signed);
    apply_ordinary_event(state, &identity_event).map_err(value_err)
}

/// Builds a credential-commitment event and signs it with an authorized assertion key.
fn build_and_apply_assertion(
    state: &IdentityState,
    action: IdentityAction,
    assertion_seed: &str,
) -> PyResult<IdentityState> {
    let sequence = state
        .sequence()
        .checked_next()
        .ok_or_else(|| value_err("sequence exhausted"))?;
    let event = IdentityEvent::new(*state.id(), sequence, *state.latest_event(), action);
    let target = derive_event_signature_target(&event).map_err(value_err)?;

    let key = crate::primitives::load_signing_key(assertion_seed).map_err(value_err)?;
    let public = PublicKey::from_ed25519_bytes(key.verifying_key().to_bytes());
    let key_id = derive_assertion_key_id_impl(&public).map_err(value_err)?;
    let signature = Signature::from_ed25519_bytes(key.sign(target.as_bytes()).to_bytes());
    let authorization = EventAuthorization::Assertion { key_id, signature };

    let signed = SignedOrdinaryEvent::new(event, authorization).map_err(value_err)?;
    let identity_event = SignedIdentityEvent::ordinary(signed);
    apply_ordinary_event(state, &identity_event).map_err(value_err)
}

/// A verified Anchor identity state, produced by applying signed identity events.
#[pyclass(name = "IdentityState", module = "anchor")]
pub struct PyIdentityState {
    pub(crate) inner: IdentityState,
}

#[pymethods]
impl PyIdentityState {
    #[getter]
    fn identity_id(&self) -> String {
        hex::encode(self.inner.id().as_bytes())
    }

    #[getter]
    fn did(&self) -> String {
        anchor_did::to_did(self.inner.id()).to_string()
    }

    #[getter]
    fn sequence(&self) -> u64 {
        self.inner.sequence().as_u64()
    }

    #[getter]
    fn deactivated(&self) -> bool {
        self.inner.is_deactivated()
    }

    #[getter]
    fn control_threshold(&self) -> u16 {
        self.inner.control().threshold()
    }

    #[getter]
    fn control_keys(&self) -> Vec<String> {
        self.inner
            .control()
            .keys()
            .iter()
            .map(|k| hex::encode(k.as_bytes()))
            .collect()
    }

    #[getter]
    fn commitment(&self) -> String {
        hex::encode(self.inner.commitment().as_bytes())
    }

    #[getter]
    fn latest_event_id(&self) -> String {
        hex::encode(self.inner.latest_event().as_bytes())
    }

    #[getter]
    fn devices(&self) -> Vec<(String, String)> {
        self.inner
            .devices()
            .iter()
            .map(|(id, d)| (hex::encode(id.as_bytes()), hex::encode(d.key().as_bytes())))
            .collect()
    }

    #[getter]
    fn assertion_keys(&self) -> Vec<(String, String)> {
        self.inner
            .assertion_keys()
            .iter()
            .map(|(id, k)| (hex::encode(id.as_bytes()), hex::encode(k.as_bytes())))
            .collect()
    }

    /// Rotate control keys, revealing the pre-committed set and signing with it.
    #[pyo3(signature = (reveal_keys, next_keys, signer_seeds, reveal_threshold = None, next_threshold = None))]
    fn rotate_control(
        &self,
        reveal_keys: Vec<String>,
        next_keys: Vec<String>,
        signer_seeds: Vec<String>,
        reveal_threshold: Option<u16>,
        next_threshold: Option<u16>,
    ) -> PyResult<Self> {
        let reveal = build_keyset(reveal_threshold, &reveal_keys).map_err(value_err)?;
        let next = build_keyset(next_threshold, &next_keys).map_err(value_err)?;
        let commitment = derive_next_key_commitment(&next).map_err(value_err)?;
        let action = IdentityAction::rotate_control(RotateControl::new(reveal.clone(), commitment));
        let state = build_and_apply(&self.inner, action, &reveal, &signer_seeds)?;
        Ok(Self { inner: state })
    }

    /// Authorize a device key, signing with the current control keys.
    fn authorize_device(&self, device_key: String, signer_seeds: Vec<String>) -> PyResult<Self> {
        let key = parse_public_key(&device_key).map_err(value_err)?;
        let action = IdentityAction::authorize_device(AuthorizeDevice::new(key));
        let state = build_and_apply(&self.inner, action, self.inner.control(), &signer_seeds)?;
        Ok(Self { inner: state })
    }

    /// Revoke a device by its ID, signing with the current control keys.
    fn revoke_device(&self, device_id: String, signer_seeds: Vec<String>) -> PyResult<Self> {
        let id = crate::primitives::parse_device_id(&device_id).map_err(value_err)?;
        let action = IdentityAction::revoke_device(RevokeDevice::new(id));
        let state = build_and_apply(&self.inner, action, self.inner.control(), &signer_seeds)?;
        Ok(Self { inner: state })
    }

    /// Authorize an assertion key for credential signing.
    fn authorize_assertion_key(
        &self,
        assertion_key: String,
        signer_seeds: Vec<String>,
    ) -> PyResult<Self> {
        let key = parse_public_key(&assertion_key).map_err(value_err)?;
        let action = IdentityAction::authorize_assertion_key(AuthorizeAssertionKey::new(key));
        let state = build_and_apply(&self.inner, action, self.inner.control(), &signer_seeds)?;
        Ok(Self { inner: state })
    }

    /// Revoke an assertion key by its ID.
    fn revoke_assertion_key(
        &self,
        assertion_key_id: String,
        signer_seeds: Vec<String>,
    ) -> PyResult<Self> {
        let id = crate::primitives::parse_assertion_key_id(&assertion_key_id).map_err(value_err)?;
        let action = IdentityAction::revoke_assertion_key(RevokeAssertionKey::new(id));
        let state = build_and_apply(&self.inner, action, self.inner.control(), &signer_seeds)?;
        Ok(Self { inner: state })
    }

    /// Commit to an opaque credential hash.
    fn commit_credential(
        &self,
        credential_hash: String,
        signer_seeds: Vec<String>,
    ) -> PyResult<Self> {
        let hash = crate::primitives::parse_credential_hash(&credential_hash).map_err(value_err)?;
        let action = IdentityAction::commit_credential(CommitCredential::new(hash));
        let state = build_and_apply(&self.inner, action, self.inner.control(), &signer_seeds)?;
        Ok(Self { inner: state })
    }

    /// Commit to an opaque credential hash, signing with an authorized assertion key.
    fn commit_credential_with_assertion(
        &self,
        credential_hash: String,
        assertion_key_seed: String,
    ) -> PyResult<Self> {
        let hash = crate::primitives::parse_credential_hash(&credential_hash).map_err(value_err)?;
        let action = IdentityAction::commit_credential(CommitCredential::new(hash));
        let state = build_and_apply_assertion(&self.inner, action, &assertion_key_seed)?;
        Ok(Self { inner: state })
    }

    /// Revoke a committed credential by its hash.
    fn revoke_credential(
        &self,
        credential_hash: String,
        signer_seeds: Vec<String>,
    ) -> PyResult<Self> {
        let hash = crate::primitives::parse_credential_hash(&credential_hash).map_err(value_err)?;
        let action = IdentityAction::revoke_credential(RevokeCredential::new(hash));
        let state = build_and_apply(&self.inner, action, self.inner.control(), &signer_seeds)?;
        Ok(Self { inner: state })
    }

    /// Permanently deactivate the identity.
    fn deactivate(&self, signer_seeds: Vec<String>) -> PyResult<Self> {
        let action = IdentityAction::deactivate();
        let state = build_and_apply(&self.inner, action, self.inner.control(), &signer_seeds)?;
        Ok(Self { inner: state })
    }

    /// Build the identity's DID Document as pretty-printed JSON-LD.
    fn build_document(&self) -> PyResult<String> {
        let did = anchor_did::to_did(self.inner.id());
        let document = anchor_did::build_document(&did, &self.inner);
        anchor_did::to_json_pretty(&document).map_err(value_err)
    }

    fn __repr__(&self) -> String {
        format!(
            "IdentityState(did={:?}, sequence={}, deactivated={})",
            self.did(),
            self.sequence(),
            self.deactivated()
        )
    }
}
