//! The identity state machine, exposed to JavaScript as a class.

use anchor_codec::hex;
use anchor_identity::{
    AuthorizeAssertionKey, AuthorizeDevice, CommitCredential, EventAuthorization, IdentityAction,
    IdentityEvent, IdentityState as InnerState, KeySet, PublicKey, RevokeAssertionKey,
    RevokeCredential, RevokeDevice, RotateControl, Signature, SignedIdentityEvent,
    SignedOrdinaryEvent, apply_ordinary_event, derive_assertion_key_id,
    derive_event_signature_target, derive_next_key_commitment,
};
use ed25519_dalek::Signer;
use wasm_bindgen::prelude::*;

use crate::js_error;
use crate::primitives::{
    build_keyset, load_signing_key, parse_assertion_key_id, parse_credential_hash, parse_device_id,
    parse_public_key, sign_with_signers,
};

/// A verified Anchor identity state, produced by applying signed identity events.
#[wasm_bindgen]
pub struct IdentityState {
    pub(crate) inner: InnerState,
}

#[wasm_bindgen]
impl IdentityState {
    #[wasm_bindgen(getter)]
    pub fn identity_id(&self) -> String {
        hex::encode(self.inner.id().as_bytes())
    }

    #[wasm_bindgen(getter)]
    pub fn did(&self) -> String {
        anchor_did::to_did(self.inner.id()).to_string()
    }

    #[wasm_bindgen(getter)]
    pub fn sequence(&self) -> u64 {
        self.inner.sequence().as_u64()
    }

    #[wasm_bindgen(getter)]
    pub fn deactivated(&self) -> bool {
        self.inner.is_deactivated()
    }

    #[wasm_bindgen(getter)]
    pub fn control_threshold(&self) -> u16 {
        self.inner.control().threshold()
    }

    #[wasm_bindgen(getter)]
    pub fn control_keys(&self) -> Vec<String> {
        self.inner
            .control()
            .keys()
            .iter()
            .map(|k| hex::encode(k.as_bytes()))
            .collect()
    }

    #[wasm_bindgen(getter)]
    pub fn commitment(&self) -> String {
        hex::encode(self.inner.commitment().as_bytes())
    }

    #[wasm_bindgen(getter)]
    pub fn latest_event_id(&self) -> String {
        hex::encode(self.inner.latest_event().as_bytes())
    }

    #[wasm_bindgen(getter)]
    pub fn devices(&self) -> JsValue {
        let out: Vec<Vec<String>> = self
            .inner
            .devices()
            .iter()
            .map(|(id, d)| vec![hex::encode(id.as_bytes()), hex::encode(d.key().as_bytes())])
            .collect();
        serde_wasm_bindgen::to_value(&out).expect("string serialization cannot fail")
    }

    #[wasm_bindgen(getter)]
    pub fn assertion_keys(&self) -> JsValue {
        let out: Vec<Vec<String>> = self
            .inner
            .assertion_keys()
            .iter()
            .map(|(id, k)| vec![hex::encode(id.as_bytes()), hex::encode(k.as_bytes())])
            .collect();
        serde_wasm_bindgen::to_value(&out).expect("string serialization cannot fail")
    }

    /// Rotate control keys, revealing the pre-committed set and signing with it.
    #[wasm_bindgen]
    pub fn rotate_control(
        &self,
        reveal_keys: Vec<String>,
        next_keys: Vec<String>,
        signer_seeds: Vec<String>,
        reveal_threshold: Option<u16>,
        next_threshold: Option<u16>,
    ) -> Result<IdentityState, JsValue> {
        let reveal = build_keyset(reveal_threshold, &reveal_keys).map_err(js_error)?;
        let next = build_keyset(next_threshold, &next_keys).map_err(js_error)?;
        let commitment = derive_next_key_commitment(&next).map_err(js_error)?;
        let action = IdentityAction::rotate_control(RotateControl::new(reveal.clone(), commitment));
        let state =
            build_and_apply(&self.inner, action, &reveal, &signer_seeds).map_err(js_error)?;
        Ok(IdentityState { inner: state })
    }

    /// Authorize a device key, signing with the current control keys.
    #[wasm_bindgen]
    pub fn authorize_device(
        &self,
        device_key: String,
        signer_seeds: Vec<String>,
    ) -> Result<IdentityState, JsValue> {
        let key = parse_public_key(&device_key).map_err(js_error)?;
        let action = IdentityAction::authorize_device(AuthorizeDevice::new(key));
        let state = build_and_apply(&self.inner, action, self.inner.control(), &signer_seeds)
            .map_err(js_error)?;
        Ok(IdentityState { inner: state })
    }

    /// Revoke a device by its ID, signing with the current control keys.
    #[wasm_bindgen]
    pub fn revoke_device(
        &self,
        device_id: String,
        signer_seeds: Vec<String>,
    ) -> Result<IdentityState, JsValue> {
        let id = parse_device_id(&device_id).map_err(js_error)?;
        let action = IdentityAction::revoke_device(RevokeDevice::new(id));
        let state = build_and_apply(&self.inner, action, self.inner.control(), &signer_seeds)
            .map_err(js_error)?;
        Ok(IdentityState { inner: state })
    }

    /// Authorize an assertion key for credential signing.
    #[wasm_bindgen]
    pub fn authorize_assertion_key(
        &self,
        assertion_key: String,
        signer_seeds: Vec<String>,
    ) -> Result<IdentityState, JsValue> {
        let key = parse_public_key(&assertion_key).map_err(js_error)?;
        let action = IdentityAction::authorize_assertion_key(AuthorizeAssertionKey::new(key));
        let state = build_and_apply(&self.inner, action, self.inner.control(), &signer_seeds)
            .map_err(js_error)?;
        Ok(IdentityState { inner: state })
    }

    /// Revoke an assertion key by its ID.
    #[wasm_bindgen]
    pub fn revoke_assertion_key(
        &self,
        assertion_key_id: String,
        signer_seeds: Vec<String>,
    ) -> Result<IdentityState, JsValue> {
        let id = parse_assertion_key_id(&assertion_key_id).map_err(js_error)?;
        let action = IdentityAction::revoke_assertion_key(RevokeAssertionKey::new(id));
        let state = build_and_apply(&self.inner, action, self.inner.control(), &signer_seeds)
            .map_err(js_error)?;
        Ok(IdentityState { inner: state })
    }

    /// Commit to an opaque credential hash, signing with the current control keys.
    #[wasm_bindgen]
    pub fn commit_credential(
        &self,
        credential_hash: String,
        signer_seeds: Vec<String>,
    ) -> Result<IdentityState, JsValue> {
        let hash = parse_credential_hash(&credential_hash).map_err(js_error)?;
        let action = IdentityAction::commit_credential(CommitCredential::new(hash));
        let state = build_and_apply(&self.inner, action, self.inner.control(), &signer_seeds)
            .map_err(js_error)?;
        Ok(IdentityState { inner: state })
    }

    /// Commit to an opaque credential hash, signing with an authorized assertion key.
    #[wasm_bindgen]
    pub fn commit_credential_with_assertion(
        &self,
        credential_hash: String,
        assertion_key_seed: String,
    ) -> Result<IdentityState, JsValue> {
        let hash = parse_credential_hash(&credential_hash).map_err(js_error)?;
        let action = IdentityAction::commit_credential(CommitCredential::new(hash));
        let state = build_and_apply_assertion(&self.inner, action, &assertion_key_seed)
            .map_err(js_error)?;
        Ok(IdentityState { inner: state })
    }

    /// Revoke a committed credential by its hash.
    #[wasm_bindgen]
    pub fn revoke_credential(
        &self,
        credential_hash: String,
        signer_seeds: Vec<String>,
    ) -> Result<IdentityState, JsValue> {
        let hash = parse_credential_hash(&credential_hash).map_err(js_error)?;
        let action = IdentityAction::revoke_credential(RevokeCredential::new(hash));
        let state = build_and_apply(&self.inner, action, self.inner.control(), &signer_seeds)
            .map_err(js_error)?;
        Ok(IdentityState { inner: state })
    }

    /// Permanently deactivate the identity.
    #[wasm_bindgen]
    pub fn deactivate(&self, signer_seeds: Vec<String>) -> Result<IdentityState, JsValue> {
        let action = IdentityAction::deactivate();
        let state = build_and_apply(&self.inner, action, self.inner.control(), &signer_seeds)
            .map_err(js_error)?;
        Ok(IdentityState { inner: state })
    }

    /// Build the identity's DID Document as pretty-printed JSON-LD.
    #[wasm_bindgen]
    pub fn build_document(&self) -> Result<String, JsValue> {
        let did = anchor_did::to_did(self.inner.id());
        let document = anchor_did::build_document(&did, &self.inner);
        anchor_did::to_json_pretty(&document).map_err(js_error)
    }
}

fn build_and_apply(
    state: &InnerState,
    action: IdentityAction,
    signing_control: &KeySet,
    signer_seeds: &[String],
) -> Result<InnerState, String> {
    let sequence = state
        .sequence()
        .checked_next()
        .ok_or_else(|| "sequence exhausted".to_string())?;
    let event = IdentityEvent::new(*state.id(), sequence, *state.latest_event(), action);
    let target = derive_event_signature_target(&event).map_err(|e| e.to_string())?;
    let signatures = sign_with_signers(target.as_bytes(), signing_control, signer_seeds)
        .map_err(|e| e.to_string())?;

    let signed = SignedOrdinaryEvent::new_control(event, signatures).map_err(|e| e.to_string())?;
    let identity_event = SignedIdentityEvent::ordinary(signed);
    apply_ordinary_event(state, &identity_event).map_err(|e| e.to_string())
}

fn build_and_apply_assertion(
    state: &InnerState,
    action: IdentityAction,
    assertion_seed: &str,
) -> Result<InnerState, String> {
    let sequence = state
        .sequence()
        .checked_next()
        .ok_or_else(|| "sequence exhausted".to_string())?;
    let event = IdentityEvent::new(*state.id(), sequence, *state.latest_event(), action);
    let target = derive_event_signature_target(&event).map_err(|e| e.to_string())?;

    let key = load_signing_key(assertion_seed).map_err(|e| e.to_string())?;
    let public = PublicKey::from_ed25519_bytes(key.verifying_key().to_bytes());
    let key_id = derive_assertion_key_id(&public).map_err(|e| e.to_string())?;
    let signature = Signature::from_ed25519_bytes(key.sign(target.as_bytes()).to_bytes());
    let authorization = EventAuthorization::Assertion { key_id, signature };

    let signed = SignedOrdinaryEvent::new(event, authorization).map_err(|e| e.to_string())?;
    let identity_event = SignedIdentityEvent::ordinary(signed);
    apply_ordinary_event(state, &identity_event).map_err(|e| e.to_string())
}
