use anchor_wasm::*;
use wasm_bindgen_test::wasm_bindgen_test;

#[derive(serde::Deserialize)]
struct Keypair {
    seed: String,
    public_key: String,
}

#[derive(serde::Deserialize)]
struct InceptionPrep {
    identity_id: String,
    did: String,
    signing_target: String,
}

fn kp(value: JsValue) -> Keypair {
    serde_wasm_bindgen::from_value(value).unwrap()
}

fn setup() -> (IdentityState, Keypair, Keypair) {
    let ctrl = kp(keygen().unwrap());
    let nxt = kp(keygen().unwrap());
    let state = apply_inception(
        vec![ctrl.public_key.clone()],
        vec![nxt.public_key.clone()],
        vec![ctrl.seed.clone()],
        None,
        None,
    )
    .unwrap();
    (state, ctrl, nxt)
}

#[wasm_bindgen_test]
fn keygen_and_public_key_round_trip() {
    let k = kp(keygen().unwrap());
    assert_eq!(k.seed.len(), 64);
    assert_eq!(k.public_key.len(), 64);
    assert_eq!(public_key(&k.seed).unwrap(), k.public_key);
}

#[wasm_bindgen_test]
fn sign_produces_64_byte_signature() {
    let k = kp(keygen().unwrap());
    let sig = sign(&k.seed, &"00".repeat(32)).unwrap();
    assert_eq!(sig.len(), 128);
}

#[wasm_bindgen_test]
fn prepare_sign_verify_round_trip() {
    let ctrl = kp(keygen().unwrap());
    let nxt = kp(keygen().unwrap());
    let prep: InceptionPrep = serde_wasm_bindgen::from_value(
        prepare_inception(
            vec![ctrl.public_key.clone()],
            vec![nxt.public_key.clone()],
            None,
            None,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(prep.did.starts_with("did:feron:"));

    let sig = sign(&ctrl.seed, &prep.signing_target).unwrap();
    let vid = verify_inception(
        vec![ctrl.public_key.clone()],
        vec![nxt.public_key.clone()],
        vec![0],
        vec![sig],
        None,
        None,
    )
    .unwrap();
    assert_eq!(vid, prep.identity_id);
}

#[wasm_bindgen_test]
fn verify_inception_rejects_wrong_signer() {
    let ctrl = kp(keygen().unwrap());
    let nxt = kp(keygen().unwrap());
    let other = kp(keygen().unwrap());
    let prep: InceptionPrep = serde_wasm_bindgen::from_value(
        prepare_inception(
            vec![ctrl.public_key.clone()],
            vec![nxt.public_key.clone()],
            None,
            None,
        )
        .unwrap(),
    )
    .unwrap();
    let sig = sign(&other.seed, &prep.signing_target).unwrap();
    assert!(
        verify_inception(
            vec![ctrl.public_key.clone()],
            vec![nxt.public_key.clone()],
            vec![0],
            vec![sig],
            None,
            None,
        )
        .is_err()
    );
}

#[wasm_bindgen_test]
fn did_round_trip() {
    let (state, _ctrl, _nxt) = setup();
    let id = state.identity_id();
    assert_eq!(to_did(&id).unwrap(), state.did());
    assert_eq!(parse_did(&state.did()).unwrap(), id);
}

#[wasm_bindgen_test]
fn parse_did_rejects_foreign_method() {
    assert!(parse_did("did:web:example.com").is_err());
}

#[wasm_bindgen_test]
fn apply_inception_builds_genesis_state() {
    let (state, ctrl, _nxt) = setup();
    assert_eq!(state.sequence(), 0);
    assert!(!state.deactivated());
    assert_eq!(state.control_threshold(), 1);
    assert_eq!(state.control_keys(), vec![ctrl.public_key.clone()]);
    assert!(state.did().starts_with("did:feron:"));
    assert_eq!(state.identity_id(), parse_did(&state.did()).unwrap());
    let devices: Vec<Vec<String>> = serde_wasm_bindgen::from_value(state.devices()).unwrap();
    assert!(devices.is_empty());
    let keys: Vec<Vec<String>> = serde_wasm_bindgen::from_value(state.assertion_keys()).unwrap();
    assert!(keys.is_empty());
}

#[wasm_bindgen_test]
fn full_lifecycle_advances_sequence() {
    let (state, ctrl, _nxt) = setup();

    let device = kp(keygen().unwrap());
    let state = state
        .authorize_device(device.public_key.clone(), vec![ctrl.seed.clone()])
        .unwrap();
    assert_eq!(state.sequence(), 1);
    let devices: Vec<Vec<String>> = serde_wasm_bindgen::from_value(state.devices()).unwrap();
    assert_eq!(
        devices,
        vec![vec![
            derive_device_id(&device.public_key).unwrap(),
            device.public_key.clone()
        ]]
    );

    let assertion = kp(keygen().unwrap());
    let state = state
        .authorize_assertion_key(assertion.public_key.clone(), vec![ctrl.seed.clone()])
        .unwrap();
    assert_eq!(state.sequence(), 2);
    let keys: Vec<Vec<String>> = serde_wasm_bindgen::from_value(state.assertion_keys()).unwrap();
    assert_eq!(
        keys,
        vec![vec![
            derive_assertion_key_id(&assertion.public_key).unwrap(),
            assertion.public_key.clone()
        ]]
    );

    // commit a credential signed by the authorized assertion key
    let state = state
        .commit_credential_with_assertion("11".repeat(32), assertion.seed.clone())
        .unwrap();
    assert_eq!(state.sequence(), 3);

    // control-key-signed commitment still works
    let state = state
        .commit_credential("22".repeat(32), vec![ctrl.seed.clone()])
        .unwrap();
    assert_eq!(state.sequence(), 4);

    let state = state
        .revoke_credential("22".repeat(32), vec![ctrl.seed.clone()])
        .unwrap();
    assert_eq!(state.sequence(), 5);

    let state = state
        .revoke_device(
            derive_device_id(&device.public_key).unwrap(),
            vec![ctrl.seed.clone()],
        )
        .unwrap();
    assert_eq!(state.sequence(), 6);
    let devices: Vec<Vec<String>> = serde_wasm_bindgen::from_value(state.devices()).unwrap();
    assert!(devices.is_empty());

    let state = state.deactivate(vec![ctrl.seed.clone()]).unwrap();
    assert_eq!(state.sequence(), 7);
    assert!(state.deactivated());
}

#[wasm_bindgen_test]
fn commit_credential_with_assertion_requires_authorized_key() {
    let (state, _ctrl, _nxt) = setup();
    let assertion = kp(keygen().unwrap());
    assert!(
        state
            .commit_credential_with_assertion("11".repeat(32), assertion.seed)
            .is_err()
    );
}

#[wasm_bindgen_test]
fn rotate_control_transfers_control() {
    let (state, ctrl, nxt) = setup();
    let next2 = kp(keygen().unwrap());
    let state = state
        .rotate_control(
            vec![nxt.public_key.clone()],
            vec![next2.public_key.clone()],
            vec![nxt.seed.clone()],
            None,
            None,
        )
        .unwrap();
    assert_eq!(state.control_keys(), vec![nxt.public_key.clone()]);

    // the old control key can no longer sign events
    let device = kp(keygen().unwrap());
    assert!(
        state
            .authorize_device(device.public_key.clone(), vec![ctrl.seed.clone()])
            .is_err()
    );

    // the new control key can
    let state = state
        .authorize_device(device.public_key.clone(), vec![nxt.seed.clone()])
        .unwrap();
    assert_eq!(state.sequence(), 2);
}

#[wasm_bindgen_test]
fn multi_key_threshold() {
    let a = kp(keygen().unwrap());
    let b = kp(keygen().unwrap());
    let c = kp(keygen().unwrap());
    let nxt = kp(keygen().unwrap());
    let ctrl_keys = vec![
        a.public_key.clone(),
        b.public_key.clone(),
        c.public_key.clone(),
    ];

    let state = apply_inception(
        ctrl_keys.clone(),
        vec![nxt.public_key.clone()],
        vec![a.seed.clone(), b.seed.clone()],
        Some(2),
        None,
    )
    .unwrap();
    assert_eq!(state.control_threshold(), 2);
    assert_eq!(state.control_keys().len(), 3);

    // one signature is not enough
    assert!(
        apply_inception(
            ctrl_keys.clone(),
            vec![nxt.public_key.clone()],
            vec![a.seed.clone()],
            Some(2),
            None,
        )
        .is_err()
    );

    // two are
    let state2 = apply_inception(
        ctrl_keys,
        vec![nxt.public_key.clone()],
        vec![a.seed.clone(), c.seed.clone()],
        Some(2),
        None,
    )
    .unwrap();
    assert_eq!(state2.identity_id(), state.identity_id());
}

#[wasm_bindgen_test]
fn deactivated_identity_rejects_events() {
    let (state, ctrl, _nxt) = setup();
    let state = state.deactivate(vec![ctrl.seed.clone()]).unwrap();
    let device = kp(keygen().unwrap());
    assert!(
        state
            .authorize_device(device.public_key, vec![ctrl.seed.clone()])
            .is_err()
    );
}

#[wasm_bindgen_test]
fn build_document_lists_assertion_keys() {
    let (state, ctrl, _nxt) = setup();
    let assertion = kp(keygen().unwrap());
    let state = state
        .authorize_assertion_key(assertion.public_key.clone(), vec![ctrl.seed.clone()])
        .unwrap();

    let doc: serde_json::Value = serde_json::from_str(&state.build_document().unwrap()).unwrap();
    let methods = doc["verificationMethod"].as_array().unwrap();
    assert_eq!(methods.len(), 2);

    let prefix = format!("{}#assertion-", state.did());
    let assertion_methods = methods
        .iter()
        .filter(|m| m["id"].as_str().unwrap().starts_with(&prefix))
        .count();
    assert_eq!(assertion_methods, 1);
}
