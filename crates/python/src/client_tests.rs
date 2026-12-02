use super::*;
use anchor_commitment::Jmt;
use anchor_identity::{
    AuthorizeAssertionKey, CredentialHash, IdentityAction, IdentityEvent, IdentityId,
    SignedIdentityEvent, SignedOrdinaryEvent, apply_ordinary_event, derive_event_signature_target,
};
use anchor_proof::IdentityStateProof;
use anyhow::Result;
use base64::prelude::*;
use jmt::{KeyHash, mock::MockTreeStore};
use mockito::{Matcher, Server};
use serde_json::json;

fn trusted_chain() -> Result<TrustedChain> {
    Ok(TrustedChain::from_genesis_json(include_str!(
        "../../../vectors/devnet-genesis.json"
    ))?)
}

fn permissive() -> VerificationPolicy {
    VerificationPolicy {
        max_header_age: Duration::from_secs(60 * 60 * 24 * 365 * 100),
        max_clock_drift: Duration::from_secs(60 * 60 * 24 * 365 * 100),
    }
}

fn signed_header() -> serde_json::Value {
    serde_json::from_str(include_str!("../../../vectors/signed-header.json")).unwrap()
}

fn header_height() -> u64 {
    signed_header()["header"]["height"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap()
}

fn commit_response() -> String {
    json!({
        "jsonrpc": "2.0", "id": -1,
        "result": { "signed_header": signed_header(), "canonical": false }
    })
    .to_string()
}

fn nonexistent_response(id: IdentityId, height: u64) -> Result<String> {
    let store = MockTreeStore::new(true);
    let tree = Jmt::<_>::new(&store);
    let (_root, batch) = tree.put_value_set(Vec::new(), 0)?;
    store.write_tree_update_batch(batch)?;
    let (_, proof) = tree.get_with_proof(KeyHash(id.to_bytes()), 0)?;
    let bytes = IdentityStateProof::new(proof).to_bytes()?;

    Ok(json!({
        "jsonrpc": "2.0", "id": -1,
        "result": { "response": {
            "code": 0, "log": "", "value": "",
            "proofOps": { "ops": [{ "data": BASE64_STANDARD.encode(bytes) }] },
            "height": height.to_string()
        } }
    })
    .to_string())
}

#[test]
fn query_verifies_nonexistence_through_the_shared_runtime() -> Result<()> {
    let id = IdentityId::from_bytes([0x42; 32]);
    let trusted = trusted_chain()?;
    let policy = permissive();

    runtime().block_on(async {
        let mut server = Server::new_async().await;
        let commit = server
            .mock("GET", "/commit")
            .match_query(Matcher::Any)
            .with_body(commit_response())
            .create_async()
            .await;
        let query = server
            .mock("GET", "/abci_query")
            .match_query(Matcher::Any)
            .with_body(nonexistent_response(id, header_height() - 1)?)
            .create_async()
            .await;
        let client = RpcClient::new(server.url());

        let result = anchor_client::query(&client, &trusted, &policy, id).await?;

        assert!(result.state.is_none());
        commit.assert_async().await;
        query.assert_async().await;

        Ok::<(), anyhow::Error>(())
    })
}

#[test]
fn inception_submits_and_returns_height() -> Result<()> {
    let signer = anchor_testing::signing_key(0x11);
    let next = anchor_identity::PublicKey::from_ed25519_bytes(
        anchor_testing::signing_key(0x22).verifying_key().to_bytes(),
    );
    let trusted = trusted_chain()?;
    let policy = permissive();

    runtime().block_on(async {
        let mut server = Server::new_async().await;
        let broadcast = server
            .mock("GET", "/broadcast_tx_commit")
            .match_query(Matcher::Any)
            .with_body(
                json!({
                    "jsonrpc": "2.0", "id": -1,
                    "result": {
                        "check_tx": { "code": 0, "log": "" },
                        "tx_result": { "code": 0, "log": "" },
                        "height": "42"
                    }
                })
                .to_string(),
            )
            .create_async()
            .await;
        let client = RpcClient::new(server.url());

        let (id, height) =
            anchor_client::inception(&client, &trusted, &policy, &[signer], None, &[next], None)
                .await?;

        assert_eq!(height, 42);
        assert_eq!(id.to_bytes().len(), 32);
        broadcast.assert_async().await;

        Ok::<(), anyhow::Error>(())
    })
}

#[test]
fn commit_credential_with_assertion_submits_and_returns_height() -> Result<()> {
    let control = anchor_testing::signing_key(0x11);
    let assertion = anchor_testing::signing_key(0x33);
    let assertion_public = anchor_testing::control_key(&assertion);
    let genesis = anchor_testing::genesis_state(&control, 0x22)?;
    let id = *genesis.id();

    // Authorize the assertion key with a control-signed event.
    let authorize_action =
        IdentityAction::authorize_assertion_key(AuthorizeAssertionKey::new(assertion_public));
    let authorize_event = IdentityEvent::new(
        id,
        genesis.sequence().checked_next().unwrap(),
        *genesis.latest_event(),
        authorize_action,
    );
    let authorize_target = derive_event_signature_target(&authorize_event)?;
    let authorize_sig = anchor_testing::sign(0, &control, authorize_target.as_bytes());
    let authorize_signed = SignedOrdinaryEvent::new_control(authorize_event, vec![authorize_sig])?;
    let state = apply_ordinary_event(&genesis, &SignedIdentityEvent::ordinary(authorize_signed))?;

    let state_value = BASE64_STANDARD.encode(anchor_codec::encode(&state)?);
    let credential = CredentialHash::from_bytes([0x44; 32]);
    let trusted = trusted_chain()?;
    let policy = permissive();

    runtime().block_on(async {
        let mut server = Server::new_async().await;
        let query = server
            .mock("GET", "/abci_query")
            .match_query(Matcher::Any)
            .with_body(
                json!({
                    "jsonrpc": "2.0", "id": -1,
                    "result": { "response": {
                        "code": 0, "log": "", "value": state_value,
                        "proofOps": { "ops": [] },
                        "height": "0"
                    } }
                })
                .to_string(),
            )
            .create_async()
            .await;
        let broadcast = server
            .mock("GET", "/broadcast_tx_commit")
            .match_query(Matcher::Any)
            .with_body(
                json!({
                    "jsonrpc": "2.0", "id": -1,
                    "result": {
                        "check_tx": { "code": 0, "log": "" },
                        "tx_result": { "code": 0, "log": "" },
                        "height": "42"
                    }
                })
                .to_string(),
            )
            .create_async()
            .await;
        let client = RpcClient::new(server.url());

        let height = anchor_client::commit_credential_with_assertion(
            &client, &trusted, &policy, id, &assertion, credential,
        )
        .await?;

        assert_eq!(height, 42);
        query.assert_async().await;
        broadcast.assert_async().await;
        Ok::<(), anyhow::Error>(())
    })
}
