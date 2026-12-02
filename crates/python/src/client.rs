//! Node-touching operations: verified query, history, resolution, and event submission.
//!
//! Each function is a blocking wrapper around the async `anchor_client` API, driven by a shared
//! Tokio runtime. They require a running CometBFT node and a genesis file for the trust root.

use std::sync::OnceLock;
use std::time::Duration;

use pyo3::prelude::*;
use pyo3::types::PyDict;

use anchor_client::{RpcClient, TrustedChain, VerificationPolicy};
use anchor_codec::hex;

use crate::identity::PyIdentityState;
use crate::primitives::{
    load_signers, load_signing_key, parse_credential_hash, parse_device_id, parse_identity_id,
    parse_public_key, value_err,
};

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| tokio::runtime::Runtime::new().expect("failed to build tokio runtime"))
}

fn trusted(genesis_path: &str) -> PyResult<TrustedChain> {
    let json = std::fs::read_to_string(genesis_path).map_err(value_err)?;
    TrustedChain::from_genesis_json(&json).map_err(value_err)
}

fn policy(max_header_age: Option<u64>, max_clock_drift: Option<u64>) -> VerificationPolicy {
    VerificationPolicy {
        max_header_age: Duration::from_secs(max_header_age.unwrap_or(300)),
        max_clock_drift: Duration::from_secs(max_clock_drift.unwrap_or(10)),
    }
}

/// Create an identity by submitting its inception to a node.
#[pyfunction]
#[pyo3(signature = (node, genesis_path, signer_seeds, next_keys, threshold = None, next_threshold = None, max_header_age = None, max_clock_drift = None))]
#[allow(clippy::too_many_arguments)]
pub fn inception(
    py: Python<'_>,
    node: &str,
    genesis_path: &str,
    signer_seeds: Vec<String>,
    next_keys: Vec<String>,
    threshold: Option<u16>,
    next_threshold: Option<u16>,
    max_header_age: Option<u64>,
    max_clock_drift: Option<u64>,
) -> PyResult<Py<PyDict>> {
    let signers = load_signers(&signer_seeds).map_err(value_err)?;
    let next_keys = next_keys
        .iter()
        .map(|k| parse_public_key(k))
        .collect::<Result<Vec<_>, _>>()
        .map_err(value_err)?;

    let client = RpcClient::new(node);
    let chain = trusted(genesis_path)?;
    let pol = policy(max_header_age, max_clock_drift);

    let (id, height) = runtime()
        .block_on(anchor_client::inception(
            &client,
            &chain,
            &pol,
            &signers,
            threshold,
            &next_keys,
            next_threshold,
        ))
        .map_err(value_err)?;

    let d = PyDict::new(py);
    d.set_item("identity_id", hex::encode(id.as_bytes()))?;
    d.set_item("did", anchor_did::to_did(&id).to_string())?;
    d.set_item("height", height)?;
    Ok(d.unbind())
}

/// Query an identity's state at the latest verifiable height, verifying header and Merkle proof.
#[pyfunction]
#[pyo3(signature = (node, genesis_path, identity_id, max_header_age = None, max_clock_drift = None))]
pub fn query(
    py: Python<'_>,
    node: &str,
    genesis_path: &str,
    identity_id: &str,
    max_header_age: Option<u64>,
    max_clock_drift: Option<u64>,
) -> PyResult<Py<PyDict>> {
    let id = parse_identity_id(identity_id).map_err(value_err)?;
    let client = RpcClient::new(node);
    let chain = trusted(genesis_path)?;
    let pol = policy(max_header_age, max_clock_drift);

    let result = runtime()
        .block_on(anchor_client::query(&client, &chain, &pol, id))
        .map_err(value_err)?;

    let d = PyDict::new(py);
    d.set_item("height", result.height)?;
    d.set_item("did", anchor_did::to_did(&id).to_string())?;
    match result.state {
        Some(state) => d.set_item("state", Py::new(py, PyIdentityState { inner: state })?)?,
        None => d.set_item("state", py.None())?,
    }
    Ok(d.unbind())
}

/// Fetch and replay an identity's full signed event history, verifying it matches proven state.
#[pyfunction]
#[pyo3(signature = (node, genesis_path, identity_id, max_header_age = None, max_clock_drift = None))]
pub fn history(
    py: Python<'_>,
    node: &str,
    genesis_path: &str,
    identity_id: &str,
    max_header_age: Option<u64>,
    max_clock_drift: Option<u64>,
) -> PyResult<Py<PyDict>> {
    let id = parse_identity_id(identity_id).map_err(value_err)?;
    let client = RpcClient::new(node);
    let chain = trusted(genesis_path)?;
    let pol = policy(max_header_age, max_clock_drift);

    let result = runtime()
        .block_on(anchor_client::history(&client, &chain, &pol, id))
        .map_err(value_err)?;

    let mut events = Vec::with_capacity(result.events.len());
    for event in &result.events {
        events.push(hex::encode(
            &anchor_codec::encode(event).map_err(value_err)?,
        ));
    }

    let d = PyDict::new(py);
    d.set_item("height", result.height)?;
    d.set_item(
        "state",
        Py::new(
            py,
            PyIdentityState {
                inner: result.state,
            },
        )?,
    )?;
    d.set_item("event_count", events.len() as u64)?;
    d.set_item("events", events)?;
    Ok(d.unbind())
}

/// Resolve a `did:feron` identifier to its DID Document, verifying the ledger state.
#[pyfunction]
#[pyo3(signature = (node, genesis_path, did, max_header_age = None, max_clock_drift = None))]
pub fn resolve(
    py: Python<'_>,
    node: &str,
    genesis_path: &str,
    did: &str,
    max_header_age: Option<u64>,
    max_clock_drift: Option<u64>,
) -> PyResult<Py<PyDict>> {
    let client = RpcClient::new(node);
    let chain = trusted(genesis_path)?;
    let pol = policy(max_header_age, max_clock_drift);

    let result = runtime()
        .block_on(anchor_did::resolve(&client, &chain, &pol, did))
        .map_err(value_err)?;

    let d = PyDict::new(py);
    match result {
        anchor_did::Resolution::Found { document, height } => {
            d.set_item("status", "found")?;
            d.set_item("height", height)?;
            d.set_item(
                "document",
                anchor_did::to_json_pretty(&document).map_err(value_err)?,
            )?;
        }
        anchor_did::Resolution::Deactivated { height } => {
            d.set_item("status", "deactivated")?;
            d.set_item("height", height)?;
        }
        anchor_did::Resolution::NotFound { height } => {
            d.set_item("status", "not_found")?;
            d.set_item("height", height)?;
        }
    }
    Ok(d.unbind())
}

/// Rotate an identity's control keys on-ledger, signing with the revealed set.
#[pyfunction]
#[pyo3(signature = (node, genesis_path, identity_id, signer_seeds, reveal_keys, next_keys, reveal_threshold = None, next_threshold = None, max_header_age = None, max_clock_drift = None))]
#[allow(clippy::too_many_arguments)]
pub fn rotate_control(
    node: &str,
    genesis_path: &str,
    identity_id: &str,
    signer_seeds: Vec<String>,
    reveal_keys: Vec<String>,
    next_keys: Vec<String>,
    reveal_threshold: Option<u16>,
    next_threshold: Option<u16>,
    max_header_age: Option<u64>,
    max_clock_drift: Option<u64>,
) -> PyResult<u64> {
    let id = parse_identity_id(identity_id).map_err(value_err)?;
    let signers = load_signers(&signer_seeds).map_err(value_err)?;
    let reveal_keys = reveal_keys
        .iter()
        .map(|k| parse_public_key(k))
        .collect::<Result<Vec<_>, _>>()
        .map_err(value_err)?;
    let next_keys = next_keys
        .iter()
        .map(|k| parse_public_key(k))
        .collect::<Result<Vec<_>, _>>()
        .map_err(value_err)?;

    let client = RpcClient::new(node);
    let chain = trusted(genesis_path)?;
    let pol = policy(max_header_age, max_clock_drift);

    runtime()
        .block_on(anchor_client::rotate_control(
            &client,
            &chain,
            &pol,
            id,
            &signers,
            &reveal_keys,
            reveal_threshold,
            &next_keys,
            next_threshold,
        ))
        .map_err(value_err)
}

/// Authorize a device key on-ledger.
#[pyfunction]
#[pyo3(signature = (node, genesis_path, identity_id, signer_seeds, device_key, max_header_age = None, max_clock_drift = None))]
pub fn authorize_device(
    node: &str,
    genesis_path: &str,
    identity_id: &str,
    signer_seeds: Vec<String>,
    device_key: &str,
    max_header_age: Option<u64>,
    max_clock_drift: Option<u64>,
) -> PyResult<u64> {
    let id = parse_identity_id(identity_id).map_err(value_err)?;
    let signers = load_signers(&signer_seeds).map_err(value_err)?;
    let device_key = parse_public_key(device_key).map_err(value_err)?;
    let client = RpcClient::new(node);
    let chain = trusted(genesis_path)?;
    let pol = policy(max_header_age, max_clock_drift);

    runtime()
        .block_on(anchor_client::authorize_device(
            &client, &chain, &pol, id, &signers, device_key,
        ))
        .map_err(value_err)
}

/// Revoke a device key on-ledger.
#[pyfunction]
#[pyo3(signature = (node, genesis_path, identity_id, signer_seeds, device_id, max_header_age = None, max_clock_drift = None))]
pub fn revoke_device(
    node: &str,
    genesis_path: &str,
    identity_id: &str,
    signer_seeds: Vec<String>,
    device_id: &str,
    max_header_age: Option<u64>,
    max_clock_drift: Option<u64>,
) -> PyResult<u64> {
    let id = parse_identity_id(identity_id).map_err(value_err)?;
    let signers = load_signers(&signer_seeds).map_err(value_err)?;
    let device_id = parse_device_id(device_id).map_err(value_err)?;
    let client = RpcClient::new(node);
    let chain = trusted(genesis_path)?;
    let pol = policy(max_header_age, max_clock_drift);

    runtime()
        .block_on(anchor_client::revoke_device(
            &client, &chain, &pol, id, &signers, device_id,
        ))
        .map_err(value_err)
}

/// Authorize an assertion key on-ledger.
#[pyfunction]
#[pyo3(signature = (node, genesis_path, identity_id, signer_seeds, assertion_key, max_header_age = None, max_clock_drift = None))]
pub fn authorize_assertion_key(
    node: &str,
    genesis_path: &str,
    identity_id: &str,
    signer_seeds: Vec<String>,
    assertion_key: &str,
    max_header_age: Option<u64>,
    max_clock_drift: Option<u64>,
) -> PyResult<u64> {
    let id = parse_identity_id(identity_id).map_err(value_err)?;
    let signers = load_signers(&signer_seeds).map_err(value_err)?;
    let assertion_key = parse_public_key(assertion_key).map_err(value_err)?;
    let client = RpcClient::new(node);
    let chain = trusted(genesis_path)?;
    let pol = policy(max_header_age, max_clock_drift);

    runtime()
        .block_on(anchor_client::authorize_assertion_key(
            &client,
            &chain,
            &pol,
            id,
            &signers,
            assertion_key,
        ))
        .map_err(value_err)
}

/// Revoke an assertion key on-ledger.
#[pyfunction]
#[pyo3(signature = (node, genesis_path, identity_id, signer_seeds, assertion_key_id, max_header_age = None, max_clock_drift = None))]
pub fn revoke_assertion_key(
    node: &str,
    genesis_path: &str,
    identity_id: &str,
    signer_seeds: Vec<String>,
    assertion_key_id: &str,
    max_header_age: Option<u64>,
    max_clock_drift: Option<u64>,
) -> PyResult<u64> {
    let id = parse_identity_id(identity_id).map_err(value_err)?;
    let signers = load_signers(&signer_seeds).map_err(value_err)?;
    let assertion_key_id =
        crate::primitives::parse_assertion_key_id(assertion_key_id).map_err(value_err)?;
    let client = RpcClient::new(node);
    let chain = trusted(genesis_path)?;
    let pol = policy(max_header_age, max_clock_drift);

    runtime()
        .block_on(anchor_client::revoke_assertion_key(
            &client,
            &chain,
            &pol,
            id,
            &signers,
            assertion_key_id,
        ))
        .map_err(value_err)
}

/// Commit a credential hash on-ledger.
#[pyfunction]
#[pyo3(signature = (node, genesis_path, identity_id, signer_seeds, credential_hash, max_header_age = None, max_clock_drift = None))]
pub fn commit_credential(
    node: &str,
    genesis_path: &str,
    identity_id: &str,
    signer_seeds: Vec<String>,
    credential_hash: &str,
    max_header_age: Option<u64>,
    max_clock_drift: Option<u64>,
) -> PyResult<u64> {
    let id = parse_identity_id(identity_id).map_err(value_err)?;
    let signers = load_signers(&signer_seeds).map_err(value_err)?;
    let credential = parse_credential_hash(credential_hash).map_err(value_err)?;
    let client = RpcClient::new(node);
    let chain = trusted(genesis_path)?;
    let pol = policy(max_header_age, max_clock_drift);

    runtime()
        .block_on(anchor_client::commit_credential(
            &client, &chain, &pol, id, &signers, credential,
        ))
        .map_err(value_err)
}

/// Commit a credential hash on-ledger, signing with an authorized assertion key.
#[pyfunction]
#[pyo3(signature = (node, genesis_path, identity_id, assertion_key_seed, credential_hash, max_header_age = None, max_clock_drift = None))]
pub fn commit_credential_with_assertion(
    node: &str,
    genesis_path: &str,
    identity_id: &str,
    assertion_key_seed: &str,
    credential_hash: &str,
    max_header_age: Option<u64>,
    max_clock_drift: Option<u64>,
) -> PyResult<u64> {
    let id = parse_identity_id(identity_id).map_err(value_err)?;
    let signer = load_signing_key(assertion_key_seed).map_err(value_err)?;
    let credential = parse_credential_hash(credential_hash).map_err(value_err)?;
    let client = RpcClient::new(node);
    let chain = trusted(genesis_path)?;
    let pol = policy(max_header_age, max_clock_drift);

    runtime()
        .block_on(anchor_client::commit_credential_with_assertion(
            &client, &chain, &pol, id, &signer, credential,
        ))
        .map_err(value_err)
}

/// Revoke a credential hash on-ledger.
#[pyfunction]
#[pyo3(signature = (node, genesis_path, identity_id, signer_seeds, credential_hash, max_header_age = None, max_clock_drift = None))]
pub fn revoke_credential(
    node: &str,
    genesis_path: &str,
    identity_id: &str,
    signer_seeds: Vec<String>,
    credential_hash: &str,
    max_header_age: Option<u64>,
    max_clock_drift: Option<u64>,
) -> PyResult<u64> {
    let id = parse_identity_id(identity_id).map_err(value_err)?;
    let signers = load_signers(&signer_seeds).map_err(value_err)?;
    let credential = parse_credential_hash(credential_hash).map_err(value_err)?;
    let client = RpcClient::new(node);
    let chain = trusted(genesis_path)?;
    let pol = policy(max_header_age, max_clock_drift);

    runtime()
        .block_on(anchor_client::revoke_credential(
            &client, &chain, &pol, id, &signers, credential,
        ))
        .map_err(value_err)
}

/// Deactivate an identity on-ledger.
#[pyfunction]
#[pyo3(signature = (node, genesis_path, identity_id, signer_seeds, max_header_age = None, max_clock_drift = None))]
pub fn deactivate(
    node: &str,
    genesis_path: &str,
    identity_id: &str,
    signer_seeds: Vec<String>,
    max_header_age: Option<u64>,
    max_clock_drift: Option<u64>,
) -> PyResult<u64> {
    let id = parse_identity_id(identity_id).map_err(value_err)?;
    let signers = load_signers(&signer_seeds).map_err(value_err)?;
    let client = RpcClient::new(node);
    let chain = trusted(genesis_path)?;
    let pol = policy(max_header_age, max_clock_drift);

    runtime()
        .block_on(anchor_client::deactivate(
            &client, &chain, &pol, id, &signers,
        ))
        .map_err(value_err)
}

#[cfg(test)]
#[path = "client_tests.rs"]
mod tests;
