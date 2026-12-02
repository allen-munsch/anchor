//! Python bindings for Anchor — the Feron ID distributed identity ledger.

mod client;
mod identity;
mod primitives;

use pyo3::prelude::*;

#[pymodule]
fn _anchor(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<identity::PyIdentityState>()?;

    // Offline identity primitives.
    m.add_function(wrap_pyfunction!(identity::keygen, m)?)?;
    m.add_function(wrap_pyfunction!(identity::public_key, m)?)?;
    m.add_function(wrap_pyfunction!(identity::sign, m)?)?;
    m.add_function(wrap_pyfunction!(identity::prepare_inception, m)?)?;
    m.add_function(wrap_pyfunction!(identity::verify_inception, m)?)?;
    m.add_function(wrap_pyfunction!(identity::apply_inception, m)?)?;
    m.add_function(wrap_pyfunction!(identity::derive_device_id, m)?)?;
    m.add_function(wrap_pyfunction!(identity::derive_assertion_key_id, m)?)?;
    m.add_function(wrap_pyfunction!(identity::to_did, m)?)?;
    m.add_function(wrap_pyfunction!(identity::parse_did, m)?)?;

    // Node-touching client operations.
    m.add_function(wrap_pyfunction!(client::inception, m)?)?;
    m.add_function(wrap_pyfunction!(client::query, m)?)?;
    m.add_function(wrap_pyfunction!(client::history, m)?)?;
    m.add_function(wrap_pyfunction!(client::resolve, m)?)?;
    m.add_function(wrap_pyfunction!(client::rotate_control, m)?)?;
    m.add_function(wrap_pyfunction!(client::authorize_device, m)?)?;
    m.add_function(wrap_pyfunction!(client::revoke_device, m)?)?;
    m.add_function(wrap_pyfunction!(client::authorize_assertion_key, m)?)?;
    m.add_function(wrap_pyfunction!(client::revoke_assertion_key, m)?)?;
    m.add_function(wrap_pyfunction!(client::commit_credential, m)?)?;
    m.add_function(wrap_pyfunction!(
        client::commit_credential_with_assertion,
        m
    )?)?;
    m.add_function(wrap_pyfunction!(client::revoke_credential, m)?)?;
    m.add_function(wrap_pyfunction!(client::deactivate, m)?)?;

    Ok(())
}
