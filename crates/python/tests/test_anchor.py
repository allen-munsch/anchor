"""Tests for the Anchor Python bindings.

Offline tests exercise the full KERI identity lifecycle without a ledger. The
verified-read path (Merkle proofs against a signed header) and submission
happy-path are covered by Rust tests in the crate (mockito + the vectors/).
"""

import json
from pathlib import Path

import pytest

import anchor


REPO_ROOT = Path(__file__).resolve().parents[3]
GENESIS = REPO_ROOT / "vectors" / "devnet-genesis.json"


# ── helpers ────────────────────────────────────────────────────────────────


def _setup(control=None):
    """Create an identity: returns (state, control, next)."""
    ctrl = control or anchor.keygen()
    nxt = anchor.keygen()
    state = anchor.apply_inception([ctrl["public_key"]], [nxt["public_key"]], [ctrl["seed"]])
    return state, ctrl, nxt


# ── keys and signing ───────────────────────────────────────────────────────


def test_keygen_and_public_key_round_trip():
    k = anchor.keygen()
    assert len(k["seed"]) == 64
    assert len(k["public_key"]) == 64
    assert anchor.public_key(k["seed"]) == k["public_key"]


def test_sign_produces_64_byte_signature():
    k = anchor.keygen()
    sig = anchor.sign(k["seed"], "00" * 32)
    assert len(sig) == 128


def test_public_key_rejects_bad_seed():
    with pytest.raises(ValueError):
        anchor.public_key("zz")


# ── inception + DID ────────────────────────────────────────────────────────


def test_prepare_sign_verify_round_trip():
    ctrl = anchor.keygen()
    nxt = anchor.keygen()
    prep = anchor.prepare_inception([ctrl["public_key"]], [nxt["public_key"]])
    assert prep["did"].startswith("did:feron:")

    sig = anchor.sign(ctrl["seed"], prep["signing_target"])
    vid = anchor.verify_inception([ctrl["public_key"]], [nxt["public_key"]], [(0, sig)])
    assert vid == prep["identity_id"]


def test_verify_inception_rejects_wrong_signer():
    ctrl = anchor.keygen()
    nxt = anchor.keygen()
    other = anchor.keygen()
    prep = anchor.prepare_inception([ctrl["public_key"]], [nxt["public_key"]])
    sig = anchor.sign(other["seed"], prep["signing_target"])
    with pytest.raises(ValueError):
        anchor.verify_inception([ctrl["public_key"]], [nxt["public_key"]], [(0, sig)])


def test_did_round_trip():
    ctrl = anchor.keygen()
    nxt = anchor.keygen()
    prep = anchor.prepare_inception([ctrl["public_key"]], [nxt["public_key"]])
    assert anchor.to_did(prep["identity_id"]) == prep["did"]
    assert anchor.parse_did(prep["did"]) == prep["identity_id"]


def test_parse_did_rejects_foreign_method():
    with pytest.raises(ValueError):
        anchor.parse_did("did:web:example.com")


# ── the identity state machine ─────────────────────────────────────────────


def test_apply_inception_builds_genesis_state():
    state, ctrl, nxt = _setup()
    assert state.sequence == 0
    assert not state.deactivated
    assert state.control_threshold == 1
    assert state.control_keys == [ctrl["public_key"]]
    assert state.did.startswith("did:feron:")
    assert state.identity_id == anchor.parse_did(state.did)
    assert state.devices == []
    assert state.assertion_keys == []


def test_full_lifecycle_advances_sequence():
    state, ctrl, nxt = _setup()

    device = anchor.keygen()
    state = state.authorize_device(device["public_key"], [ctrl["seed"]])
    assert state.sequence == 1
    assert state.devices == [
        (anchor.derive_device_id(device["public_key"]), device["public_key"])
    ]

    assertion = anchor.keygen()
    state = state.authorize_assertion_key(assertion["public_key"], [ctrl["seed"]])
    assert state.sequence == 2
    assert state.assertion_keys == [
        (anchor.derive_assertion_key_id(assertion["public_key"]), assertion["public_key"])
    ]

    # commit a credential signed by the authorized assertion key
    state = state.commit_credential_with_assertion("11" * 32, assertion["seed"])
    assert state.sequence == 3

    # control-key-signed commitment still works
    state = state.commit_credential("22" * 32, [ctrl["seed"]])
    assert state.sequence == 4

    state = state.revoke_credential("22" * 32, [ctrl["seed"]])
    assert state.sequence == 5

    state = state.revoke_device(anchor.derive_device_id(device["public_key"]), [ctrl["seed"]])
    assert state.sequence == 6
    assert state.devices == []

    state = state.deactivate([ctrl["seed"]])
    assert state.sequence == 7
    assert state.deactivated


def test_commit_credential_with_assertion_requires_authorized_key():
    state, ctrl, nxt = _setup()
    assertion = anchor.keygen()  # never authorized
    with pytest.raises(ValueError):
        state.commit_credential_with_assertion("11" * 32, assertion["seed"])


def test_rotate_control_transfers_control():
    state, ctrl, nxt = _setup()

    next2 = anchor.keygen()
    state = state.rotate_control([nxt["public_key"]], [next2["public_key"]], [nxt["seed"]])
    assert state.control_keys == [nxt["public_key"]]

    # the old control key can no longer sign events
    with pytest.raises(ValueError):
        state.authorize_device(anchor.keygen()["public_key"], [ctrl["seed"]])

    # the new control key can
    state = state.authorize_device(anchor.keygen()["public_key"], [nxt["seed"]])
    assert state.sequence == 2


def test_multi_key_threshold():
    a, b, c = anchor.keygen(), anchor.keygen(), anchor.keygen()
    nxt = anchor.keygen()
    state = anchor.apply_inception(
        [a["public_key"], b["public_key"], c["public_key"]],
        [nxt["public_key"]],
        [a["seed"], b["seed"]],
        threshold=2,
    )
    assert state.control_threshold == 2
    assert len(state.control_keys) == 3

    # one signature is not enough
    with pytest.raises(ValueError):
        anchor.apply_inception(
            [a["public_key"], b["public_key"], c["public_key"]],
            [nxt["public_key"]],
            [a["seed"]],
            threshold=2,
        )

    # two are
    state2 = anchor.apply_inception(
        [a["public_key"], b["public_key"], c["public_key"]],
        [nxt["public_key"]],
        [a["seed"], c["seed"]],
        threshold=2,
    )
    assert state2.identity_id == state.identity_id


def test_deactivated_identity_rejects_events():
    state, ctrl, nxt = _setup()
    state = state.deactivate([ctrl["seed"]])
    with pytest.raises(ValueError):
        state.authorize_device(anchor.keygen()["public_key"], [ctrl["seed"]])


def test_duplicate_device_rejected():
    state, ctrl, nxt = _setup()
    device = anchor.keygen()
    state = state.authorize_device(device["public_key"], [ctrl["seed"]])
    with pytest.raises(ValueError):
        state.authorize_device(device["public_key"], [ctrl["seed"]])


def test_revoke_unknown_device_rejected():
    state, ctrl, nxt = _setup()
    with pytest.raises(ValueError):
        state.revoke_device("00" * 32, [ctrl["seed"]])


def test_wrong_signer_rejected():
    state, ctrl, nxt = _setup()
    impostor = anchor.keygen()
    with pytest.raises(ValueError):
        state.authorize_device(anchor.keygen()["public_key"], [impostor["seed"]])


# ── DID documents ──────────────────────────────────────────────────────────


def test_build_document_is_valid_json_ld():
    state, ctrl, nxt = _setup()
    doc = json.loads(state.build_document())
    assert doc["id"] == state.did
    assert "verificationMethod" in doc
    assert len(doc["verificationMethod"]) == 1  # the single control key


def test_build_document_lists_assertion_keys():
    state, ctrl, nxt = _setup()
    assertion = anchor.keygen()
    state = state.authorize_assertion_key(assertion["public_key"], [ctrl["seed"]])
    doc = json.loads(state.build_document())
    methods = doc["verificationMethod"]
    assert len(methods) == 2  # control key + assertion key
    assertion_methods = [m for m in methods if m["id"].startswith(state.did + "#assertion-")]
    assert len(assertion_methods) == 1


# ── derivation ─────────────────────────────────────────────────────────────


def test_derive_ids_are_stable():
    device = anchor.keygen()
    assert anchor.derive_device_id(device["public_key"]) == anchor.derive_device_id(
        device["public_key"]
    )
    assert anchor.derive_assertion_key_id(device["public_key"]) == anchor.derive_assertion_key_id(
        device["public_key"]
    )
    assert anchor.derive_device_id(device["public_key"]) != anchor.derive_assertion_key_id(
        device["public_key"]
    )


# ── node-touching operations (error paths; happy path is Rust-tested) ──────


def test_node_functions_reject_bad_genesis():
    ctrl = anchor.keygen()
    nxt = anchor.keygen()
    prep = anchor.prepare_inception([ctrl["public_key"]], [nxt["public_key"]])

    with pytest.raises(ValueError):
        anchor.query("http://127.0.0.1:1", "/nope/genesis.json", prep["identity_id"])
    with pytest.raises(ValueError):
        anchor.history("http://127.0.0.1:1", "/nope/genesis.json", prep["identity_id"])
    with pytest.raises(ValueError):
        anchor.resolve("http://127.0.0.1:1", "/nope/genesis.json", prep["did"])
    with pytest.raises(ValueError):
        anchor.inception(
            "http://127.0.0.1:1", "/nope/genesis.json", [ctrl["seed"]], [nxt["public_key"]], 1, 1
        )
    with pytest.raises(ValueError):
        anchor.deactivate("http://127.0.0.1:1", "/nope/genesis.json", prep["identity_id"], [ctrl["seed"]])


def test_query_rejects_unreachable_node():
    ctrl = anchor.keygen()
    nxt = anchor.keygen()
    prep = anchor.prepare_inception([ctrl["public_key"]], [nxt["public_key"]])
    with pytest.raises(Exception):
        anchor.query("http://127.0.0.1:1", str(GENESIS), prep["identity_id"])
