"""Unit tests for the PQC certificate toolkit."""

from __future__ import annotations

import copy

import pytest

from pqc_certs import backup as backup_mod
from pqc_certs.certs import (
    PkiStore,
    certificate_public_key,
    create_certificate,
    create_self_signed,
    is_expired,
    load_certificate,
    save_certificate,
    verify_certificate_signature,
    verify_chain,
)
from pqc_certs.keys import (
    algorithm_for_private_key,
    algorithm_for_public_key,
    generate_keypair,
    inspect_key,
    load_private_key,
    load_public_key,
    load_public_key_raw,
    public_key_raw,
    save_private_key,
    save_public_key,
    verify as verify_signature,
)
from datetime import datetime, timedelta, timezone


def make_store(tmp_path) -> PkiStore:
    store = PkiStore(tmp_path / "pki")
    store.init_root_ca("Test Root CA", organization="Example Org")
    store.init_intermediate("Test Intermediate CA")
    return store


# -- key tests --------------------------------------------------------
def test_key_roundtrip_and_inspection(tmp_path):
    private_key, public_key = generate_keypair("ML-DSA-65")
    assert algorithm_for_private_key(private_key) == "ML-DSA-65"
    assert algorithm_for_public_key(public_key) == "ML-DSA-65"

    key_path = save_private_key(private_key, tmp_path / "key.pem")
    loaded = load_private_key(key_path)
    assert algorithm_for_private_key(loaded) == "ML-DSA-65"

    signature = private_key.sign(b"payload")
    assert verify_signature(loaded.public_key(), signature, b"payload")
    assert not verify_signature(loaded.public_key(), signature, b"other")

    pub_path = save_public_key(public_key, tmp_path / "key.pub.pem")
    loaded_pub = load_public_key(pub_path)
    raw = public_key_raw(loaded_pub)
    reconstructed = load_public_key_raw(raw, "ML-DSA-65")
    assert verify_signature(reconstructed, signature, b"payload")

    info = inspect_key(private_key)
    assert info.algorithm == "ML-DSA-65"
    assert info.public_key_bytes > 0
    assert info.sample_signature_bytes > 0


def test_encrypted_private_key_roundtrip(tmp_path):
    private_key, _ = generate_keypair("ML-DSA-44")
    key_path = save_private_key(
        private_key, tmp_path / "enc.pem", password=b"correct horse"
    )
    loaded = load_private_key(key_path, password=b"correct horse")
    assert verify_signature(
        loaded.public_key(), loaded.sign(b"x"), b"x"
    )


def test_unknown_algorithm_rejected():
    with pytest.raises(Exception):
        generate_keypair("NOT-A-REAL-ALG")


# -- certificate tests ------------------------------------------------
def test_valid_chain(tmp_path):
    store = make_store(tmp_path)
    leaf = store.issue_certificate("service.internal")
    result = store.verify_certificate(leaf)
    assert result.valid, result.errors
    chain = store.build_chain(leaf)
    assert len(chain) == 3
    assert verify_chain(chain).valid


def test_tampered_payload_invalid(tmp_path):
    store = make_store(tmp_path)
    leaf = store.issue_certificate("service.internal")
    tampered = copy.deepcopy(leaf)
    tampered["tbs"]["subject"]["CN"] = "attacker.internal"
    result = verify_chain(store.build_chain(tampered))
    # DN no longer links to the issuer, and the signature no longer matches.
    assert not result.valid


def test_tampered_signature_invalid(tmp_path):
    store = make_store(tmp_path)
    leaf = store.issue_certificate("service.internal")
    tampered = copy.deepcopy(leaf)
    tampered["tbs"]["key_usage"] = ["keyCertSign"]
    result = verify_chain(store.build_chain(tampered))
    assert not result.valid
    assert any("Signature verification failed" in error for error in result.errors)


def test_expired_certificate_invalid(tmp_path):
    store = make_store(tmp_path)
    leaf = store.issue_certificate("service.internal", validity_days=1)
    future = datetime.now(timezone.utc) + timedelta(days=400)
    result = store.verify_certificate(leaf, at_time=future)
    assert not result.valid
    assert any("not valid at" in error for error in result.errors)
    assert is_expired(leaf, at_time=future)


def test_mismatched_issuer_key_invalid(tmp_path):
    store = make_store(tmp_path)
    leaf = store.issue_certificate("service.internal")
    wrong_private, wrong_public = generate_keypair("ML-DSA-65")
    result = verify_certificate_signature(leaf, wrong_public)
    assert not result.valid

    # Signing with a key that is not the declared issuer breaks the chain.
    intermediate = load_certificate(store.intermediate_cert_path())
    bad = create_certificate(
        subject_dn={"CN": "bad.internal"},
        subject_public_key=wrong_public,
        issuer_private_key=wrong_private,
        issuer_dn=intermediate["tbs"]["subject"],
        validity_days=30,
    )
    chain = [bad, intermediate, load_certificate(store.root_cert_path())]
    assert not verify_chain(chain).valid


def test_revoked_certificate_invalid(tmp_path):
    store = make_store(tmp_path)
    leaf = store.issue_certificate("service.internal")
    assert store.verify_certificate(leaf).valid
    store.revoke(leaf["tbs"]["serial"], "key compromised")
    assert not store.verify_certificate(leaf).valid
    assert leaf["tbs"]["serial"] in store.revoked_serials()


def test_certificate_save_and_load(tmp_path):
    store = make_store(tmp_path)
    leaf = store.issue_certificate("service.internal")
    path = save_certificate(leaf, tmp_path / "leaf.cert.json")
    loaded = load_certificate(path)
    assert loaded["tbs"]["serial"] == leaf["tbs"]["serial"]
    assert certificate_public_key(loaded) is not None


def test_self_signed_root(tmp_path):
    private_key, _ = generate_keypair("ML-DSA-87")
    cert = create_self_signed({"CN": "Standalone Root"}, private_key)
    result = verify_certificate_signature(cert, private_key.public_key())
    assert result.valid
    assert verify_chain([cert]).valid


def test_unsupported_issuer(tmp_path):
    store = make_store(tmp_path)
    with pytest.raises(Exception):
        store.issue_certificate("x", issuer="nope")


# -- backup tests -----------------------------------------------------
def test_backup_and_restore(tmp_path):
    source = tmp_path / "certs"
    source.mkdir()
    (source / "one.pem").write_text("cert-one")
    sub = source / "sub"
    sub.mkdir()
    (sub / "two.pem").write_text("cert-two")

    archive = backup_mod.create_backup([source], tmp_path / "backups")
    manifest = backup_mod.list_backup(archive)
    assert len(manifest["files"]) == 2

    target = tmp_path / "restored"
    restored = backup_mod.restore_backup(archive, target_dir=target)
    assert len(restored) == 2
    names = {path.name for path in restored}
    assert names == {"one.pem", "two.pem"}
    assert (target / "certs" / "one.pem").read_text() == "cert-one"


def test_restore_refuses_overwrite(tmp_path):
    source = tmp_path / "certs"
    source.mkdir()
    (source / "one.pem").write_text("cert-one")

    archive = backup_mod.create_backup([source], tmp_path / "backups")
    target = tmp_path / "restored"
    backup_mod.restore_backup(archive, target_dir=target)
    with pytest.raises(Exception):
        backup_mod.restore_backup(archive, target_dir=target)


def test_backup_missing_source(tmp_path):
    with pytest.raises(Exception):
        backup_mod.create_backup([tmp_path / "nope"], tmp_path / "backups")


# -- CLI tests --------------------------------------------------------
def test_cli_end_to_end(tmp_path, capsys):
    from pqc_certs.cli import main

    store = str(tmp_path / "pki")
    assert main(["init-ca", "--store", store, "--cn", "CLI Root"]) == 0
    assert main(["init-intermediate", "--store", store, "--cn", "CLI Inter"]) == 0
    assert main(["issue-cert", "--store", store, "--cn", "cli.internal"]) == 0
    leaf_path = tmp_path / "pki" / "leaf" / "cli.internal.cert.json"
    assert leaf_path.exists()
    assert main(["verify", "--store", store, "--cert", str(leaf_path)]) == 0
    out = capsys.readouterr().out
    assert "RESULT: VALID" in out
