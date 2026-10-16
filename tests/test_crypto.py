"""Tests for cryptographic key generation, bundle signing, and tamper detection."""

import copy
from pathlib import Path

import pytest

from soc2_evidence.crypto import (
    generate_keypair,
    get_public_key_fingerprint,
    load_private_key,
    load_public_key,
    sign_bundle,
    verify_bundle,
)
from soc2_evidence.models import CheckItem, CheckStatus, EvidenceBundle


@pytest.fixture
def sample_bundle() -> EvidenceBundle:
    """Create a sample initialized evidence bundle."""
    items = [
        CheckItem(
            id="aws-iam-root-mfa",
            title="Root Account Multi-Factor Authentication",
            framework_control="CC6.1",
            status=CheckStatus.PASS,
            observed_data={"account_mfa_enabled": True},
            remediation="Enable MFA",
        ),
        CheckItem(
            id="aws-s3-default-encryption",
            title="S3 Bucket Default Encryption Enabled",
            framework_control="CC6.7",
            status=CheckStatus.FAIL,
            observed_data={"unencrypted_buckets": ["test-unencrypted"]},
            remediation="Enable SSE-S3",
            reason="1 of 3 buckets lacks default encryption",
        ),
    ]
    bundle = EvidenceBundle(
        bundle_id="test-bundle-001",
        collected_at="2026-10-17T00:00:00Z",
        collector_version="0.1.0",
        environment={"aws_account_id": "123456789012"},
        items=items,
    )
    bundle.finalize()
    return bundle


def test_keypair_generation_and_loading(tmp_path: Path):
    """Test generating, saving, and loading Ed25519 keypairs."""
    priv_file = tmp_path / "priv.pem"
    pub_file = tmp_path / "pub.pem"

    priv_key, pub_key = generate_keypair(priv_file, pub_file)

    assert priv_file.exists()
    assert pub_file.exists()

    loaded_priv = load_private_key(priv_file)
    assert loaded_priv is not None
    loaded_pub = load_public_key(pub_file)

    assert get_public_key_fingerprint(pub_key) == get_public_key_fingerprint(loaded_pub)
    assert len(get_public_key_fingerprint(pub_key)) == 64


def test_bundle_sign_and_verify_roundtrip(sample_bundle: EvidenceBundle, tmp_path: Path):
    """Test signing a bundle and verifying with the corresponding public key."""
    priv_file = tmp_path / "key.pem"
    pub_file = tmp_path / "pub.pem"
    priv_key, pub_key = generate_keypair(priv_file, pub_file)

    signed = sign_bundle(sample_bundle, priv_key)
    assert signed.signature is not None
    assert signed.signature.algorithm == "Ed25519"
    assert signed.signature.public_key_fingerprint == get_public_key_fingerprint(pub_key)

    valid, msg = verify_bundle(signed, pub_key)
    assert valid is True
    assert "verified successfully" in msg


def test_tamper_detection_in_check_status(sample_bundle: EvidenceBundle, tmp_path: Path):
    """Tampering with a check's status must fail verification."""
    priv_file = tmp_path / "key.pem"
    pub_file = tmp_path / "pub.pem"
    priv_key, pub_key = generate_keypair(priv_file, pub_file)

    signed = sign_bundle(sample_bundle, priv_key)

    # Tamper with the check status from FAIL to PASS
    tampered_bundle = copy.deepcopy(signed)
    tampered_bundle.items[1].status = CheckStatus.PASS

    valid, msg = verify_bundle(tampered_bundle, pub_key)
    assert valid is False
    assert "Tamper detected" in msg
    assert "digest mismatch" in msg


def test_tamper_detection_in_observed_data(sample_bundle: EvidenceBundle, tmp_path: Path):
    """Tampering with observed evidence data must fail verification."""
    priv_file = tmp_path / "key.pem"
    pub_file = tmp_path / "pub.pem"
    priv_key, pub_key = generate_keypair(priv_file, pub_file)

    signed = sign_bundle(sample_bundle, priv_key)

    tampered_bundle = copy.deepcopy(signed)
    tampered_bundle.items[0].observed_data["injected_key"] = "malicious_payload"

    valid, msg = verify_bundle(tampered_bundle, pub_key)
    assert valid is False
    assert "Tamper detected" in msg


def test_tamper_detection_recomputed_item_digest(sample_bundle: EvidenceBundle, tmp_path: Path):
    """Tampering with an item and recomputing its item digest will fail at bundle_digest level."""
    priv_file = tmp_path / "key.pem"
    pub_file = tmp_path / "pub.pem"
    priv_key, pub_key = generate_keypair(priv_file, pub_file)

    signed = sign_bundle(sample_bundle, priv_key)

    tampered_bundle = copy.deepcopy(signed)
    tampered_bundle.items[0].status = CheckStatus.FAIL
    # Attacker tries to update item_digest to mask the change
    tampered_bundle.items[0].item_digest = tampered_bundle.items[0].compute_digest()

    valid, msg = verify_bundle(tampered_bundle, pub_key)
    assert valid is False
    assert "Bundle digest mismatch" in msg


def test_tamper_detection_in_signature_bytes(sample_bundle: EvidenceBundle, tmp_path: Path):
    """Tampering with signature base64 bytes must fail verification."""
    priv_file = tmp_path / "key.pem"
    pub_file = tmp_path / "pub.pem"
    priv_key, pub_key = generate_keypair(priv_file, pub_file)

    signed = sign_bundle(sample_bundle, priv_key)

    tampered_bundle = copy.deepcopy(signed)
    # Flip characters in the base64 signature
    sig = list(tampered_bundle.signature.signature_base64)
    sig[10] = "A" if sig[10] != "A" else "B"
    tampered_bundle.signature.signature_base64 = "".join(sig)

    valid, msg = verify_bundle(tampered_bundle, pub_key)
    assert valid is False
    assert "signature verification failed" in msg or "Malformed" in msg


def test_verification_fails_with_different_public_key(
    sample_bundle: EvidenceBundle, tmp_path: Path
):
    """Verifying with a different public key must fail."""
    priv1, pub1 = generate_keypair(tmp_path / "k1.pem", tmp_path / "p1.pem")
    priv2, pub2 = generate_keypair(tmp_path / "k2.pem", tmp_path / "p2.pem")

    signed = sign_bundle(sample_bundle, priv1)
    valid, msg = verify_bundle(signed, pub2)
    assert valid is False
    assert "Public key mismatch" in msg
