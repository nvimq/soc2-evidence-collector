"""Ed25519 cryptographic signing, key generation, and verification for evidence bundles."""

from __future__ import annotations

import base64
import os
from pathlib import Path
from typing import Tuple, Union

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from soc2_evidence.models import BundleSignature, EvidenceBundle, sha256_hex


def generate_keypair(
    private_key_path: Union[str, Path],
    public_key_path: Union[str, Path],
) -> Tuple[ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey]:
    """Generate an Ed25519 private/public keypair and write to PEM files.

    Private key is saved with restricted file permissions (0600).
    """
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    priv_path = Path(private_key_path)
    pub_path = Path(public_key_path)

    priv_path.parent.mkdir(parents=True, exist_ok=True)
    pub_path.parent.mkdir(parents=True, exist_ok=True)

    priv_bytes = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    # Securely write private key
    priv_path.write_bytes(priv_bytes)
    try:
        os.chmod(priv_path, 0o600)
    except OSError:
        pass

    pub_path.write_bytes(pub_bytes)
    return private_key, public_key


def load_private_key(source: Union[str, Path, bytes]) -> ed25519.Ed25519PrivateKey:
    """Load an Ed25519 private key from PEM bytes, file path, or string."""
    if isinstance(source, (str, Path)) and os.path.exists(str(source)):
        key_data = Path(source).read_bytes()
    elif isinstance(source, str):
        key_data = source.encode("utf-8")
    else:
        key_data = source

    key = serialization.load_pem_private_key(key_data, password=None)
    if not isinstance(key, ed25519.Ed25519PrivateKey):
        raise TypeError("Key is not an Ed25519 private key")
    return key


def load_public_key(source: Union[str, Path, bytes]) -> ed25519.Ed25519PublicKey:
    """Load an Ed25519 public key from PEM bytes, file path, or string."""
    if isinstance(source, (str, Path)) and os.path.exists(str(source)):
        key_data = Path(source).read_bytes()
    elif isinstance(source, str):
        key_data = source.encode("utf-8")
    else:
        key_data = source

    key = serialization.load_pem_public_key(key_data)
    if not isinstance(key, ed25519.Ed25519PublicKey):
        raise TypeError("Key is not an Ed25519 public key")
    return key


def get_public_key_fingerprint(public_key: ed25519.Ed25519PublicKey) -> str:
    """Compute SHA-256 fingerprint (hex) of an Ed25519 public key."""
    pub_bytes = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return sha256_hex(pub_bytes)


def sign_bundle(
    bundle: EvidenceBundle,
    private_key: ed25519.Ed25519PrivateKey,
) -> EvidenceBundle:
    """Sign the evidence bundle with an Ed25519 private key.

    Recalculates item digests and bundle digest prior to signing.
    The signature is generated over the bundle_digest string bytes.
    """
    bundle.finalize()
    if not bundle.bundle_digest:
        raise ValueError("Bundle digest must not be empty")

    digest_bytes = bundle.bundle_digest.encode("utf-8")
    signature_bytes = private_key.sign(digest_bytes)
    sig_b64 = base64.b64encode(signature_bytes).decode("ascii")

    pub_key = private_key.public_key()
    fingerprint = get_public_key_fingerprint(pub_key)

    bundle.signature = BundleSignature(
        algorithm="Ed25519",
        public_key_fingerprint=fingerprint,
        signature_base64=sig_b64,
    )
    return bundle


def verify_bundle(
    bundle: EvidenceBundle,
    public_key: ed25519.Ed25519PublicKey,
    require_matching_fingerprint: bool = True,
) -> Tuple[bool, str]:
    """Verify evidence bundle internal integrity and Ed25519 signature.

    Returns (True, message) if valid, or (False, error_reason) if tampered or invalid.
    """
    # 1. Verify item-level and bundle-level digest integrity
    is_intact, digest_err = bundle.verify_digests()
    if not is_intact:
        return False, f"Tamper detected in bundle content: {digest_err}"

    # 2. Verify signature presence
    if bundle.signature is None:
        return False, "Bundle is unsigned (signature is missing)"

    if bundle.signature.algorithm != "Ed25519":
        return False, f"Unsupported signature algorithm: {bundle.signature.algorithm}"

    expected_fingerprint = get_public_key_fingerprint(public_key)
    if require_matching_fingerprint:
        if bundle.signature.public_key_fingerprint != expected_fingerprint:
            return False, (
                f"Public key mismatch: bundle signed by fingerprint "
                f"'{bundle.signature.public_key_fingerprint}', but provided key fingerprint is "
                f"'{expected_fingerprint}'"
            )

    # 3. Verify cryptographic Ed25519 signature over bundle_digest
    try:
        sig_bytes = base64.b64decode(bundle.signature.signature_base64.encode("ascii"))
    except Exception as exc:
        return False, f"Malformed signature base64 encoding: {exc}"

    digest_bytes = bundle.bundle_digest.encode("utf-8")  # type: ignore[union-attr]

    try:
        public_key.verify(sig_bytes, digest_bytes)
    except InvalidSignature:
        return False, "Ed25519 signature verification failed (digest does not match signature)"

    return True, "Bundle integrity and Ed25519 signature verified successfully"
