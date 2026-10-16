"""Validate evidence bundle JSON against docs/bundle-schema.json."""

import json
from pathlib import Path

import jsonschema

from soc2_evidence.crypto import generate_keypair, sign_bundle
from soc2_evidence.models import CheckItem, CheckStatus, EvidenceBundle


def test_bundle_schema_validation(tmp_path: Path):
    """Ensure generated bundle conforms to JSON Schema."""
    schema_path = Path(__file__).parent.parent / "docs" / "bundle-schema.json"
    assert schema_path.exists()
    schema = json.loads(schema_path.read_text())

    # Build signed bundle
    items = [
        CheckItem(
            id="aws-iam-root-mfa",
            title="Root Account Multi-Factor Authentication",
            framework_control="CC6.1",
            status=CheckStatus.PASS,
            observed_data={"account_mfa_enabled": True},
            timestamp="2026-10-17T12:00:00Z",
            remediation="Enable MFA",
        ),
        CheckItem(
            id="aws-s3-default-encryption",
            title="S3 Bucket Default Encryption Enabled",
            framework_control="CC6.7",
            status=CheckStatus.FAIL,
            observed_data={"unencrypted_buckets": ["test-unencrypted"]},
            timestamp="2026-10-17T12:00:00Z",
            remediation="Enable SSE-S3",
            reason="Unencrypted buckets detected",
        ),
    ]
    bundle = EvidenceBundle(
        bundle_id="b-1001",
        collected_at="2026-10-17T12:00:00Z",
        collector_version="0.1.0",
        environment={"aws_account_id": "123456789012", "region": "us-east-1"},
        items=items,
    )
    bundle.finalize()

    priv, _ = generate_keypair(tmp_path / "k.pem", tmp_path / "p.pem")
    signed_bundle = sign_bundle(bundle, priv)

    bundle_json_dict = json.loads(signed_bundle.to_canonical_json())

    # Validate against schema
    jsonschema.validate(instance=bundle_json_dict, schema=schema)
