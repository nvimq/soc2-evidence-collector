"""Tests for AWS S3 compliance evidence collector."""

import json
import boto3
import pytest
from moto import mock_aws

from soc2_evidence.collectors.aws_s3 import AwsS3Collector
from soc2_evidence.models import CheckStatus


@pytest.fixture
def s3_client():
    with mock_aws():
        client = boto3.client("s3", region_name="us-east-1")
        yield client


def test_s3_empty_account(s3_client):
    """When no buckets exist, checks pass vacuously with observed data."""
    collector = AwsS3Collector()
    items = collector.collect()
    assert len(items) == 4
    for item in items:
        assert item.status == CheckStatus.PASS


def test_s3_default_encryption_compliant_and_non_compliant(s3_client):
    """Buckets without default encryption must be flagged."""
    s3_client.create_bucket(Bucket="enc-bucket")
    s3_client.put_bucket_encryption(
        Bucket="enc-bucket",
        ServerSideEncryptionConfiguration={
            "Rules": [
                {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}
            ]
        },
    )

    s3_client.create_bucket(Bucket="unenc-bucket")

    collector = AwsS3Collector()
    item = collector.check_default_encryption(["enc-bucket", "unenc-bucket"])

    assert item.status == CheckStatus.FAIL
    assert "unenc-bucket" in item.observed_data["unencrypted_buckets"]
    assert "enc-bucket" not in item.observed_data["unencrypted_buckets"]

    # Compliant check
    item_pass = collector.check_default_encryption(["enc-bucket"])
    assert item_pass.status == CheckStatus.PASS
    assert len(item_pass.observed_data["unencrypted_buckets"]) == 0


def test_s3_public_access_block_compliant_and_non_compliant(s3_client):
    """Buckets without full Public Access Block must be flagged."""
    s3_client.create_bucket(Bucket="secure-bucket")
    s3_client.put_public_access_block(
        Bucket="secure-bucket",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )

    s3_client.create_bucket(Bucket="insecure-bucket")

    collector = AwsS3Collector()
    item_fail = collector.check_public_access_block(["secure-bucket", "insecure-bucket"])
    assert item_fail.status == CheckStatus.FAIL
    assert len(item_fail.observed_data["non_compliant_buckets"]) == 1
    assert item_fail.observed_data["non_compliant_buckets"][0]["bucket"] == "insecure-bucket"

    item_pass = collector.check_public_access_block(["secure-bucket"])
    assert item_pass.status == CheckStatus.PASS


def test_s3_versioning_compliant_and_non_compliant(s3_client):
    """Buckets without versioning must be flagged."""
    s3_client.create_bucket(Bucket="versioned-bucket")
    s3_client.put_bucket_versioning(
        Bucket="versioned-bucket",
        VersioningConfiguration={"Status": "Enabled"},
    )

    s3_client.create_bucket(Bucket="unversioned-bucket")

    collector = AwsS3Collector()
    item_fail = collector.check_versioning(["versioned-bucket", "unversioned-bucket"])
    assert item_fail.status == CheckStatus.FAIL
    assert "unversioned-bucket" in item_fail.observed_data["unversioned_buckets"]

    item_pass = collector.check_versioning(["versioned-bucket"])
    assert item_pass.status == CheckStatus.PASS


def test_s3_tls_enforced_compliant_and_non_compliant(s3_client):
    """Buckets without TLS denial policy must be flagged."""
    s3_client.create_bucket(Bucket="tls-bucket")
    tls_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "EnforceTLSRequestsOnly",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": [
                    "arn:aws:s3:::tls-bucket",
                    "arn:aws:s3:::tls-bucket/*",
                ],
                "Condition": {
                    "Bool": {
                        "aws:SecureTransport": "false"
                    }
                },
            }
        ],
    }
    s3_client.put_bucket_policy(Bucket="tls-bucket", Policy=json.dumps(tls_policy))

    s3_client.create_bucket(Bucket="plain-http-bucket")

    collector = AwsS3Collector()
    item_fail = collector.check_tls_enforced(["tls-bucket", "plain-http-bucket"])
    assert item_fail.status == CheckStatus.FAIL
    assert "plain-http-bucket" in item_fail.observed_data["non_compliant_buckets"]

    item_pass = collector.check_tls_enforced(["tls-bucket"])
    assert item_pass.status == CheckStatus.PASS
