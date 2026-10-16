"""Tests for AWS CloudTrail compliance evidence collector."""

import boto3
import pytest
from moto import mock_aws

from soc2_evidence.collectors.aws_cloudtrail import AwsCloudTrailCollector
from soc2_evidence.models import CheckStatus


@pytest.fixture
def cloudtrail_env():
    with mock_aws():
        s3 = boto3.client("s3", region_name="us-east-1")
        s3.create_bucket(Bucket="audit-logs-bucket")

        ct = boto3.client("cloudtrail", region_name="us-east-1")
        yield ct


def test_cloudtrail_compliant_setup(cloudtrail_env):
    """Fully compliant CloudTrail trail must pass all 4 checks."""
    cloudtrail_env.create_trail(
        Name="compliant-trail",
        S3BucketName="audit-logs-bucket",
        IsMultiRegionTrail=True,
        EnableLogFileValidation=True,
        KmsKeyId="arn:aws:kms:us-east-1:123456789012:key/test-audit-key",
    )
    cloudtrail_env.start_logging(Name="compliant-trail")

    collector = AwsCloudTrailCollector()
    items = collector.collect()
    assert len(items) == 4

    for item in items:
        assert item.status == CheckStatus.PASS, f"Check {item.id} failed: {item.reason}"


def test_cloudtrail_missing_trails(cloudtrail_env):
    """When no trails exist, checks must report FAIL."""
    collector = AwsCloudTrailCollector()
    items = collector.collect()
    assert len(items) == 4

    for item in items:
        assert item.status == CheckStatus.FAIL


def test_cloudtrail_non_compliant_partial(cloudtrail_env):
    """Trail missing multi-region, logging, validation, and KMS."""
    cloudtrail_env.create_trail(
        Name="weak-trail",
        S3BucketName="audit-logs-bucket",
        IsMultiRegionTrail=False,
        EnableLogFileValidation=False,
    )
    # Logging is NOT started, no KMS key

    collector = AwsCloudTrailCollector()
    trail_exists = collector.check_trail_exists()
    assert trail_exists.status == CheckStatus.FAIL

    logging_active = collector.check_logging_active()
    assert logging_active.status == CheckStatus.FAIL

    validation = collector.check_log_file_validation()
    assert validation.status == CheckStatus.FAIL

    kms = collector.check_kms_encryption()
    assert kms.status == CheckStatus.FAIL
