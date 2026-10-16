"""Tests for AWS IAM compliance evidence collector."""

import boto3
import pytest
from moto import mock_aws
from moto.iam import iam_backends

from soc2_evidence.collectors.aws_iam import AwsIamCollector
from soc2_evidence.models import CheckStatus


@pytest.fixture
def iam_client():
    with mock_aws():
        client = boto3.client("iam", region_name="us-east-1")
        yield client


def test_root_mfa_compliant(iam_client):
    """Root MFA enabled should yield PASS."""
    # Initialize backend
    iam_client.get_account_summary()
    backend = iam_backends["123456789012"]["global"]
    backend.account_summary._account_mfa_enabled = 1

    collector = AwsIamCollector()
    item = collector.check_root_mfa()

    assert item.status == CheckStatus.PASS
    assert item.framework_control == "CC6.1"
    assert item.observed_data["account_mfa_enabled"] is True


def test_root_mfa_non_compliant(iam_client):
    """Root MFA disabled should yield FAIL."""
    iam_client.get_account_summary()
    backend = iam_backends["123456789012"]["global"]
    backend.account_summary._account_mfa_enabled = 0

    collector = AwsIamCollector()
    item = collector.check_root_mfa()

    assert item.status == CheckStatus.FAIL
    assert "Root account does not have MFA enabled" in item.reason


def test_root_access_keys_compliant(iam_client):
    """No root access keys present should yield PASS."""
    iam_client.get_account_summary()
    backend = iam_backends["123456789012"]["global"]
    backend.account_summary._account_access_keys_present = 0

    collector = AwsIamCollector()
    item = collector.check_root_access_keys()

    assert item.status == CheckStatus.PASS
    assert item.observed_data["account_access_keys_present"] is False


def test_root_access_keys_non_compliant(iam_client):
    """Root access keys present should yield FAIL."""
    iam_client.get_account_summary()
    backend = iam_backends["123456789012"]["global"]
    backend.account_summary._account_access_keys_present = 1

    collector = AwsIamCollector()
    item = collector.check_root_access_keys()

    assert item.status == CheckStatus.FAIL
    assert item.observed_data["account_access_keys_present"] is True


def test_user_mfa_compliant_and_non_compliant(iam_client):
    """Console users with/without MFA should be correctly identified."""
    collector = AwsIamCollector()

    # Create console user without MFA
    iam_client.create_user(UserName="bob")
    iam_client.create_login_profile(UserName="bob", Password="Password123!@#")

    item_fail = collector.check_user_mfa()
    assert item_fail.status == CheckStatus.FAIL
    assert "bob" in item_fail.observed_data["users_without_mfa"]

    # Now add MFA device for bob
    iam_client.enable_mfa_device(
        UserName="bob",
        SerialNumber="arn:aws:iam::123456789012:mfa/bob-mfa",
        AuthenticationCode1="123456",
        AuthenticationCode2="654321",
    )

    item_pass = collector.check_user_mfa()
    assert item_pass.status == CheckStatus.PASS
    assert len(item_pass.observed_data["users_without_mfa"]) == 0


def test_key_rotation_compliant_and_non_compliant(iam_client):
    """Access keys exceeding age threshold must be flagged."""
    iam_client.create_user(UserName="service-user")
    key_resp = iam_client.create_access_key(UserName="service-user")
    key_id = key_resp["AccessKey"]["AccessKeyId"]

    # Test with standard 90 day limit (key was just created, so age is 0 days)
    collector = AwsIamCollector(key_max_age_days=90)
    item_pass = collector.check_key_rotation()
    assert item_pass.status == CheckStatus.PASS
    assert len(item_pass.observed_data["stale_keys"]) == 0

    # Test with 0 day limit (key is >= 0 days old -> fails rotation check)
    strict_collector = AwsIamCollector(key_max_age_days=-1)
    item_fail = strict_collector.check_key_rotation()
    assert item_fail.status == CheckStatus.FAIL
    assert len(item_fail.observed_data["stale_keys"]) == 1
    assert item_fail.observed_data["stale_keys"][0]["access_key_id"] == key_id


def test_password_policy_compliant_and_non_compliant(iam_client):
    """Verify strong vs weak/missing password policy evaluation."""
    collector = AwsIamCollector()

    # Missing policy
    item_no_policy = collector.check_password_policy()
    assert item_no_policy.status == CheckStatus.FAIL
    assert "No account password policy is defined" in item_no_policy.reason

    # Weak policy (min length 8, no symbols)
    iam_client.update_account_password_policy(
        MinimumPasswordLength=8,
        RequireSymbols=False,
        RequireNumbers=True,
        RequireUppercaseCharacters=True,
        RequireLowercaseCharacters=True,
    )
    item_weak = collector.check_password_policy()
    assert item_weak.status == CheckStatus.FAIL
    assert "deficiencies" in item_weak.reason

    # Strong compliant policy
    iam_client.update_account_password_policy(
        MinimumPasswordLength=14,
        RequireSymbols=True,
        RequireNumbers=True,
        RequireUppercaseCharacters=True,
        RequireLowercaseCharacters=True,
    )
    item_strong = collector.check_password_policy()
    assert item_strong.status == CheckStatus.PASS
    assert item_strong.observed_data["minimum_password_length"] == 14


def test_unused_credentials_compliant(iam_client):
    """Credential report with active fresh credentials should pass."""
    iam_client.create_user(UserName="charlie")
    collector = AwsIamCollector(credential_unused_days=90)
    item = collector.check_unused_credentials()

    assert item.status == CheckStatus.PASS
    assert item.framework_control == "CC6.2"


def test_collect_all_iam_items(iam_client):
    """AwsIamCollector.collect() returns all 6 CC6.1 & CC6.2 items."""
    collector = AwsIamCollector()
    items = collector.collect()
    assert len(items) == 6
    check_ids = [item.id for item in items]
    assert "aws-iam-root-mfa" in check_ids
    assert "aws-iam-root-access-keys" in check_ids
    assert "aws-iam-user-mfa" in check_ids
    assert "aws-iam-key-rotation" in check_ids
    assert "aws-iam-password-policy" in check_ids
    assert "aws-iam-unused-credentials" in check_ids
