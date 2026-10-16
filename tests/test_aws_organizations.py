"""Tests for AWS Organizations compliance evidence collector."""

import boto3
import pytest
from moto import mock_aws

from soc2_evidence.collectors.aws_organizations import AwsOrganizationsCollector
from soc2_evidence.models import CheckStatus


def test_organizations_standalone_account():
    """Standalone account with Organizations not in use should yield NOT_COLLECTABLE."""
    with mock_aws():
        collector = AwsOrganizationsCollector()
        item = collector.check_scp_enabled()

        assert item.status == CheckStatus.NOT_COLLECTABLE
        assert item.framework_control == "CC6.6"
        assert "standalone account" in item.reason
        assert item.observed_data.get("reason") == "standalone_account"


def test_organizations_compliant_scp_enabled():
    """Organization with ALL features and SCP enabled should yield PASS."""
    with mock_aws():
        org = boto3.client("organizations", region_name="us-east-1")
        org.create_organization(FeatureSet="ALL")
        roots = org.list_roots()["Roots"]
        root_id = roots[0]["Id"]
        org.enable_policy_type(RootId=root_id, PolicyType="SERVICE_CONTROL_POLICY")

        collector = AwsOrganizationsCollector()
        item = collector.check_scp_enabled()

        assert item.status == CheckStatus.PASS
        assert item.observed_data["scp_enabled_on_root"] is True
        assert len(item.observed_data["policies"]) >= 1


def test_organizations_consolidated_billing_non_compliant():
    """Organization with CONSOLIDATED_BILLING cannot support SCPs and must FAIL."""
    with mock_aws():
        org = boto3.client("organizations", region_name="us-east-1")
        org.create_organization(FeatureSet="CONSOLIDATED_BILLING")

        collector = AwsOrganizationsCollector()
        item = collector.check_scp_enabled()

        assert item.status == CheckStatus.FAIL
        assert "requires 'ALL'" in item.reason
