"""AWS Organizations compliance evidence collector."""

from __future__ import annotations

from typing import List, Optional

import boto3
from botocore.exceptions import ClientError

from soc2_evidence.collectors.base import BaseCollector
from soc2_evidence.models import CheckItem, CheckStatus


class AwsOrganizationsCollector(BaseCollector):
    """Collects AWS Organizations and SCP evidence for SOC 2 CC6.6."""

    collector_name = "aws_organizations"

    def __init__(
        self,
        session: Optional[boto3.Session] = None,
        endpoint_url: Optional[str] = None,
        region_name: str = "us-east-1",
    ) -> None:
        self.session = session or boto3.Session()
        self.endpoint_url = endpoint_url
        self.region_name = region_name
        self.client = self.session.client(
            "organizations",
            region_name=self.region_name,
            endpoint_url=self.endpoint_url,
        )

    def collect(self) -> List[CheckItem]:
        return [self.check_scp_enabled()]

    def check_scp_enabled(self) -> CheckItem:
        """SOC 2 CC6.6: Verify AWS Organizations Service Control Policies (SCPs) are active."""
        try:
            org = self.client.describe_organization().get("Organization", {})
            feature_set = org.get("FeatureSet", "")

            if feature_set != "ALL":
                return self.make_item(
                    check_id="aws-organizations-scp-enabled",
                    title="AWS Organizations Service Control Policies (SCP) Active",
                    framework_control="CC6.6",
                    status=CheckStatus.FAIL,
                    observed_data={
                        "organization_id": org.get("Id"),
                        "feature_set": feature_set,
                        "scp_enabled": False,
                    },
                    remediation="Enable 'All features' in AWS Organizations to support Service Control Policies.",
                    reason=f"Organization feature set is '{feature_set}', requires 'ALL' to enable SCPs",
                )

            # Check roots to verify SERVICE_CONTROL_POLICY policy type is enabled
            roots = self.client.list_roots().get("Roots", [])
            scp_enabled_on_root = False
            for root in roots:
                for ptype in root.get("PolicyTypes", []):
                    if (
                        ptype.get("Type") == "SERVICE_CONTROL_POLICY"
                        and ptype.get("Status") == "ENABLED"
                    ):
                        scp_enabled_on_root = True
                        break

            # List SCPs
            policies_resp = self.client.list_policies(Filter="SERVICE_CONTROL_POLICY")
            policies = policies_resp.get("Policies", [])
            policy_names = [p.get("Name") for p in policies]

            compliant = scp_enabled_on_root and bool(policies)
            status = CheckStatus.PASS if compliant else CheckStatus.FAIL
            reason = (
                f"SCPs enabled across organization (found {len(policies)} policies)"
                if compliant
                else "Service Control Policies are not enabled on the organization root"
            )

            return self.make_item(
                check_id="aws-organizations-scp-enabled",
                title="AWS Organizations Service Control Policies (SCP) Active",
                framework_control="CC6.6",
                status=status,
                observed_data={
                    "organization_id": org.get("Id"),
                    "feature_set": feature_set,
                    "scp_enabled_on_root": scp_enabled_on_root,
                    "policies": policy_names,
                },
                remediation="Enable Service Control Policies on the Organization root and attach boundary guardrails.",
                reason=reason,
            )

        except ClientError as ce:
            code = ce.response.get("Error", {}).get("Code", "")
            if code == "AWSOrganizationsNotInUseException":
                return self.make_item(
                    check_id="aws-organizations-scp-enabled",
                    title="AWS Organizations Service Control Policies (SCP) Active",
                    framework_control="CC6.6",
                    status=CheckStatus.NOT_COLLECTABLE,
                    observed_data={"reason": "standalone_account"},
                    remediation="Join or create an AWS Organization if multi-account SCP governance is required.",
                    reason="AWS Organizations is not enabled for this standalone account; SCP check skipped",
                )
            if code in ("AccessDeniedException", "UnauthorizedOperation"):
                return self.make_item(
                    check_id="aws-organizations-scp-enabled",
                    title="AWS Organizations Service Control Policies (SCP) Active",
                    framework_control="CC6.6",
                    status=CheckStatus.NOT_COLLECTABLE,
                    observed_data={"error_code": code},
                    remediation="Grant organizations:DescribeOrganization and organizations:ListRoots permissions.",
                    reason=f"Insufficient IAM permissions to describe AWS Organizations: {ce}",
                )
            return self.make_item(
                check_id="aws-organizations-scp-enabled",
                title="AWS Organizations Service Control Policies (SCP) Active",
                framework_control="CC6.6",
                status=CheckStatus.ERROR,
                observed_data={"error_code": code},
                remediation="Review AWS Organizations status",
                reason=f"AWS Organizations query failed: {ce}",
            )
        except Exception as exc:
            return self.make_item(
                check_id="aws-organizations-scp-enabled",
                title="AWS Organizations Service Control Policies (SCP) Active",
                framework_control="CC6.6",
                status=CheckStatus.ERROR,
                observed_data={},
                remediation="Review AWS Organizations status",
                reason=f"Failed to inspect AWS Organizations: {exc}",
            )
