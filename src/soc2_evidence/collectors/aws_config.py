"""AWS Config compliance evidence collector."""

from __future__ import annotations

from typing import List, Optional

import boto3
from botocore.exceptions import ClientError

from soc2_evidence.collectors.base import BaseCollector
from soc2_evidence.models import CheckItem, CheckStatus


class AwsConfigCollector(BaseCollector):
    """Collects AWS Config continuous-compliance evidence for SOC 2 CC7.1."""

    collector_name = "aws_config"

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
            "config",
            region_name=self.region_name,
            endpoint_url=self.endpoint_url,
        )

    def collect(self) -> List[CheckItem]:
        return [self.check_recorder_active()]

    def check_recorder_active(self) -> CheckItem:
        """SOC 2 CC7.1: Verify AWS Config configuration recorder and delivery channel are active."""
        try:
            recorders = self.client.describe_configuration_recorders().get(
                "ConfigurationRecorders", []
            )
            if not recorders:
                return self.make_item(
                    check_id="aws-config-recorder-active",
                    title="AWS Config Recording & Delivery Channel Active",
                    framework_control="CC7.1",
                    status=CheckStatus.FAIL,
                    observed_data={"recorders": [], "recorders_status": []},
                    remediation="Create and start an AWS Config configuration recorder.",
                    reason="No AWS Config configuration recorders are defined in this region",
                )

            status_resp = self.client.describe_configuration_recorder_status()
            statuses = status_resp.get("ConfigurationRecordersStatus", [])

            # Check if any recorder is currently recording
            active_recorders = [s["name"] for s in statuses if s.get("recording") is True]

            # Check delivery channels
            channels_resp = self.client.describe_delivery_channels()
            channels = channels_resp.get("DeliveryChannels", [])

            compliant = bool(active_recorders and channels)
            status = CheckStatus.PASS if compliant else CheckStatus.FAIL

            reasons = []
            if not active_recorders:
                reasons.append("no configuration recorder is currently in 'recording' state")
            if not channels:
                reasons.append("no delivery channel is configured")

            reason = (
                f"Active recording confirmed for recorder(s): {', '.join(active_recorders)} with delivery channel"
                if compliant
                else f"AWS Config deficiencies: {'; '.join(reasons)}"
            )

            return self.make_item(
                check_id="aws-config-recorder-active",
                title="AWS Config Recording & Delivery Channel Active",
                framework_control="CC7.1",
                status=status,
                observed_data={
                    "total_recorders": len(recorders),
                    "active_recorders": active_recorders,
                    "delivery_channels": [c["name"] for c in channels],
                },
                remediation="Start configuration recording (StartConfigurationRecorder) and configure an S3 delivery channel.",
                reason=reason,
            )
        except ClientError as ce:
            code = ce.response.get("Error", {}).get("Code", "")
            if code in ("AccessDeniedException", "UnauthorizedOperation"):
                return self.make_item(
                    check_id="aws-config-recorder-active",
                    title="AWS Config Recording & Delivery Channel Active",
                    framework_control="CC7.1",
                    status=CheckStatus.NOT_COLLECTABLE,
                    observed_data={"error_code": code},
                    remediation="Grant config:DescribeConfigurationRecorders and related read permissions.",
                    reason=f"Insufficient permissions to query AWS Config: {ce}",
                )
            return self.make_item(
                check_id="aws-config-recorder-active",
                title="AWS Config Recording & Delivery Channel Active",
                framework_control="CC7.1",
                status=CheckStatus.ERROR,
                observed_data={"error_code": code},
                remediation="Review AWS Config status",
                reason=f"AWS Config query failed: {ce}",
            )
        except Exception as exc:
            return self.make_item(
                check_id="aws-config-recorder-active",
                title="AWS Config Recording & Delivery Channel Active",
                framework_control="CC7.1",
                status=CheckStatus.ERROR,
                observed_data={},
                remediation="Review AWS Config status",
                reason=f"Failed to inspect AWS Config: {exc}",
            )
