"""AWS CloudTrail compliance evidence collector."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import boto3

from soc2_evidence.collectors.base import BaseCollector
from soc2_evidence.models import CheckItem, CheckStatus


class AwsCloudTrailCollector(BaseCollector):
    """Collects CloudTrail continuous-compliance evidence for SOC 2 CC7.2 & CC6.7."""

    collector_name = "aws_cloudtrail"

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
            "cloudtrail",
            region_name=self.region_name,
            endpoint_url=self.endpoint_url,
        )

    def collect(self) -> List[CheckItem]:
        items: List[CheckItem] = []
        trails = self._describe_trails()
        items.append(self.check_trail_exists(trails))
        items.append(self.check_logging_active(trails))
        items.append(self.check_log_file_validation(trails))
        items.append(self.check_kms_encryption(trails))
        return items

    def _describe_trails(self) -> List[Dict[str, Any]]:
        try:
            resp = self.client.describe_trails(includeShadowTrails=False)
            return resp.get("trailList", [])
        except Exception:
            return []

    def check_trail_exists(self, trails: Optional[List[Dict[str, Any]]] = None) -> CheckItem:
        """SOC 2 CC7.2: Verify at least one multi-region CloudTrail trail exists."""
        try:
            if trails is None:
                trails = self._describe_trails()

            multi_region_trails = [t["Name"] for t in trails if t.get("IsMultiRegionTrail") is True]
            status = CheckStatus.PASS if multi_region_trails else CheckStatus.FAIL
            reason = (
                f"Multi-region trail(s) present: {', '.join(multi_region_trails)}"
                if multi_region_trails
                else "No multi-region CloudTrail trails found in the account"
            )
            return self.make_item(
                check_id="aws-cloudtrail-enabled",
                title="AWS CloudTrail Multi-Region Trail Exists",
                framework_control="CC7.2",
                status=status,
                observed_data={
                    "total_trails": len(trails),
                    "multi_region_trails": multi_region_trails,
                },
                remediation="Create a multi-region CloudTrail trail capturing management events across all regions.",
                reason=reason,
            )
        except Exception as exc:
            return self.make_item(
                check_id="aws-cloudtrail-enabled",
                title="AWS CloudTrail Multi-Region Trail Exists",
                framework_control="CC7.2",
                status=CheckStatus.ERROR,
                observed_data={},
                remediation="Enable CloudTrail trail",
                reason=f"Failed to describe CloudTrail trails: {exc}",
            )

    def check_logging_active(self, trails: Optional[List[Dict[str, Any]]] = None) -> CheckItem:
        """SOC 2 CC7.2: Verify CloudTrail trail is actively logging events."""
        try:
            if trails is None:
                trails = self._describe_trails()

            if not trails:
                return self.make_item(
                    check_id="aws-cloudtrail-logging-active",
                    title="CloudTrail Trail Actively Recording Events",
                    framework_control="CC7.2",
                    status=CheckStatus.FAIL,
                    observed_data={"active_trails": []},
                    remediation="Configure and start logging on a CloudTrail trail.",
                    reason="No trails exist to verify logging status",
                )

            active_trails: List[str] = []
            inactive_trails: List[str] = []

            for t in trails:
                name = t["Name"]
                try:
                    status_resp = self.client.get_trail_status(Name=name)
                    if status_resp.get("IsLogging") is True:
                        active_trails.append(name)
                    else:
                        inactive_trails.append(name)
                except Exception:
                    inactive_trails.append(name)

            status = CheckStatus.PASS if active_trails else CheckStatus.FAIL
            reason = (
                f"Active logging confirmed on trail(s): {', '.join(active_trails)}"
                if active_trails
                else "No active CloudTrail trails are recording events"
            )
            return self.make_item(
                check_id="aws-cloudtrail-logging-active",
                title="CloudTrail Trail Actively Recording Events",
                framework_control="CC7.2",
                status=status,
                observed_data={
                    "active_trails": active_trails,
                    "inactive_trails": inactive_trails,
                },
                remediation="Call StartLogging on configured CloudTrail trails.",
                reason=reason,
            )
        except Exception as exc:
            return self.make_item(
                check_id="aws-cloudtrail-logging-active",
                title="CloudTrail Trail Actively Recording Events",
                framework_control="CC7.2",
                status=CheckStatus.ERROR,
                observed_data={},
                remediation="Verify CloudTrail status",
                reason=f"Failed to query CloudTrail status: {exc}",
            )

    def check_log_file_validation(self, trails: Optional[List[Dict[str, Any]]] = None) -> CheckItem:
        """SOC 2 CC7.2: Verify CloudTrail log file integrity validation is enabled."""
        try:
            if trails is None:
                trails = self._describe_trails()

            if not trails:
                return self.make_item(
                    check_id="aws-cloudtrail-log-validation",
                    title="CloudTrail Log File Integrity Validation Enabled",
                    framework_control="CC7.2",
                    status=CheckStatus.FAIL,
                    observed_data={"validated_trails": []},
                    remediation="Enable log file validation on CloudTrail trails.",
                    reason="No trails exist",
                )

            validated_trails = [
                t["Name"] for t in trails if t.get("LogFileValidationEnabled") is True
            ]
            status = CheckStatus.PASS if validated_trails else CheckStatus.FAIL
            reason = (
                f"Log file validation enabled on: {', '.join(validated_trails)}"
                if validated_trails
                else "Log file validation is disabled on all trails"
            )
            return self.make_item(
                check_id="aws-cloudtrail-log-validation",
                title="CloudTrail Log File Integrity Validation Enabled",
                framework_control="CC7.2",
                status=status,
                observed_data={
                    "total_trails": len(trails),
                    "validated_trails": validated_trails,
                },
                remediation="Enable log file validation via update-trail --enable-log-file-validation.",
                reason=reason,
            )
        except Exception as exc:
            return self.make_item(
                check_id="aws-cloudtrail-log-validation",
                title="CloudTrail Log File Integrity Validation Enabled",
                framework_control="CC7.2",
                status=CheckStatus.ERROR,
                observed_data={},
                remediation="Enable log file validation",
                reason=f"Failed to check log file validation: {exc}",
            )

    def check_kms_encryption(self, trails: Optional[List[Dict[str, Any]]] = None) -> CheckItem:
        """SOC 2 CC6.7: Verify CloudTrail trails are encrypted using KMS CMK."""
        try:
            if trails is None:
                trails = self._describe_trails()

            if not trails:
                return self.make_item(
                    check_id="aws-cloudtrail-kms",
                    title="CloudTrail Log Files Encrypted with Customer Managed KMS Key",
                    framework_control="CC6.7",
                    status=CheckStatus.FAIL,
                    observed_data={"kms_encrypted_trails": []},
                    remediation="Configure KMS CMK encryption on CloudTrail trails.",
                    reason="No trails exist",
                )

            kms_trails = [t["Name"] for t in trails if bool(t.get("KmsKeyId"))]
            status = CheckStatus.PASS if kms_trails else CheckStatus.FAIL
            reason = (
                f"KMS encryption configured on trail(s): {', '.join(kms_trails)}"
                if kms_trails
                else "No trails are configured with KMS customer-managed key encryption"
            )
            return self.make_item(
                check_id="aws-cloudtrail-kms",
                title="CloudTrail Log Files Encrypted with Customer Managed KMS Key",
                framework_control="CC6.7",
                status=status,
                observed_data={
                    "total_trails": len(trails),
                    "kms_encrypted_trails": kms_trails,
                },
                remediation="Attach a customer-managed AWS KMS key to the CloudTrail trail.",
                reason=reason,
            )
        except Exception as exc:
            return self.make_item(
                check_id="aws-cloudtrail-kms",
                title="CloudTrail Log Files Encrypted with Customer Managed KMS Key",
                framework_control="CC6.7",
                status=CheckStatus.ERROR,
                observed_data={},
                remediation="Configure KMS encryption",
                reason=f"Failed to check CloudTrail KMS settings: {exc}",
            )
