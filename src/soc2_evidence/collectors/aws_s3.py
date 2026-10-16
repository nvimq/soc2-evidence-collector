"""AWS S3 compliance evidence collector."""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

import boto3
from botocore.exceptions import ClientError

from soc2_evidence.collectors.base import BaseCollector
from soc2_evidence.models import CheckItem, CheckStatus


class AwsS3Collector(BaseCollector):
    """Collects S3 continuous-compliance evidence for SOC 2 CC6.6 & CC6.7."""

    collector_name = "aws_s3"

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
            "s3",
            region_name=self.region_name,
            endpoint_url=self.endpoint_url,
        )

    def collect(self) -> List[CheckItem]:
        items: List[CheckItem] = []
        buckets = self._list_buckets()
        items.append(self.check_default_encryption(buckets))
        items.append(self.check_public_access_block(buckets))
        items.append(self.check_versioning(buckets))
        items.append(self.check_tls_enforced(buckets))
        return items

    def _list_buckets(self) -> List[str]:
        try:
            resp = self.client.list_buckets()
            return [b["Name"] for b in resp.get("Buckets", [])]
        except Exception:
            return []

    def check_default_encryption(self, buckets: Optional[List[str]] = None) -> CheckItem:
        """SOC 2 CC6.7: Verify default server-side encryption is enabled on all S3 buckets."""
        try:
            if buckets is None:
                buckets = self._list_buckets()

            if not buckets:
                return self.make_item(
                    check_id="aws-s3-default-encryption",
                    title="S3 Bucket Default Encryption Enabled",
                    framework_control="CC6.7",
                    status=CheckStatus.PASS,
                    observed_data={"total_buckets": 0, "unencrypted_buckets": []},
                    remediation="Enable SSE-S3 or SSE-KMS on new buckets.",
                    reason="No S3 buckets present in account",
                )

            unencrypted: List[str] = []
            for b in buckets:
                try:
                    enc = self.client.get_bucket_encryption(Bucket=b)
                    rules = enc.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
                    if not rules:
                        unencrypted.append(b)
                except ClientError:
                    # ServerSideEncryptionConfigurationNotFoundError
                    unencrypted.append(b)

            status = CheckStatus.PASS if not unencrypted else CheckStatus.FAIL
            reason = (
                f"All {len(buckets)} S3 bucket(s) have default encryption enabled"
                if not unencrypted
                else f"{len(unencrypted)} of {len(buckets)} S3 bucket(s) lack default encryption: {', '.join(unencrypted)}"
            )
            return self.make_item(
                check_id="aws-s3-default-encryption",
                title="S3 Bucket Default Encryption Enabled",
                framework_control="CC6.7",
                status=status,
                observed_data={
                    "total_buckets": len(buckets),
                    "unencrypted_buckets": unencrypted,
                },
                remediation="Enable default SSE-S3 (AES256) or SSE-KMS encryption on unencrypted S3 buckets.",
                reason=reason,
            )
        except Exception as exc:
            return self.make_item(
                check_id="aws-s3-default-encryption",
                title="S3 Bucket Default Encryption Enabled",
                framework_control="CC6.7",
                status=CheckStatus.ERROR,
                observed_data={},
                remediation="Enable default encryption on S3 buckets",
                reason=f"Failed to inspect S3 bucket encryption: {exc}",
            )

    def check_public_access_block(self, buckets: Optional[List[str]] = None) -> CheckItem:
        """SOC 2 CC6.6: Verify S3 Block Public Access is fully enabled on all buckets."""
        try:
            if buckets is None:
                buckets = self._list_buckets()

            if not buckets:
                return self.make_item(
                    check_id="aws-s3-public-access-block",
                    title="S3 Account & Bucket Public Access Block Enabled",
                    framework_control="CC6.6",
                    status=CheckStatus.PASS,
                    observed_data={"total_buckets": 0, "non_compliant_buckets": []},
                    remediation="Enable Public Access Block on all S3 buckets.",
                    reason="No S3 buckets present in account",
                )

            non_compliant: List[Dict[str, Any]] = []
            for b in buckets:
                try:
                    pab = self.client.get_public_access_block(Bucket=b)
                    cfg = pab.get("PublicAccessBlockConfiguration", {})
                    is_complete = (
                        cfg.get("BlockPublicAcls") is True
                        and cfg.get("IgnorePublicAcls") is True
                        and cfg.get("BlockPublicPolicy") is True
                        and cfg.get("RestrictPublicBuckets") is True
                    )
                    if not is_complete:
                        non_compliant.append({"bucket": b, "configuration": cfg})
                except ClientError:
                    non_compliant.append({"bucket": b, "configuration": None})

            status = CheckStatus.PASS if not non_compliant else CheckStatus.FAIL
            reason = (
                f"All {len(buckets)} bucket(s) have full Public Access Block configured"
                if not non_compliant
                else f"{len(non_compliant)} of {len(buckets)} bucket(s) lack complete Public Access Block"
            )
            return self.make_item(
                check_id="aws-s3-public-access-block",
                title="S3 Account & Bucket Public Access Block Enabled",
                framework_control="CC6.6",
                status=status,
                observed_data={
                    "total_buckets": len(buckets),
                    "non_compliant_buckets": non_compliant,
                },
                remediation="Enable all 4 S3 Public Access Block settings (BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets).",
                reason=reason,
            )
        except Exception as exc:
            return self.make_item(
                check_id="aws-s3-public-access-block",
                title="S3 Account & Bucket Public Access Block Enabled",
                framework_control="CC6.6",
                status=CheckStatus.ERROR,
                observed_data={},
                remediation="Enable S3 Public Access Block",
                reason=f"Failed to inspect S3 Public Access Block: {exc}",
            )

    def check_versioning(self, buckets: Optional[List[str]] = None) -> CheckItem:
        """SOC 2 CC6.7: Verify S3 bucket versioning is enabled for data protection/recovery."""
        try:
            if buckets is None:
                buckets = self._list_buckets()

            if not buckets:
                return self.make_item(
                    check_id="aws-s3-versioning",
                    title="S3 Bucket Object Versioning Enabled",
                    framework_control="CC6.7",
                    status=CheckStatus.PASS,
                    observed_data={"total_buckets": 0, "unversioned_buckets": []},
                    remediation="Enable S3 versioning on buckets.",
                    reason="No S3 buckets present in account",
                )

            unversioned: List[str] = []
            for b in buckets:
                try:
                    ver = self.client.get_bucket_versioning(Bucket=b)
                    if ver.get("Status") != "Enabled":
                        unversioned.append(b)
                except ClientError:
                    unversioned.append(b)

            status = CheckStatus.PASS if not unversioned else CheckStatus.FAIL
            reason = (
                f"All {len(buckets)} bucket(s) have object versioning enabled"
                if not unversioned
                else f"{len(unversioned)} of {len(buckets)} bucket(s) lack object versioning: {', '.join(unversioned)}"
            )
            return self.make_item(
                check_id="aws-s3-versioning",
                title="S3 Bucket Object Versioning Enabled",
                framework_control="CC6.7",
                status=status,
                observed_data={
                    "total_buckets": len(buckets),
                    "unversioned_buckets": unversioned,
                },
                remediation="Enable versioning on all production and sensitive S3 buckets.",
                reason=reason,
            )
        except Exception as exc:
            return self.make_item(
                check_id="aws-s3-versioning",
                title="S3 Bucket Object Versioning Enabled",
                framework_control="CC6.7",
                status=CheckStatus.ERROR,
                observed_data={},
                remediation="Enable S3 versioning",
                reason=f"Failed to inspect S3 versioning: {exc}",
            )

    def check_tls_enforced(self, buckets: Optional[List[str]] = None) -> CheckItem:
        """SOC 2 CC6.6: Verify S3 bucket policies explicitly enforce TLS (deny insecure transport)."""
        try:
            if buckets is None:
                buckets = self._list_buckets()

            if not buckets:
                return self.make_item(
                    check_id="aws-s3-tls-enforced",
                    title="S3 Buckets Deny Insecure (Non-TLS/HTTP) Transport",
                    framework_control="CC6.6",
                    status=CheckStatus.PASS,
                    observed_data={"total_buckets": 0, "non_compliant_buckets": []},
                    remediation="Attach bucket policy denying requests when aws:SecureTransport is false.",
                    reason="No S3 buckets present in account",
                )

            non_compliant: List[str] = []
            for b in buckets:
                has_tls_deny = False
                try:
                    pol_resp = self.client.get_bucket_policy(Bucket=b)
                    policy = json.loads(pol_resp.get("Policy", "{}"))
                    statements = policy.get("Statement", [])
                    if isinstance(statements, dict):
                        statements = [statements]

                    for stmt in statements:
                        effect = stmt.get("Effect", "")
                        cond = stmt.get("Condition", {})
                        bool_cond = cond.get("Bool", {})
                        sec_transport = bool_cond.get("aws:SecureTransport")
                        if effect == "Deny" and (
                            sec_transport is False or sec_transport == "false"
                        ):
                            has_tls_deny = True
                            break
                except ClientError:
                    has_tls_deny = False

                if not has_tls_deny:
                    non_compliant.append(b)

            status = CheckStatus.PASS if not non_compliant else CheckStatus.FAIL
            reason = (
                f"All {len(buckets)} bucket(s) enforce TLS in bucket policies"
                if not non_compliant
                else f"{len(non_compliant)} of {len(buckets)} bucket(s) lack TLS enforcement policy: {', '.join(non_compliant)}"
            )
            return self.make_item(
                check_id="aws-s3-tls-enforced",
                title="S3 Buckets Deny Insecure (Non-TLS/HTTP) Transport",
                framework_control="CC6.6",
                status=status,
                observed_data={
                    "total_buckets": len(buckets),
                    "non_compliant_buckets": non_compliant,
                },
                remediation="Attach bucket policy explicitly denying access when 'aws:SecureTransport' is false.",
                reason=reason,
            )
        except Exception as exc:
            return self.make_item(
                check_id="aws-s3-tls-enforced",
                title="S3 Buckets Deny Insecure (Non-TLS/HTTP) Transport",
                framework_control="CC6.6",
                status=CheckStatus.ERROR,
                observed_data={},
                remediation="Attach TLS enforcement policy",
                reason=f"Failed to inspect S3 bucket policies: {exc}",
            )
