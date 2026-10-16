"""AWS IAM compliance evidence collector."""

from __future__ import annotations

import csv
import io
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

import boto3
from botocore.exceptions import ClientError

from soc2_evidence.collectors.base import BaseCollector
from soc2_evidence.models import CheckItem, CheckStatus


class AwsIamCollector(BaseCollector):
    """Collects IAM continuous-compliance evidence for SOC 2 CC6.1 & CC6.2."""

    collector_name = "aws_iam"

    def __init__(
        self,
        session: Optional[boto3.Session] = None,
        endpoint_url: Optional[str] = None,
        region_name: str = "us-east-1",
        key_max_age_days: int = 90,
        credential_unused_days: int = 90,
    ) -> None:
        self.session = session or boto3.Session()
        self.endpoint_url = endpoint_url
        self.region_name = region_name
        self.key_max_age_days = key_max_age_days
        self.credential_unused_days = credential_unused_days
        self.client = self.session.client(
            "iam",
            region_name=self.region_name,
            endpoint_url=self.endpoint_url,
        )

    def collect(self) -> List[CheckItem]:
        items: List[CheckItem] = []
        items.append(self.check_root_mfa())
        items.append(self.check_root_access_keys())
        items.append(self.check_user_mfa())
        items.append(self.check_key_rotation())
        items.append(self.check_password_policy())
        items.append(self.check_unused_credentials())
        return items

    def _get_account_summary(self) -> Dict[str, Any]:
        resp = self.client.get_account_summary()
        return resp.get("SummaryMap", {})

    def check_root_mfa(self) -> CheckItem:
        """SOC 2 CC6.1: Verify root account MFA is enabled."""
        try:
            summary = self._get_account_summary()
            mfa_enabled = bool(summary.get("AccountMFAEnabled", 0) == 1)
            status = CheckStatus.PASS if mfa_enabled else CheckStatus.FAIL
            reason = (
                "Root MFA is enabled" if mfa_enabled else "Root account does not have MFA enabled"
            )
            return self.make_item(
                check_id="aws-iam-root-mfa",
                title="Root Account Multi-Factor Authentication",
                framework_control="CC6.1",
                status=status,
                observed_data={"account_mfa_enabled": mfa_enabled},
                remediation="Enable hardware or virtual MFA on the AWS root account via AWS IAM Console.",
                reason=reason,
            )
        except Exception as exc:
            return self.make_item(
                check_id="aws-iam-root-mfa",
                title="Root Account Multi-Factor Authentication",
                framework_control="CC6.1",
                status=CheckStatus.ERROR,
                observed_data={},
                remediation="Enable root MFA",
                reason=f"Failed to query IAM account summary: {exc}",
            )

    def check_root_access_keys(self) -> CheckItem:
        """SOC 2 CC6.1: Verify root account has no active access keys."""
        try:
            summary = self._get_account_summary()
            keys_present = bool(summary.get("AccountAccessKeysPresent", 0) == 1)
            status = CheckStatus.PASS if not keys_present else CheckStatus.FAIL
            reason = (
                "No active root access keys found"
                if not keys_present
                else "Root account has active access keys present"
            )
            return self.make_item(
                check_id="aws-iam-root-access-keys",
                title="Root Account Access Keys Revoked",
                framework_control="CC6.1",
                status=status,
                observed_data={"account_access_keys_present": keys_present},
                remediation="Delete root access keys and migrate administration to IAM roles.",
                reason=reason,
            )
        except Exception as exc:
            return self.make_item(
                check_id="aws-iam-root-access-keys",
                title="Root Account Access Keys Revoked",
                framework_control="CC6.1",
                status=CheckStatus.ERROR,
                observed_data={},
                remediation="Delete root access keys",
                reason=f"Failed to query account access keys: {exc}",
            )

    def check_user_mfa(self) -> CheckItem:
        """SOC 2 CC6.1: Verify all IAM users with console access have MFA enabled."""
        try:
            paginator = self.client.get_paginator("list_users")
            users_without_mfa: List[str] = []
            console_users_count = 0
            total_users_count = 0

            for page in paginator.paginate():
                for user in page.get("Users", []):
                    username = user["UserName"]
                    total_users_count += 1
                    # Check if user has a login profile (console access)
                    has_console = False
                    try:
                        self.client.get_login_profile(UserName=username)
                        has_console = True
                        console_users_count += 1
                    except ClientError as ce:
                        if ce.response["Error"]["Code"] != "NoSuchEntity":
                            # Permission or unexpected error
                            pass

                    if has_console:
                        mfa_devices = self.client.list_mfa_devices(UserName=username).get(
                            "MFADevices", []
                        )
                        if not mfa_devices:
                            users_without_mfa.append(username)

            status = CheckStatus.PASS if not users_without_mfa else CheckStatus.FAIL
            reason = (
                f"All {console_users_count} console users have MFA configured"
                if not users_without_mfa
                else f"{len(users_without_mfa)} console user(s) lack MFA: {', '.join(users_without_mfa)}"
            )
            return self.make_item(
                check_id="aws-iam-user-mfa",
                title="IAM Users Console MFA Enforced",
                framework_control="CC6.1",
                status=status,
                observed_data={
                    "total_users": total_users_count,
                    "console_users": console_users_count,
                    "users_without_mfa": users_without_mfa,
                },
                remediation="Require all IAM users with console login profiles to activate MFA.",
                reason=reason,
            )
        except Exception as exc:
            return self.make_item(
                check_id="aws-iam-user-mfa",
                title="IAM Users Console MFA Enforced",
                framework_control="CC6.1",
                status=CheckStatus.ERROR,
                observed_data={},
                remediation="Require console users to enable MFA",
                reason=f"Failed to list IAM users or MFA devices: {exc}",
            )

    def check_key_rotation(self) -> CheckItem:
        """SOC 2 CC6.2: Verify active access keys are rotated within 90 days."""
        try:
            now = datetime.now(timezone.utc)
            stale_keys: List[Dict[str, Any]] = []
            active_keys_count = 0

            paginator = self.client.get_paginator("list_users")
            for page in paginator.paginate():
                for user in page.get("Users", []):
                    username = user["UserName"]
                    keys_resp = self.client.list_access_keys(UserName=username)
                    for key in keys_resp.get("AccessKeyMetadata", []):
                        if key.get("Status") == "Active":
                            active_keys_count += 1
                            created = key["CreateDate"]
                            if created.tzinfo is None:
                                created = created.replace(tzinfo=timezone.utc)
                            age_days = (now - created).days
                            if age_days > self.key_max_age_days:
                                stale_keys.append(
                                    {
                                        "user": username,
                                        "access_key_id": key["AccessKeyId"],
                                        "age_days": age_days,
                                        "created_at": created.isoformat(),
                                    }
                                )

            status = CheckStatus.PASS if not stale_keys else CheckStatus.FAIL
            reason = (
                f"All {active_keys_count} active access keys are within {self.key_max_age_days} days age limit"
                if not stale_keys
                else f"Found {len(stale_keys)} active access key(s) older than {self.key_max_age_days} days"
            )
            return self.make_item(
                check_id="aws-iam-key-rotation",
                title="IAM Access Keys Rotated within 90 Days",
                framework_control="CC6.2",
                status=status,
                observed_data={
                    "active_keys_count": active_keys_count,
                    "stale_keys": stale_keys,
                    "max_allowed_age_days": self.key_max_age_days,
                },
                remediation=f"Rotate active IAM access keys older than {self.key_max_age_days} days or deactivate them.",
                reason=reason,
            )
        except Exception as exc:
            return self.make_item(
                check_id="aws-iam-key-rotation",
                title="IAM Access Keys Rotated within 90 Days",
                framework_control="CC6.2",
                status=CheckStatus.ERROR,
                observed_data={},
                remediation="Rotate old access keys",
                reason=f"Failed to inspect access key ages: {exc}",
            )

    def check_password_policy(self) -> CheckItem:
        """SOC 2 CC6.1: Verify strong password policy is configured."""
        try:
            resp = self.client.get_account_password_policy()
            policy = resp.get("PasswordPolicy", {})
            min_len = policy.get("MinimumPasswordLength", 0)
            symbols = policy.get("RequireSymbols", False)
            numbers = policy.get("RequireNumbers", False)
            upper = policy.get("RequireUppercaseCharacters", False)
            lower = policy.get("RequireLowercaseCharacters", False)

            compliant = min_len >= 14 and symbols and numbers and upper and lower
            status = CheckStatus.PASS if compliant else CheckStatus.FAIL
            deficiencies = []
            if min_len < 14:
                deficiencies.append(f"minimum length {min_len} < 14")
            if not symbols:
                deficiencies.append("symbols not required")
            if not numbers:
                deficiencies.append("numbers not required")
            if not upper:
                deficiencies.append("uppercase not required")
            if not lower:
                deficiencies.append("lowercase not required")

            reason = (
                "Password policy meets strength requirements (min length >= 14, uppercase, lowercase, numbers, symbols)"
                if compliant
                else f"Password policy deficiencies: {', '.join(deficiencies)}"
            )

            return self.make_item(
                check_id="aws-iam-password-policy",
                title="IAM Strong Password Policy Enforced",
                framework_control="CC6.1",
                status=status,
                observed_data={
                    "minimum_password_length": min_len,
                    "require_symbols": symbols,
                    "require_numbers": numbers,
                    "require_uppercase_characters": upper,
                    "require_lowercase_characters": lower,
                },
                remediation="Update IAM password policy to require minimum 14 characters, uppercase, lowercase, numbers, and symbols.",
                reason=reason,
            )
        except ClientError as ce:
            if ce.response["Error"]["Code"] == "NoSuchEntity":
                return self.make_item(
                    check_id="aws-iam-password-policy",
                    title="IAM Strong Password Policy Enforced",
                    framework_control="CC6.1",
                    status=CheckStatus.FAIL,
                    observed_data={"policy_exists": False},
                    remediation="Configure an IAM password policy on the account.",
                    reason="No account password policy is defined",
                )
            return self.make_item(
                check_id="aws-iam-password-policy",
                title="IAM Strong Password Policy Enforced",
                framework_control="CC6.1",
                status=CheckStatus.ERROR,
                observed_data={},
                remediation="Configure IAM password policy",
                reason=f"Failed to query password policy: {ce}",
            )
        except Exception as exc:
            return self.make_item(
                check_id="aws-iam-password-policy",
                title="IAM Strong Password Policy Enforced",
                framework_control="CC6.1",
                status=CheckStatus.ERROR,
                observed_data={},
                remediation="Configure IAM password policy",
                reason=f"Failed to query password policy: {exc}",
            )

    def check_unused_credentials(self) -> CheckItem:
        """SOC 2 CC6.2: Verify unused credentials (>90 days inactive) are deprovisioned."""
        try:
            # Trigger report generation
            self.client.generate_credential_report()
            rep = self.client.get_credential_report()
            content = rep["Content"].decode("utf-8")
            reader = csv.DictReader(io.StringIO(content))

            now = datetime.now(timezone.utc)
            unused_findings: List[Dict[str, Any]] = []

            for row in reader:
                username = row.get("user")
                if not username or username == "<root_account>":
                    continue

                # Check console password usage
                if row.get("password_enabled") == "true":
                    pwd_last_used = row.get("password_last_used")
                    if pwd_last_used and pwd_last_used not in (
                        "no_information",
                        "N/A",
                        "not_supported",
                    ):
                        try:
                            last_used_dt = datetime.fromisoformat(
                                pwd_last_used.replace("Z", "+00:00")
                            )
                            if (now - last_used_dt).days > self.credential_unused_days:
                                unused_findings.append(
                                    {
                                        "user": username,
                                        "type": "console_password",
                                        "last_used": pwd_last_used,
                                        "days_inactive": (now - last_used_dt).days,
                                    }
                                )
                        except ValueError:
                            pass
                    elif pwd_last_used in ("no_information", "N/A"):
                        # Never used: check user creation time
                        created = row.get("user_creation_time")
                        if created:
                            try:
                                created_dt = datetime.fromisoformat(created.replace("Z", "+00:00"))
                                if (now - created_dt).days > self.credential_unused_days:
                                    unused_findings.append(
                                        {
                                            "user": username,
                                            "type": "console_password_never_used",
                                            "user_creation_time": created,
                                            "days_inactive": (now - created_dt).days,
                                        }
                                    )
                            except ValueError:
                                pass

                # Check access key 1
                if row.get("access_key_1_active") == "true":
                    k1_used = row.get("access_key_1_last_used_date")
                    if k1_used and k1_used not in ("N/A", "not_supported"):
                        try:
                            k1_dt = datetime.fromisoformat(k1_used.replace("Z", "+00:00"))
                            if (now - k1_dt).days > self.credential_unused_days:
                                unused_findings.append(
                                    {
                                        "user": username,
                                        "type": "access_key_1",
                                        "last_used": k1_used,
                                        "days_inactive": (now - k1_dt).days,
                                    }
                                )
                        except ValueError:
                            pass
                    elif k1_used in ("N/A", None):
                        k1_rot = row.get("access_key_1_last_rotated")
                        if k1_rot and k1_rot != "N/A":
                            try:
                                rot_dt = datetime.fromisoformat(k1_rot.replace("Z", "+00:00"))
                                if (now - rot_dt).days > self.credential_unused_days:
                                    unused_findings.append(
                                        {
                                            "user": username,
                                            "type": "access_key_1_never_used",
                                            "rotated_time": k1_rot,
                                            "days_inactive": (now - rot_dt).days,
                                        }
                                    )
                            except ValueError:
                                pass

                # Check access key 2
                if row.get("access_key_2_active") == "true":
                    k2_used = row.get("access_key_2_last_used_date")
                    if k2_used and k2_used not in ("N/A", "not_supported"):
                        try:
                            k2_dt = datetime.fromisoformat(k2_used.replace("Z", "+00:00"))
                            if (now - k2_dt).days > self.credential_unused_days:
                                unused_findings.append(
                                    {
                                        "user": username,
                                        "type": "access_key_2",
                                        "last_used": k2_used,
                                        "days_inactive": (now - k2_dt).days,
                                    }
                                )
                        except ValueError:
                            pass

            status = CheckStatus.PASS if not unused_findings else CheckStatus.FAIL
            reason = (
                f"No credentials inactive for more than {self.credential_unused_days} days"
                if not unused_findings
                else f"Found {len(unused_findings)} credential(s) inactive for >{self.credential_unused_days} days"
            )
            return self.make_item(
                check_id="aws-iam-unused-credentials",
                title="Unused IAM Credentials Deprovisioned",
                framework_control="CC6.2",
                status=status,
                observed_data={
                    "unused_credentials": unused_findings,
                    "threshold_days": self.credential_unused_days,
                },
                remediation=f"Deactivate or delete credentials unused for more than {self.credential_unused_days} days.",
                reason=reason,
            )
        except Exception as exc:
            return self.make_item(
                check_id="aws-iam-unused-credentials",
                title="Unused IAM Credentials Deprovisioned",
                framework_control="CC6.2",
                status=CheckStatus.ERROR,
                observed_data={},
                remediation="Disable unused credentials",
                reason=f"Failed to generate or parse IAM credential report: {exc}",
            )
