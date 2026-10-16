"""Moto server launcher and AWS compliance state seeder for demos and testing."""

from __future__ import annotations

import json
import socket
from typing import Dict, Tuple
import boto3
from moto.iam import iam_backends
from moto.server import ThreadedMotoServer


def get_free_port() -> int:
    """Find an available TCP port on localhost."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


class SeededMotoServer:
    """Threaded local AWS Moto server pre-seeded with mixed SOC 2 compliance states."""

    def __init__(self, port: int = 0, region: str = "us-east-1") -> None:
        self.port = port or get_free_port()
        self.region = region
        self.endpoint_url = f"http://127.0.0.1:{self.port}"
        self._server = ThreadedMotoServer(ip_address="127.0.0.1", port=self.port)

    def start(self) -> str:
        """Start Moto server and seed mixed-compliance AWS resources."""
        self._server.start()
        self._seed_resources()
        return self.endpoint_url

    def stop(self) -> None:
        """Stop Moto server."""
        self._server.stop()

    def _seed_resources(self) -> None:
        """Seed AWS resources with deliberately mixed compliance states."""
        session = boto3.Session(
            aws_access_key_id="mock-demo-access-key",
            aws_secret_access_key="mock-demo-secret-key",
            region_name=self.region,
        )

        # 1. IAM Seeding
        iam = session.client("iam", endpoint_url=self.endpoint_url)

        # Seed strong password policy (COMPLIANT)
        iam.update_account_password_policy(
            MinimumPasswordLength=14,
            RequireSymbols=True,
            RequireNumbers=True,
            RequireUppercaseCharacters=True,
            RequireLowercaseCharacters=True,
        )

        # Compliant user: alice with MFA
        iam.create_user(UserName="alice")
        iam.create_login_profile(UserName="alice", Password="Password14Chars!@#")
        iam.enable_mfa_device(
            UserName="alice",
            SerialNumber="arn:aws:iam::123456789012:mfa/alice-mfa",
            AuthenticationCode1="123456",
            AuthenticationCode2="654321",
        )

        # Non-compliant user: bob without MFA (DELIBERATE FAILURE)
        iam.create_user(UserName="bob")
        iam.create_login_profile(UserName="bob", Password="Password14Chars!@#")

        # Service user with active access key
        iam.create_user(UserName="svc-deployer")
        iam.create_access_key(UserName="svc-deployer")

        # Configure root summary in Moto backend: Root MFA active, no root keys
        iam.get_account_summary()
        for backend_dict in iam_backends.values():
            if "global" in backend_dict:
                backend = backend_dict["global"]
                if hasattr(backend, "account_summary"):
                    backend.account_summary._account_mfa_enabled = 1
                    backend.account_summary._account_access_keys_present = 0

        # 2. S3 Seeding
        s3 = session.client("s3", endpoint_url=self.endpoint_url)

        # Compliant bucket: prod-data-archive
        s3.create_bucket(Bucket="prod-data-archive")
        s3.put_bucket_encryption(
            Bucket="prod-data-archive",
            ServerSideEncryptionConfiguration={
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
            },
        )
        s3.put_bucket_versioning(
            Bucket="prod-data-archive",
            VersioningConfiguration={"Status": "Enabled"},
        )
        s3.put_public_access_block(
            Bucket="prod-data-archive",
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
        tls_policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "EnforceTLS",
                    "Effect": "Deny",
                    "Principal": "*",
                    "Action": "s3:*",
                    "Resource": [
                        "arn:aws:s3:::prod-data-archive",
                        "arn:aws:s3:::prod-data-archive/*",
                    ],
                    "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                }
            ],
        }
        s3.put_bucket_policy(Bucket="prod-data-archive", Policy=json.dumps(tls_policy))

        # Non-compliant bucket: dev-public-assets (DELIBERATE FAILURES)
        # Missing encryption, versioning, public access block, TLS policy
        s3.create_bucket(Bucket="dev-public-assets")

        # Bucket for audit logs
        s3.create_bucket(Bucket="audit-logs-bucket")

        # 3. CloudTrail Seeding (COMPLIANT)
        ct = session.client("cloudtrail", endpoint_url=self.endpoint_url)
        ct.create_trail(
            Name="secops-audit-trail",
            S3BucketName="audit-logs-bucket",
            IsMultiRegionTrail=True,
            EnableLogFileValidation=True,
            KmsKeyId="arn:aws:kms:us-east-1:123456789012:key/secops-trail-key",
        )
        ct.start_logging(Name="secops-audit-trail")

        # 4. AWS Config Seeding (COMPLIANT)
        config = session.client("config", endpoint_url=self.endpoint_url)
        config.put_configuration_recorder(
            ConfigurationRecorder={
                "name": "default-recorder",
                "roleARN": "arn:aws:iam::123456789012:role/config-recorder-role",
            }
        )
        config.put_delivery_channel(
            DeliveryChannel={
                "name": "default-channel",
                "s3BucketName": "audit-logs-bucket",
            }
        )
        config.start_configuration_recorder(ConfigurationRecorderName="default-recorder")

    def __enter__(self) -> SeededMotoServer:
        self.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.stop()
