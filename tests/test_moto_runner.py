"""Tests for in-process seeded Moto server."""

import boto3

from soc2_evidence.server.moto_runner import SeededMotoServer


def test_seeded_moto_server():
    """Verify that SeededMotoServer starts, seeds resources, and stops cleanly."""
    with SeededMotoServer() as server:
        assert server.endpoint_url.startswith("http://127.0.0.1:")

        s3 = boto3.client(
            "s3",
            endpoint_url=server.endpoint_url,
            region_name="us-east-1",
            aws_access_key_id="test",
            aws_secret_access_key="test",
        )
        buckets = [b["Name"] for b in s3.list_buckets()["Buckets"]]
        assert "prod-data-archive" in buckets
        assert "dev-public-assets" in buckets

        iam = boto3.client(
            "iam",
            endpoint_url=server.endpoint_url,
            region_name="us-east-1",
            aws_access_key_id="test",
            aws_secret_access_key="test",
        )
        users = [u["UserName"] for u in iam.list_users()["Users"]]
        assert "alice" in users
        assert "bob" in users
