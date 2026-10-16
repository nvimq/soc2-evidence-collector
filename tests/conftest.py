"""Pytest configuration and test environment isolation."""

import os

import pytest

# Ensure dummy credentials for boto3 so tests NEVER touch real AWS
os.environ["AWS_ACCESS_KEY_ID"] = "mock-testing-key-id"
os.environ["AWS_SECRET_ACCESS_KEY"] = "mock-testing-secret-access-key"
os.environ["AWS_SECURITY_TOKEN"] = "mock-testing-security-token"
os.environ["AWS_SESSION_TOKEN"] = "mock-testing-session-token"
os.environ["AWS_DEFAULT_REGION"] = "us-east-1"
os.environ["AWS_REGION"] = "us-east-1"


@pytest.fixture(autouse=True)
def aws_credentials_env(monkeypatch):
    """Ensure environment is securely mocked for all tests."""
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "mock-testing-key-id")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "mock-testing-secret-access-key")
    monkeypatch.setenv("AWS_SECURITY_TOKEN", "mock-testing-security-token")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "mock-testing-session-token")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("AWS_REGION", "us-east-1")
