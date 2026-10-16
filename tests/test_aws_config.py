"""Tests for AWS Config compliance evidence collector."""

import boto3
import pytest
from moto import mock_aws

from soc2_evidence.collectors.aws_config import AwsConfigCollector
from soc2_evidence.models import CheckStatus


@pytest.fixture
def config_client():
    with mock_aws():
        client = boto3.client("config", region_name="us-east-1")
        yield client


def test_aws_config_compliant(config_client):
    """Active configuration recorder and delivery channel must yield PASS."""
    config_client.put_configuration_recorder(
        ConfigurationRecorder={
            "name": "default-recorder",
            "roleARN": "arn:aws:iam::123456789012:role/config-role",
        }
    )
    config_client.put_delivery_channel(
        DeliveryChannel={
            "name": "default-channel",
            "s3BucketName": "config-bucket",
        }
    )
    config_client.start_configuration_recorder(ConfigurationRecorderName="default-recorder")

    collector = AwsConfigCollector()
    item = collector.check_recorder_active()

    assert item.status == CheckStatus.PASS
    assert item.framework_control == "CC7.1"
    assert "default-recorder" in item.observed_data["active_recorders"]


def test_aws_config_no_recorders(config_client):
    """When no configuration recorders are configured, check must FAIL."""
    collector = AwsConfigCollector()
    item = collector.check_recorder_active()

    assert item.status == CheckStatus.FAIL
    assert "No AWS Config configuration recorders are defined" in item.reason


def test_aws_config_recorder_stopped(config_client):
    """Recorder created but stopped must yield FAIL."""
    config_client.put_configuration_recorder(
        ConfigurationRecorder={
            "name": "stopped-recorder",
            "roleARN": "arn:aws:iam::123456789012:role/config-role",
        }
    )
    config_client.put_delivery_channel(
        DeliveryChannel={
            "name": "default-channel",
            "s3BucketName": "config-bucket",
        }
    )
    # Notice: start_configuration_recorder is NOT called

    collector = AwsConfigCollector()
    item = collector.check_recorder_active()

    assert item.status == CheckStatus.FAIL
    assert "no configuration recorder is currently in 'recording' state" in item.reason
