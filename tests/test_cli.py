"""Tests for soc2-evidence CLI commands."""

import json
from pathlib import Path

from click.testing import CliRunner
from moto import mock_aws

from soc2_evidence.cli import cli
from soc2_evidence.server.gitlab_mock import GitLabFixtureServer


def test_cli_keygen(tmp_path: Path):
    """Test 'soc2-evidence keygen' command."""
    runner = CliRunner()
    priv_file = tmp_path / "k.pem"
    pub_file = tmp_path / "p.pem"

    result = runner.invoke(cli, ["keygen", "--out-key", str(priv_file), "--out-pub", str(pub_file)])
    assert result.exit_code == 0
    assert "Private key saved to" in result.output
    assert priv_file.exists()
    assert pub_file.exists()


def test_cli_collect_sign_verify_report_pipeline(tmp_path: Path):
    """End-to-end test of collect, sign, verify, and report commands."""
    runner = CliRunner()

    priv_file = tmp_path / "sign_key.pem"
    pub_file = tmp_path / "pub_key.pem"
    bundle_file = tmp_path / "bundle.json"
    report_md = tmp_path / "report.md"
    report_html = tmp_path / "report.html"

    # 1. Keygen
    res_keygen = runner.invoke(
        cli, ["keygen", "--out-key", str(priv_file), "--out-pub", str(pub_file)]
    )
    assert res_keygen.exit_code == 0

    # 2. Run GitLab server
    with GitLabFixtureServer() as gl_server:
        with mock_aws():
            # 3. Collect & sign in one pass
            res_collect = runner.invoke(
                cli,
                [
                    "collect",
                    "--aws-region",
                    "us-east-1",
                    "--gitlab-url",
                    gl_server.base_url,
                    "--gitlab-project-id",
                    "101",
                    "--sign-key",
                    str(priv_file),
                    "-o",
                    str(bundle_file),
                ],
            )
            assert res_collect.exit_code == 0
            assert "Successfully generated evidence bundle" in res_collect.output
            assert bundle_file.exists()

    # 4. Verify valid bundle
    res_verify = runner.invoke(cli, ["verify", str(bundle_file), "--pubkey", str(pub_file)])
    assert res_verify.exit_code == 0
    assert "VERIFICATION SUCCESS" in res_verify.output

    # 5. Tamper with bundle and verify failure
    data = json.loads(bundle_file.read_text())
    data["items"][0]["status"] = "fail" if data["items"][0]["status"] == "pass" else "pass"
    tampered_file = tmp_path / "tampered_bundle.json"
    tampered_file.write_text(json.dumps(data, indent=2))

    res_tamper = runner.invoke(cli, ["verify", str(tampered_file), "--pubkey", str(pub_file)])
    assert res_tamper.exit_code != 0
    assert "TAMPER DETECTED" in res_tamper.output

    # 6. Generate report
    res_report = runner.invoke(
        cli,
        ["report", str(bundle_file), "-o", str(report_md), "--html", str(report_html)],
    )
    assert res_report.exit_code == 0
    assert report_md.exists()
    assert report_html.exists()
    assert "SOC 2 Continuous Compliance Evidence Report" in report_md.read_text()
    assert "<!DOCTYPE html>" in report_html.read_text()


def test_cli_standalone_sign(tmp_path: Path):
    """Test 'soc2-evidence sign' on an unsigned bundle."""
    runner = CliRunner()
    priv_file = tmp_path / "key.pem"
    pub_file = tmp_path / "pub.pem"
    bundle_file = tmp_path / "unsigned.json"
    signed_file = tmp_path / "signed.json"

    runner.invoke(cli, ["keygen", "--out-key", str(priv_file), "--out-pub", str(pub_file)])

    with mock_aws():
        runner.invoke(
            cli,
            [
                "collect",
                "--no-gitlab",
                "--aws-region",
                "us-east-1",
                "-o",
                str(bundle_file),
            ],
        )

    res_sign = runner.invoke(
        cli,
        ["sign", str(bundle_file), "--key", str(priv_file), "-o", str(signed_file)],
    )
    assert res_sign.exit_code == 0
    assert "Signed bundle saved to" in res_sign.output

    res_verify = runner.invoke(cli, ["verify", str(signed_file), "--pubkey", str(pub_file)])
    assert res_verify.exit_code == 0
    assert "VERIFICATION SUCCESS" in res_verify.output
