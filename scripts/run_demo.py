#!/usr/bin/env python3
"""End-to-end demo runner for SOC 2 Continuous Evidence Collector.

Spins up an in-process Moto server seeded with mixed compliance states,
starts a local GitLab fixture replay server, collects and signs evidence,
verifies cryptographic integrity, demonstrates tamper detection, and renders reports.
"""

from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path

from click.testing import CliRunner

from soc2_evidence.cli import cli
from soc2_evidence.server.gitlab_mock import GitLabFixtureServer
from soc2_evidence.server.moto_runner import SeededMotoServer


def print_banner(text: str) -> None:
    print(f"\n{'=' * 70}\n{text}\n{'=' * 70}")


def main() -> int:
    repo_root = Path(__file__).parent.parent
    out_dir = repo_root / "out"
    examples_dir = repo_root / "examples"
    out_dir.mkdir(parents=True, exist_ok=True)
    examples_dir.mkdir(parents=True, exist_ok=True)

    priv_key_path = out_dir / "demo_key.pem"
    pub_key_path = out_dir / "demo_pub.pem"
    bundle_path = out_dir / "demo_bundle.json"
    signed_bundle_path = out_dir / "demo_signed_bundle.json"
    tampered_bundle_path = out_dir / "demo_tampered_bundle.json"
    report_md_path = out_dir / "demo_report.md"
    report_html_path = out_dir / "demo_report.html"

    runner = CliRunner()

    print_banner("1. Initializing Local Mock Infrastructure (Moto & GitLab Replay)")
    print("[*] Starting in-process seeded Moto AWS server...")
    with SeededMotoServer() as moto_server:
        print(f"[+] Moto AWS server running on {moto_server.endpoint_url}")
        print("    Seeded IAM: Root MFA active, Alice (MFA), Bob (No MFA - intentional failure)")
        print(
            "    Seeded S3: prod-data-archive (compliant), dev-public-assets (unencrypted/public - failure)"
        )
        print("    Seeded CloudTrail: secops-audit-trail (multi-region, validated, KMS)")
        print("    Seeded Config: default recorder active with delivery channel")

        print("[*] Starting in-process GitLab REST API fixture replay server...")
        with GitLabFixtureServer() as gitlab_server:
            print(f"[+] GitLab mock server running on {gitlab_server.base_url}")
            print("    Targeting Project 101 (platform-infrastructure)")

            print_banner("2. Cryptographic Key Generation (Ed25519)")
            res_keygen = runner.invoke(
                cli,
                ["keygen", "--out-key", str(priv_key_path), "--out-pub", str(pub_key_path)],
            )
            print(res_keygen.output.strip())
            if res_keygen.exit_code != 0:
                print(f"[!] Keygen failed: {res_keygen.output}", file=sys.stderr)
                return 1

            print_banner("3. Collecting Compliance Evidence (AWS & GitLab)")
            res_collect = runner.invoke(
                cli,
                [
                    "collect",
                    "--aws-endpoint-url",
                    moto_server.endpoint_url,
                    "--aws-region",
                    "us-east-1",
                    "--gitlab-url",
                    gitlab_server.base_url,
                    "--gitlab-project-id",
                    "101",
                    "-o",
                    str(bundle_path),
                ],
            )
            print(res_collect.output.strip())
            if res_collect.exit_code != 0:
                print(f"[!] Collection failed: {res_collect.output}", file=sys.stderr)
                return 1

            print_banner("4. Cryptographic Bundle Signing (Ed25519)")
            res_sign = runner.invoke(
                cli,
                [
                    "sign",
                    str(bundle_path),
                    "--key",
                    str(priv_key_path),
                    "-o",
                    str(signed_bundle_path),
                ],
            )
            print(res_sign.output.strip())
            if res_sign.exit_code != 0:
                print(f"[!] Signing failed: {res_sign.output}", file=sys.stderr)
                return 1

            print_banner("5. Cryptographic Bundle Verification (Positive Test)")
            res_verify = runner.invoke(
                cli,
                ["verify", str(signed_bundle_path), "--pubkey", str(pub_key_path)],
            )
            print(res_verify.output.strip())
            if res_verify.exit_code != 0:
                print(f"[!] Verification failed unexpectedly: {res_verify.output}", file=sys.stderr)
                return 1

            print_banner("6. Demonstrating Tamper Detection (Negative Test)")
            print("[*] Creating tampered copy of signed evidence bundle...")
            bundle_data = json.loads(signed_bundle_path.read_text())
            # Find the failing IAM check for Bob and illegally tamper it to PASS
            for item in bundle_data["items"]:
                if item["id"] == "aws-iam-user-mfa":
                    print(
                        f"[*] Tampering check '{item['id']}': changing status '{item['status']}' -> 'pass'"
                    )
                    item["status"] = "pass"
                    item["observed_data"]["users_without_mfa"] = []
                    item["reason"] = "Tampered fraudulent status: all users have MFA"
                    break

            tampered_bundle_path.write_text(json.dumps(bundle_data, indent=2))

            print("[*] Running 'soc2-evidence verify' against tampered bundle...")
            res_tamper = runner.invoke(
                cli,
                ["verify", str(tampered_bundle_path), "--pubkey", str(pub_key_path)],
            )
            print(res_tamper.output.strip())
            if res_tamper.exit_code != 0:
                print("[+] SUCCESS: Tamper was successfully detected and rejected!")
            else:
                print(
                    "[!] ERROR: Tampered bundle unexpectedly passed verification!", file=sys.stderr
                )
                return 1

            print_banner("7. Generating Human-Readable Audit Reports (Markdown & HTML)")
            res_report = runner.invoke(
                cli,
                [
                    "report",
                    str(signed_bundle_path),
                    "-o",
                    str(report_md_path),
                    "--html",
                    str(report_html_path),
                ],
            )
            print(res_report.output.strip())
            if res_report.exit_code != 0:
                print(f"[!] Report generation failed: {res_report.output}", file=sys.stderr)
                return 1

            # Refresh the committed sample only on request so `make demo` leaves the tree clean.
            # Sample holds fake data and the public key only, never the private key.
            if os.environ.get("REFRESH_EXAMPLES") == "1":
                shutil.copyfile(bundle_path, examples_dir / "demo_bundle.json")
                shutil.copyfile(signed_bundle_path, examples_dir / "demo_signed_bundle.json")
                shutil.copyfile(pub_key_path, examples_dir / "demo_pubkey.pem")
                shutil.copyfile(report_md_path, examples_dir / "demo_report.md")
                shutil.copyfile(report_html_path, examples_dir / "demo_report.html")
                print(f"[+] Sample demo artifacts refreshed in {examples_dir}/")

            print_banner("8. Evaluated Checks & Compliance Summary Table")
            raw_bundle = json.loads(signed_bundle_path.read_text())
            print(f"{'STATUS':<8} | {'CONTROL':<8} | {'CHECK ID':<34} | {'TITLE'}")
            print(f"{'-' * 8}-+-{'-' * 8}-+-{'-' * 34}-+-{'-' * 30}")
            for it in raw_bundle["items"]:
                status_str = it["status"].upper()
                print(
                    f"{status_str:<8} | {it['framework_control']:<8} | {it['id']:<34} | {it['title']}"
                )

            summary = raw_bundle["summary"]
            print(f"{'-' * 8}-+-{'-' * 8}-+-{'-' * 34}-+-{'-' * 30}")
            print(
                f"TOTAL: {summary['total']} | "
                f"PASSED: {summary['passed']} | "
                f"FAILED: {summary['failed']} | "
                f"SKIPPED: {summary['not_collectable']} | "
                f"ERRORS: {summary['error']}"
            )

    print_banner("End-to-End Demo Completed Successfully!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
