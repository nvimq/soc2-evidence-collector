"""Command line interface for soc2-evidence tool."""

from __future__ import annotations

import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional

import click

from soc2_evidence import __version__
from soc2_evidence.collectors.aws_cloudtrail import AwsCloudTrailCollector
from soc2_evidence.collectors.aws_config import AwsConfigCollector
from soc2_evidence.collectors.aws_iam import AwsIamCollector
from soc2_evidence.collectors.aws_organizations import AwsOrganizationsCollector
from soc2_evidence.collectors.aws_s3 import AwsS3Collector
from soc2_evidence.collectors.gitlab import GitLabCollector
from soc2_evidence.crypto import (
    generate_keypair,
    get_public_key_fingerprint,
    load_private_key,
    load_public_key,
    sign_bundle,
    verify_bundle,
)
from soc2_evidence.models import CheckItem, EvidenceBundle
from soc2_evidence.reporter import ReportGenerator


@click.group()
@click.version_option(version=__version__, prog_name="soc2-evidence")
def cli() -> None:
    """SOC 2 Continuous Evidence Collector & Cryptographic Verifier CLI."""
    pass


@cli.command()
@click.option("--aws/--no-aws", default=True, help="Enable AWS evidence collection.")
@click.option("--gitlab/--no-gitlab", default=True, help="Enable GitLab evidence collection.")
@click.option(
    "--aws-endpoint-url",
    envvar="AWS_ENDPOINT_URL",
    default=None,
    help="Custom AWS endpoint URL (e.g. for local Moto).",
)
@click.option(
    "--aws-region",
    envvar="AWS_REGION",
    default="us-east-1",
    help="AWS region (default: us-east-1).",
)
@click.option(
    "--gitlab-url",
    envvar="GITLAB_URL",
    default=None,
    help="GitLab instance URL (default: https://gitlab.com).",
)
@click.option(
    "--gitlab-token", envvar="GITLAB_TOKEN", default=None, help="GitLab private access token."
)
@click.option(
    "--gitlab-project-id",
    envvar="GITLAB_PROJECT_ID",
    default="101",
    help="Target GitLab project ID or path.",
)
@click.option(
    "--sign-key",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="Optional Ed25519 private key PEM to sign bundle immediately.",
)
@click.option(
    "-o",
    "--output",
    type=click.Path(dir_okay=False),
    default="bundle.json",
    help="Path to write output evidence bundle JSON.",
)
def collect(
    aws: bool,
    gitlab: bool,
    aws_endpoint_url: Optional[str],
    aws_region: str,
    gitlab_url: Optional[str],
    gitlab_token: Optional[str],
    gitlab_project_id: str,
    sign_key: Optional[str],
    output: str,
) -> None:
    """Collect compliance evidence from AWS and/or GitLab and output a signed bundle."""
    click.echo(f"[*] Starting SOC 2 evidence collection (collector v{__version__})...")
    items: List[CheckItem] = []
    environment = {
        "collected_at": datetime.now(timezone.utc).isoformat(),
        "aws_enabled": aws,
        "gitlab_enabled": gitlab,
    }

    if aws:
        click.echo(f"[*] Collecting AWS evidence (region: {aws_region})...")
        environment["aws_region"] = aws_region
        if aws_endpoint_url:
            environment["aws_endpoint_url"] = aws_endpoint_url

        try:
            iam_collector = AwsIamCollector(endpoint_url=aws_endpoint_url, region_name=aws_region)
            items.extend(iam_collector.collect())

            s3_collector = AwsS3Collector(endpoint_url=aws_endpoint_url, region_name=aws_region)
            items.extend(s3_collector.collect())

            ct_collector = AwsCloudTrailCollector(
                endpoint_url=aws_endpoint_url, region_name=aws_region
            )
            items.extend(ct_collector.collect())

            cfg_collector = AwsConfigCollector(
                endpoint_url=aws_endpoint_url, region_name=aws_region
            )
            items.extend(cfg_collector.collect())

            org_collector = AwsOrganizationsCollector(
                endpoint_url=aws_endpoint_url, region_name=aws_region
            )
            items.extend(org_collector.collect())
        except Exception as exc:
            click.echo(f"[!] Warning: Error during AWS collection: {exc}", err=True)

    if gitlab:
        target_url = gitlab_url or "https://gitlab.com"
        click.echo(
            f"[*] Collecting GitLab evidence (target: {target_url}, project: {gitlab_project_id})..."
        )
        environment["gitlab_url"] = target_url
        environment["gitlab_project_id"] = str(gitlab_project_id)

        try:
            gl_collector = GitLabCollector(
                base_url=gitlab_url,
                private_token=gitlab_token,
                project_id=gitlab_project_id,
            )
            items.extend(gl_collector.collect())
        except Exception as exc:
            click.echo(f"[!] Warning: Error during GitLab collection: {exc}", err=True)

    bundle_id = f"soc2-{uuid.uuid4().hex[:12]}"
    bundle = EvidenceBundle(
        bundle_id=bundle_id,
        collected_at=datetime.now(timezone.utc).isoformat(),
        collector_version=__version__,
        environment=environment,
        items=items,
    )
    bundle.finalize()

    if sign_key:
        click.echo(f"[*] Signing bundle with key: {sign_key}")
        priv = load_private_key(sign_key)
        bundle = sign_bundle(bundle, priv)

    out_path = Path(output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(bundle.to_canonical_json(indent=2))

    s = bundle.summary
    click.echo(f"[+] Successfully generated evidence bundle: {out_path} ({len(items)} checks)")
    click.echo(
        f"    Summary: {s.passed} passed, {s.failed} failed, {s.not_collectable} skipped, {s.error} errors"
    )
    if bundle.signature:
        click.echo(
            f"    Signed with Ed25519 (fingerprint: {bundle.signature.public_key_fingerprint[:16]}...)"
        )
    else:
        click.echo("    Note: Bundle is unsigned. Use 'soc2-evidence sign' to sign.")


@cli.command()
@click.option(
    "--out-key",
    type=click.Path(dir_okay=False),
    default="ed25519_key.pem",
    help="Path to write private key PEM.",
)
@click.option(
    "--out-pub",
    type=click.Path(dir_okay=False),
    default="ed25519_pub.pem",
    help="Path to write public key PEM.",
)
def keygen(out_key: str, out_pub: str) -> None:
    """Generate a fresh Ed25519 signing keypair in PEM format."""
    click.echo("[*] Generating Ed25519 keypair...")
    priv_path = Path(out_key)
    pub_path = Path(out_pub)

    _, pub_key = generate_keypair(priv_path, pub_path)
    fp = get_public_key_fingerprint(pub_key)

    click.echo(f"[+] Private key saved to: {priv_path} (mode 0600)")
    click.echo(f"[+] Public key saved to:  {pub_path}")
    click.echo(f"[+] Public key SHA-256 fingerprint: {fp}")


@cli.command()
@click.argument("bundle_path", type=click.Path(exists=True, dir_okay=False))
@click.option(
    "-k",
    "--key",
    "key_path",
    required=True,
    type=click.Path(exists=True, dir_okay=False),
    help="Path to Ed25519 private key PEM.",
)
@click.option(
    "-o",
    "--out",
    "out_path",
    type=click.Path(dir_okay=False),
    default=None,
    help="Output path (default: overwrite input bundle).",
)
def sign(bundle_path: str, key_path: str, out_path: Optional[str]) -> None:
    """Sign an existing evidence bundle with an Ed25519 private key."""
    raw = Path(bundle_path).read_text()
    data = json.loads(raw)
    bundle = EvidenceBundle.model_validate(data)

    priv_key = load_private_key(key_path)
    signed_bundle = sign_bundle(bundle, priv_key)

    dest = Path(out_path or bundle_path)
    dest.write_text(signed_bundle.to_canonical_json(indent=2))

    click.echo(f"[+] Signed bundle saved to: {dest}")
    click.echo(f"    Digest:      {signed_bundle.bundle_digest}")
    click.echo(f"    Fingerprint: {signed_bundle.signature.public_key_fingerprint}")  # type: ignore[union-attr]


@cli.command()
@click.argument("bundle_path", type=click.Path(exists=True, dir_okay=False))
@click.option(
    "-p",
    "--pubkey",
    "pubkey_path",
    required=True,
    type=click.Path(exists=True, dir_okay=False),
    help="Path to Ed25519 public key PEM.",
)
def verify(bundle_path: str, pubkey_path: str) -> None:
    """Verify evidence bundle integrity and Ed25519 signature."""
    try:
        raw = Path(bundle_path).read_text()
        data = json.loads(raw)
        bundle = EvidenceBundle.model_validate(data)
    except Exception as exc:
        click.echo(f"[!] Error reading or parsing bundle JSON: {exc}", err=True)
        sys.exit(1)

    try:
        pub_key = load_public_key(pubkey_path)
    except Exception as exc:
        click.echo(f"[!] Error loading public key: {exc}", err=True)
        sys.exit(1)

    valid, reason = verify_bundle(bundle, pub_key)
    if valid:
        click.echo("[+] VERIFICATION SUCCESS: Bundle is authentic and untampered.")
        click.echo(f"    Bundle ID:    {bundle.bundle_id}")
        click.echo(f"    Digest:       {bundle.bundle_digest}")
        click.echo(f"    Signed At:    {bundle.signature.signed_at if bundle.signature else 'N/A'}")
        sys.exit(0)
    else:
        click.echo("[!] TAMPER DETECTED / VERIFICATION FAILURE:", err=True)
        click.echo(f"    Reason: {reason}", err=True)
        sys.exit(1)


@cli.command()
@click.argument("bundle_path", type=click.Path(exists=True, dir_okay=False))
@click.option("-o", "--output", default="report.md", help="Output path for Markdown report.")
@click.option("--html", "html_out", default=None, help="Optional output path for HTML report.")
def report(bundle_path: str, output: str, html_out: Optional[str]) -> None:
    """Generate human-readable Markdown (and optional HTML) audit report from bundle."""
    raw = Path(bundle_path).read_text()
    bundle = EvidenceBundle.model_validate_json(raw)

    gen = ReportGenerator(bundle)
    md_content = gen.generate_markdown()

    md_dest = Path(output)
    md_dest.parent.mkdir(parents=True, exist_ok=True)
    md_dest.write_text(md_content)
    click.echo(f"[+] Markdown report written to: {md_dest}")

    if html_out:
        html_content = gen.generate_html()
        html_dest = Path(html_out)
        html_dest.parent.mkdir(parents=True, exist_ok=True)
        html_dest.write_text(html_content)
        click.echo(f"[+] HTML report written to: {html_dest}")


if __name__ == "__main__":
    cli()
