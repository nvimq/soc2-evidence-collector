# SOC 2 Continuous Compliance Evidence Collector

> **Reference implementation, not client code.**

A CLI and Python framework for automated continuous-compliance evidence collection, deterministic canonical serialization, Ed25519 cryptographic signing, and tamper detection across AWS and GitLab environments.

---

## Problem Statement

Traditional SOC 2 audits (Type 1 and Type 2) rely heavily on manual screenshots, disparate PDF exports, and spreadsheets. This approach suffers from three critical vulnerabilities:
1. **Lack of Authenticity & Non-Repudiation:** Screenshots and spreadsheets can be trivially doctored or falsified.
2. **Point-in-Time Staleness (TOCTOU):** Manual evidence captured once a year provides zero assurance regarding configuration drift or security posture between audits.
3. **High Operational Drag:** Engineering teams spend dozens of hours manually assembling configuration proof across IAM, S3, CloudTrail, Config, and CI/CD pipelines.

`soc2-evidence-collector` transforms compliance into code:
- Evaluates **21 continuous-compliance checks** mapped to SOC 2 Trust Services Criteria (CC6.1, CC6.2, CC6.3, CC6.6, CC6.7, CC7.1, CC7.2, CC8.1).
- Captures raw configuration facts into a deterministic, canonical JSON bundle.
- Hashes each check independently (SHA-256) and signs the bundle manifest using **Ed25519 asymmetric cryptography**.
- Provides instant cryptographic tamper detection (`soc2-evidence verify`) that catches any modified byte in check results or raw observed data.
- Generates auditor-ready Markdown and standalone offline HTML reports.

---

## Architecture

```mermaid
flowchart TD
    subgraph DataSources["Target Infrastructure & APIs"]
        AWS["AWS Services (boto3)<br/>IAM • S3 • CloudTrail • Config • Organizations"]
        GL["GitLab REST API v4 (httpx)<br/>MR Approvals • Protected Branches • Pipeline Gates • CI Vars"]
    end

    subgraph CollectorEngine["soc2-evidence Core Engine"]
        Collectors["Collectors (BaseCollector)<br/>AwsIamCollector, AwsS3Collector, AwsCloudTrailCollector,<br/>AwsConfigCollector, AwsOrganizationsCollector, GitLabCollector"]
        Canonical["Deterministic Canonical Serialization<br/>Lexicographical Sort, Compact Delimiters, UTF-8"]
        HashTree["Two-Tier SHA-256 Digest Tree<br/>Item Digest = H(Item)<br/>Bundle Digest = H(Metadata || [Item Digests])"]
    end

    subgraph SecurityLayer["Cryptographic Attestation"]
        Keygen["soc2-evidence keygen<br/>Ed25519 Private/Public Keypair"]
        Sign["soc2-evidence sign<br/>Ed25519 Sign(bundle_digest)"]
        Verify["soc2-evidence verify<br/>Tamper Detection & Signature Verification"]
    end

    subgraph Delivery["Audit Deliverables"]
        SignedBundle["Signed Evidence Bundle JSON<br/>(bundle.json)"]
        MarkdownReport["Executive Markdown Report<br/>(report.md)"]
        HTMLReport["Standalone Interactive HTML<br/>(report.html)"]
    end

    AWS --> Collectors
    GL --> Collectors
    Collectors --> Canonical
    Canonical --> HashTree
    HashTree --> Keygen
    Keygen --> Sign
    Sign --> SignedBundle
    SignedBundle --> Verify
    SignedBundle --> MarkdownReport
    SignedBundle --> HTMLReport
```

---

## Quickstart

### Prerequisites
- Python 3.11+ (tested on Python 3.11.16 / 3.14 on macOS arm64 / Linux x86_64)
- `uv` (recommended) or standard `python3 -m venv` / `pip`
- `make`

### Installation & Test Execution

```bash
# Clone and enter repo
cd soc2-evidence-collector

# Run test suite with pytest & coverage
make test

# Run end-to-end self-contained demo
make demo
```

---

## Command-Line Interface (CLI)

The package installs the `soc2-evidence` entrypoint.

### 1. Generate Ed25519 Signing Keys
```bash
soc2-evidence keygen --out-key out/audit_key.pem --out-pub out/audit_pub.pem
```
Generates an Ed25519 private key (saved with restricted `0600` permissions) and public key PEM, printing the SHA-256 public key fingerprint.

### 2. Collect Evidence
```bash
# Collect from AWS and GitLab (defaults)
soc2-evidence collect \
  --aws-region us-east-1 \
  --gitlab-url https://gitlab.example.local \
  --gitlab-project-id 101 \
  --output out/bundle.json

# Or collect and sign in a single step
soc2-evidence collect \
  --aws-region us-east-1 \
  --sign-key out/audit_key.pem \
  --output out/signed_bundle.json
```

### 3. Sign Evidence Bundle
```bash
soc2-evidence sign out/bundle.json --key out/audit_key.pem --out out/signed_bundle.json
```

### 4. Verify Authenticity & Detect Tampering
```bash
# Verify untampered bundle
soc2-evidence verify out/signed_bundle.json --pubkey out/audit_pub.pem
# Output: [+] VERIFICATION SUCCESS: Bundle is authentic and untampered.

# If any byte in check status or observed data is altered:
# Output: [!] TAMPER DETECTED / VERIFICATION FAILURE:
#         Reason: Tamper detected in bundle content: Item at index 2 ('aws-iam-user-mfa') digest mismatch
```

### 5. Render Compliance Reports
```bash
soc2-evidence report out/signed_bundle.json -o out/report.md --html out/report.html
```

---

## SOC 2 Control Mapping Summary

Mapped to AICPA SOC 2 2017 / 2022 Trust Services Criteria (Common Criteria):

| Control | Criteria Title | Check IDs | Description |
| :--- | :--- | :--- | :--- |
| **CC6.1** | Logical Access Controls | `aws-iam-root-mfa`<br/>`aws-iam-root-access-keys`<br/>`aws-iam-user-mfa`<br/>`aws-iam-password-policy` | Evaluates root MFA, absence of root access keys, user MFA enforcement, and strong password complexity (min 14 chars, symbols, numbers, upper/lower). |
| **CC6.2** | Credential Management | `aws-iam-key-rotation`<br/>`aws-iam-unused-credentials` | Flags active access keys older than 90 days and credentials unused for >90 days via IAM credential report. |
| **CC6.3** | Least Privilege & Review | `gitlab-mr-approvals`<br/>`gitlab-protected-branches` | Verifies mandatory peer approvals (min 1), reset on push, and protected default branch with force push disabled. |
| **CC6.6** | Boundary & Transport Security | `aws-s3-public-access-block`<br/>`aws-s3-tls-enforced`<br/>`aws-organizations-scp-enabled` | Verifies full S3 Public Access Block, bucket policy denying non-TLS (`aws:SecureTransport: false`), and Organizations SCP. |
| **CC6.7** | Data Protection at Rest | `aws-s3-default-encryption`<br/>`aws-s3-versioning`<br/>`aws-cloudtrail-kms` | Verifies default SSE-S3/KMS encryption on all buckets, object versioning, and customer-managed KMS key for CloudTrail. |
| **CC7.1** | Configuration Monitoring | `aws-config-recorder-active` | Ensures AWS Config configuration recorder is actively recording and an S3 delivery channel is configured. |
| **CC7.2** | Security Event Logging | `aws-cloudtrail-enabled`<br/>`aws-cloudtrail-logging-active`<br/>`aws-cloudtrail-log-validation` | Verifies multi-region CloudTrail trail, active logging status, and log file digest integrity validation. |
| **CC8.1** | Change Management Gates | `gitlab-pipeline-success-required`<br/>`gitlab-ci-variables-protected`<br/>`gitlab-job-token-scope` | Enforces required CI pipeline success before merge, protected/masked CI secrets, and restricted inbound job token scope. |

*Detailed mapping specifications, data sources, and remediation steps are in [docs/control-mapping.md](docs/control-mapping.md).*

---

## What It Proves & Honest Limitations

### What It Proves
1. **Cryptographic Integrity & Tamper Proofing:** An adversary cannot flip a finding from `fail` to `pass` or alter observed configuration without breaking the two-tier digest chain or the Ed25519 signature.
2. **Exact Reproducibility:** Serializing with RFC 8785 canonical JSON principles ensures bit-for-bit identical hashes across all platforms.
3. **Automated Evidence Collection:** Proves that configuration controls across IAM, S3, CloudTrail, Config, and GitLab were evaluated against deterministic heuristics.

### Honest Limitations
1. **Not a Formal Audit Opinion:** Automated scripts cannot replace an accredited CPA / AICPA auditor's assessment of operational controls, human policies, or background checks.
2. **Time-of-Check vs. Time-of-Use (TOCTOU):** The evidence proves configuration state at the collection timestamp. Running periodic jobs (e.g. daily GitHub Actions) reduces the window but does not eliminate it.
3. **Upstream Provider Trust Boundary:** The collector assumes the authenticity of responses from AWS and GitLab endpoints.
4. **Key Management:** The signature proves possession of the private key. In production environments, keys should be protected via AWS KMS, HashiCorp Vault, or hardware tokens.
5. **Standalone Account Constraints:** In standalone AWS accounts where AWS Organizations is not configured, Organizations checks are reported as `not_collectable` with clear explanatory reasons rather than faking compliance.

*Full security analysis available in [docs/threat-model.md](docs/threat-model.md).*

---

## Repository Structure

```
soc2-evidence-collector/
├── .github/workflows/ci.yml       # GitHub Actions workflow (test, demo, verify, gitleaks)
├── .gitignore                     # Covers .env, *.pem, *.key, out/, caches
├── .gitleaks.toml                 # Gitleaks config with allowlists for test fixtures
├── LICENSE                        # MIT License (2026 Contributors)
├── Makefile                       # Targets: help, venv, test, demo, clean, verify
├── README.md                      # Architecture, usage, and verified STATUS
├── controls.yaml                  # Machine-readable SOC 2 TSC control definitions
├── docs/
│   ├── bundle-schema.json         # JSON Schema for verifiable evidence bundles
│   ├── control-mapping.md         # Full mapping table to SOC 2 CC6.1 - CC8.1
│   ├── design-notes.md            # Architectural decisions & design notes
│   └── threat-model.md            # Threat model, cryptographic guarantees & limitations
├── examples/                      # Sample demo artifacts (fake data, no private keys); refresh with REFRESH_EXAMPLES=1 make demo
│   ├── demo_bundle.json
│   ├── demo_signed_bundle.json
│   ├── demo_pubkey.pem
│   ├── demo_report.md
│   └── demo_report.html
├── pyproject.toml                 # Hatchling build specification & dependencies
├── scripts/
│   └── run_demo.py                # Standalone end-to-end demo runner
├── src/
│   └── soc2_evidence/
│       ├── __init__.py
│       ├── cli.py                 # Click CLI implementation
│       ├── collectors/
│       │   ├── aws_cloudtrail.py
│       │   ├── aws_config.py
│       │   ├── aws_iam.py
│       │   ├── aws_organizations.py
│       │   ├── aws_s3.py
│       │   ├── base.py
│       │   └── gitlab.py
│       ├── crypto.py              # Ed25519 signing, verification & key generation
│       ├── models.py              # Pydantic models & canonical hashing
│       ├── reporter.py            # Markdown & standalone HTML report generator
│       └── server/
│           ├── gitlab_mock.py     # Threaded local GitLab v4 fixture replay server
│           └── moto_runner.py     # In-process seeded Moto server
└── tests/
    ├── conftest.py                # Mock credentials isolation
    ├── fixtures/gitlab/           # Hand-authored GitLab v4 API response fixtures
    ├── test_aws_cloudtrail.py
    ├── test_aws_config.py
    ├── test_aws_iam.py
    ├── test_aws_organizations.py
    ├── test_aws_s3.py
    ├── test_cli.py
    ├── test_crypto.py
    ├── test_gitlab.py
    ├── test_moto_runner.py
    ├── test_reporter.py
    └── test_schema.py
```

---

## STATUS (Verification & Real Outcomes)

All verification steps were executed locally on macOS arm64 Darwin 25.6.0 with Python 3.11.16, Moto 5.2.4, Boto3 1.43.114, and Cryptography 50.0.2.

### 1. `make test` (Clean State)
- **Command:** `make test`
- **Observed Outcome:**
  - Ran 50 unit and integration tests across AWS IAM, S3, CloudTrail, Config, Organizations, GitLab collector, cryptographic signing, tamper detection, JSON Schema validation, CLI commands, and report generator.
  - **50 passed in 6.22s.**
  - **Total Code Coverage:** 86% across all package modules.

### 2. `make demo` (End-to-End Demonstration)
- **Command:** `make demo`
- **Observed Outcome:**
  - Initialized in-process `ThreadedMotoServer` on dynamic port seeded with mixed compliance:
    - Compliant S3 bucket (`prod-data-archive` with AES256, versioning, public access block, TLS denial policy) and non-compliant S3 bucket (`dev-public-assets` lacking encryption/TLS).
    - IAM seeded with root MFA, Alice (console MFA), Bob (no MFA - failure), service user with active key, strong password policy.
    - CloudTrail multi-region trail with logging, validation, and KMS encryption.
    - Config recorder active with delivery channel.
  - Initialized local `GitLabFixtureServer` replaying recorded GitLab v4 REST API responses.
  - Generated fresh Ed25519 keypair in `./out/demo_key.pem` and `./out/demo_pub.pem`.
  - Evaluated **21 checks**: 15 passed, 5 failed, 1 skipped (`aws-organizations-scp-enabled` marked `not_collectable` due to standalone account), 0 execution errors.
  - Signed bundle with Ed25519 private key.
  - Ran positive verification: **`[+] VERIFICATION SUCCESS: Bundle is authentic and untampered.`**
  - Executed negative tamper test by altering Bob's check status from `fail` to `pass`:
    - **`[!] TAMPER DETECTED / VERIFICATION FAILURE: Reason: Tamper detected in bundle content: Item at index 2 ('aws-iam-user-mfa') digest mismatch.`**
  - Generated Markdown (`out/demo_report.md`) and HTML (`out/demo_report.html`) reports.

### 3. `make clean`
- **Command:** `make clean`
- **Observed Outcome:** Removed `.venv`, build artifacts, `.pytest_cache`, `.coverage`, `coverage.xml`, `out/`, `tmp/`, and all Python bytecode files. Confirmed no background processes or dangling threads remain.

### 4. `gitleaks detect` (Secret Scanning)
- **Commands:**
  - `gitleaks detect --source . --no-banner` (Scanned all git commits: 0 leaks found)
  - `gitleaks detect --source . --no-git --no-banner` (Scanned working tree: 0 leaks found)

### What Could Not Be Verified Locally
- Real production AWS API throttling/rate limits against large multi-thousand bucket accounts.
- Live GitLab SaaS authentication using real production personal access tokens (all tests and demos deliberately run hermetically offline via hand-crafted v4 API fixtures).
- Formal accreditation by a licensed CPA firm (this tool provides engineering automation, not legal auditor sign-off).

---

## License

MIT License - Copyright (c) 2026 Contributors. See [LICENSE](LICENSE) for details.
