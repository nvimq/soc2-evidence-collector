# SOC 2 Continuous Compliance Evidence Collector

> Reference implementation, not client code.

Automates continuous SOC 2 evidence collection across AWS and GitLab environments with deterministic canonical JSON serialization, two-tier SHA-256 digest trees, and Ed25519 asymmetric cryptographic signing to eliminate reliance on manual screenshots and spreadsheets.

GitLab API fixtures are synthetic, AWS APIs are simulated locally via Moto, and all mappings to SOC 2 criteria are the author's reading, not an auditor's opinion.

## What This Proves

- Cryptographic tamper detection: Any modification to a check status or observed payload invalidates the item digest and top-level bundle digest (backed by test `tests/test_crypto.py::test_tamper_detection_in_check_status` and demo step `6. Demonstrating Tamper Detection`).
- Deterministic canonical serialization: RFC 8785 canonical JSON sorting and compact delimiters yield bit-for-bit identical hashes across runs and platforms (backed by test `tests/test_schema.py::test_bundle_schema_validation` and demo step `3. Collecting Compliance Evidence`).
- Cross-platform policy evaluation: IAM, S3, CloudTrail, Config, Organizations, and GitLab repository configurations evaluate into structured pass, fail, or not-collectable outcomes (backed by tests `tests/test_aws_iam.py::test_collect_all_iam_items`, `tests/test_gitlab.py::test_gitlab_compliant_project`, and demo step `8. Evaluated Checks & Compliance Summary Table`).
- Full evidence lifecycle: Cryptographic key generation, evidence collection, bundle signing, signature verification, and report rendering run as an integrated workflow (backed by test `tests/test_cli.py::test_cli_collect_sign_verify_report_pipeline` and demo step `5. Cryptographic Bundle Verification`).

## Architecture

```mermaid
flowchart TD
    subgraph DataSources["Target Infrastructure and APIs"]
        AWS["AWS Services (boto3)<br/>IAM, S3, CloudTrail, Config, Organizations (Moto)"]
        GL["GitLab REST API v4 (httpx)<br/>Approvals, Branches, CI Variables (Mock)"]
    end

    subgraph CollectorEngine["soc2-evidence Core Engine"]
        Collectors["Collectors (BaseCollector)<br/>AwsIam, AwsS3, AwsCloudTrail,<br/>AwsConfig, AwsOrganizations, GitLab"]
        Canonical["Deterministic Canonical Serialization<br/>Lexicographical Sort, Compact Delimiters, UTF-8"]
        HashTree["Two-Tier SHA-256 Digest Tree<br/>Item Digest = H(Item)<br/>Bundle Digest = H(Metadata || Item Digests)"]
    end

    subgraph SecurityLayer["Cryptographic Attestation"]
        Keygen["soc2-evidence keygen<br/>Ed25519 Private/Public Keypair"]
        Sign["soc2-evidence sign<br/>Ed25519 Sign(bundle_digest)"]
        Verify["soc2-evidence verify<br/>Tamper Detection and Signature Verification"]
    end

    subgraph Delivery["Audit Deliverables"]
        SignedBundle["Signed Evidence Bundle JSON<br/>(bundle.json)"]
        MarkdownReport["Markdown Report<br/>(report.md)"]
        HTMLReport["Standalone HTML Report<br/>(report.html)"]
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

## Quickstart

### Prerequisites

Run prerequisite validation with:

```bash
make prereqs
```

Each target checks only what it uses (`scripts/check-prereqs.sh lint|test|demo|scan`):
- `make lint`: `ruff`, `yamllint`, `shellcheck`, `actionlint`
- `make test` and `make demo`: Python 3.11+, and `uv` (recommended) or `pip`
- `make verify`: `gitleaks` in addition to the test tools

### Running the Demo

The end-to-end demo starts an in-process Moto server seeded with mixed compliance states, starts a local GitLab fixture replay server, collects evidence, signs the bundle, verifies integrity, tests tamper detection, and renders reports.

By default, `make demo` writes to `out/` and leaves tracked sample files untouched. To refresh the committed artifacts in `examples/`, run with `REFRESH_EXAMPLES=1`:

```bash
REFRESH_EXAMPLES=1 make demo
```

Expected output snippet:

```
======================================================================
5. Cryptographic Bundle Verification (Positive Test)
======================================================================
[+] VERIFICATION SUCCESS: Bundle is authentic and untampered.
    Bundle ID:    soc2-bc1eea9e2529
    Digest:       3f4c80f5c5990a4a7c493e576b5defec340addd6d958e5bf011f9eea62cb1e7f
    Signed At:    2026-10-16T20:46:50.613350+00:00

======================================================================
6. Demonstrating Tamper Detection (Negative Test)
======================================================================
[*] Creating tampered copy of signed evidence bundle...
[*] Tampering check 'aws-iam-user-mfa': changing status 'fail' -> 'pass'
[*] Running 'soc2-evidence verify' against tampered bundle...
[!] TAMPER DETECTED / VERIFICATION FAILURE:
    Reason: Tamper detected in bundle content: Item at index 2 ('aws-iam-user-mfa') digest mismatch: recorded=25d4fcbcec59d98fa208267149e5291e5cb7f337972ec4cd400edd800b28c709, computed=f643973a771866cc0c047e93dd1e78e16b740949e930a874da6930ef0c13ec5a
[+] SUCCESS: Tamper was successfully detected and rejected!
```

### Running Tests

Run unit, integration, and coverage tests:

```bash
make test
```

Expected output snippet:

```
============================= test session starts ==============================
platform darwin -- Python 3.11.16, pytest-9.1.1, pluggy-1.7.0 -- /Users/nvimq/personal-projects/devsecops/soc2-evidence-collector/.venv/bin/python
cachedir: .pytest_cache
rootdir: /Users/nvimq/personal-projects/devsecops/soc2-evidence-collector
configfile: pyproject.toml
plugins: cov-7.1.0, anyio-4.15.1
collecting ... collected 50 items
...
============================== 50 passed in 9.53s ==============================
```

## Repo Layout

```
soc2-evidence-collector/
├── .editorconfig              # Editor indentation and line formatting settings
├── .github/workflows/ci.yml   # CI: lint and test on push and pull request; demo and gitleaks only on manual dispatch
├── .gitignore                 # Excludes caches, virtual environments, output files, and keys
├── .gitleaks.toml             # Gitleaks rule configuration with fixture allowlists
├── .tool-versions             # Tool version pinning (python 3.11.16)
├── .yamllint                  # Yamllint configuration with relaxed line length
├── controls.yaml              # Control definitions mapped to SOC 2 TSC criteria
├── docs/                      # Architecture, control mapping, schema, and threat model
│   ├── ARCHITECTURE.md        # Architectural design and collector extension guide
│   ├── bundle-schema.json     # JSON Schema for evidence bundles
│   ├── control-mapping.md     # Mapping from technical checks to SOC 2 CC6.1 - CC8.1
│   └── threat-model.md        # Threat model, cryptographic bounds, and limitations
├── examples/                  # Tracked sample artifacts (refreshed via REFRESH_EXAMPLES=1 make demo)
├── LICENSE                    # MIT License
├── Makefile                   # Targets: help, prereqs, venv, install, test, demo, lint, clean, verify
├── pyproject.toml             # Python package definition and tool configuration (hatchling, ruff, pytest)
├── README.md                  # Project overview, quickstart, and status
├── scripts/
│   ├── check-prereqs.sh       # Prerequisite checker for required development tools
│   └── run_demo.py            # End-to-end demo runner with in-process Moto and GitLab mock
├── SECURITY.md                # Security vulnerability reporting policy
├── src/soc2_evidence/         # Core package source code
│   ├── collectors/            # AWS and GitLab evidence collectors
│   ├── server/                # In-process Moto and GitLab mock servers
│   ├── cli.py                 # Click CLI commands (keygen, collect, sign, verify, report)
│   ├── crypto.py              # Ed25519 signing, verification, and fingerprinting
│   ├── models.py              # Pydantic data models and canonical hashing
│   └── reporter.py            # Markdown and HTML report generation
└── tests/                     # Test suite (unit, integration, schema, and fixtures)
```

## Design Decisions

- Deterministic canonical JSON serialization: Used RFC 8785 canonical JSON principles (lexicographically sorted keys, compact delimiters, UTF-8 byte encoding). Tradeoff: Stricter serialization requirements than standard JSON dumps, but guarantees cross-platform hash stability.
- Two-tier SHA-256 digest tree: Computed individual SHA-256 hashes per check item and hashed the collection of item digests into the bundle digest. Tradeoff: Increases bundle metadata size, but enables pinpoint tamper detection down to the exact check item without guessing.
- In-process Moto and fixture replay testing: Used Moto and a local threaded HTTP replay server with synthetic GitLab fixtures instead of live cloud infrastructure. Tradeoff: Does not test live cloud network latency or rate limits, but guarantees completely offline, fast, repeatable test and demo execution with zero cloud costs.
- Asymmetric Ed25519 signing: Used Ed25519 signatures over the bundle digest. Tradeoff: Requires secure private key distribution and rotation out of band, but guarantees origin authenticity and non-repudiation without relying on shared symmetric secrets.

## STATUS

| Command | Result | Date |
| :--- | :--- | :--- |
| `make clean` | Cleaned caches, .venv, coverage files, and runtime outputs | 2026-10-17 |
| `make prereqs` (profile all) | All 7 prerequisite tools verified (python3, uv, ruff, yamllint, shellcheck, actionlint, gitleaks) | 2026-10-17 |
| `make demo` | Evaluated 21 checks (15 passed, 5 failed, 1 not_collectable), verified signature and tamper detection | 2026-10-17 |
| `make test` | 50 passed in 9.53s, 86% total coverage (`pytest --cov=src/soc2_evidence`) | 2026-10-17 |
| `make lint` | ruff check passed, ruff format --check passed, yamllint passed, shellcheck passed, actionlint passed | 2026-10-17 |
| `gitleaks detect --source . --no-git --no-banner` | 0 leaks found in working tree | 2026-10-17 |
| `gitleaks detect --source . --no-banner` | 0 leaks found in git history | 2026-10-17 |
| `actionlint .github/workflows/ci.yml` | 0 workflow syntax errors found | 2026-10-17 |

### Not Verified

- Real production AWS API rate limits and throttling across multi-thousand resource accounts.
- Live GitLab SaaS authentication using production personal access tokens (all tests and demo run offline via synthetic fixtures).
- GitHub Actions workflow execution on GitHub hosted runners (validated locally only with actionlint and yamllint; workflows have not run on GitHub).
- Formal accreditation by a licensed CPA / AICPA firm (the technical checks are the author's reading of the SOC 2 Trust Services Criteria, not an auditor's formal opinion).

## Limitations

- Point-in-time snapshot (TOCTOU): Evaluates configuration at the exact collection timestamp; configuration drift between audits is unmonitored unless scheduled periodically.
- Upstream API trust boundary: Assumes returned API payloads from AWS and GitLab endpoints are authentic.
- Local mock fixtures: GitLab responses are synthetic fixtures and AWS APIs run against in-process Moto; edge-case provider behaviors may differ in live clouds.
- Private key security: The signature proves possession of the private signing key; key protection and HSM/KMS integration must be managed externally.
- Standalone account constraints: AWS accounts outside an AWS Organization report `aws-organizations-scp-enabled` as `not_collectable`.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.

Reference implementation, not client code.
