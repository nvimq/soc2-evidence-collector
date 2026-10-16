# System Architecture

## Overview

The `soc2-evidence-collector` is a modular Python compliance framework designed for deterministic evidence collection, local offline evaluation, and cryptographic auditability across cloud and source control infrastructure.

```mermaid
flowchart TD
    subgraph DataSources["Data Sources and External APIs"]
        AWS["AWS Services (boto3)<br/>IAM, S3, CloudTrail, Config, Organizations"]
        GL["GitLab v4 REST API (httpx)<br/>Approvals, Branches, Settings, CI Variables"]
    end

    subgraph CoreEngine["SOC 2 Evidence Engine"]
        Collectors["Collectors (BaseCollector)<br/>AwsIam, AwsS3, AwsCloudTrail, GitLab"]
        Models["Data Models (Pydantic)<br/>CheckItem, EvidenceBundle, BundleSummary"]
        Crypto["Crypto Engine (cryptography)<br/>Ed25519 Sign/Verify, Canonical JSON"]
        Reporter["Reporter Engine<br/>Markdown and Offline HTML Generator"]
    end

    subgraph Outputs["Verifiable Outputs"]
        BundleJSON["Signed Bundle JSON<br/>(bundle.json)"]
        ReportMD["Markdown Audit Report<br/>(report.md)"]
        ReportHTML["Interactive Offline HTML<br/>(report.html)"]
    end

    AWS --> Collectors
    GL --> Collectors
    Collectors --> Models
    Models --> Crypto
    Crypto --> BundleJSON
    BundleJSON --> Reporter
    Reporter --> ReportMD
    Reporter --> ReportHTML
```

## Key Architectural Decisions

### 1. Deterministic Canonical Serialization

Cryptographic signing requires bit-for-bit reproducible serialization regardless of operating system, Python minor version, or dictionary memory layout:
- JSON dictionary keys are lexicographically sorted (`sort_keys=True`).
- Separators are standardized to compact delimiters without trailing whitespace (`separators=(',', ':')`).
- UTF-8 byte encoding is strictly enforced.
- Primitive types follow JSON specifications.

### 2. Two-Tier Verification Tree

Instead of hashing only the whole file, the evidence bundle uses a two-tier verification model:
1. **Item-Level Digest:** Each evaluated check item receives an individual SHA-256 hash calculated over its canonical attributes (`framework_control`, `id`, `observed_data`, `reason`, `remediation`, `status`, `timestamp`, `title`).
2. **Bundle-Level Digest:** The top-level `bundle_digest` is the SHA-256 hash over the bundle metadata combined with the ordered list of item digests.
3. **Asymmetric Attestation:** The Ed25519 signature signs only the `bundle_digest`.

This structure gives the auditor granular visibility: if someone modifies any field in any check, the verification command identifies the exact check index and identifier that was altered.

### 3. Graceful Degradation and Explicit Status Reporting

Checks do not crash the collection process when external configurations vary:
- When a service is not configured (such as AWS Organizations in a standalone account), the status is set to `CheckStatus.NOT_COLLECTABLE` with the reason stated.
- When an unexpected runtime exception occurs, it yields `CheckStatus.ERROR` so the rest of the collection proceeds.
- Validated checks return `CheckStatus.PASS` or `CheckStatus.FAIL`.

### 4. Hermetic Local Testing and Replay

The entire suite runs locally without cloud credentials or paid services:
- **AWS:** Simulated via `moto` (`mock_aws` in unit tests; in-process `ThreadedMotoServer` in the demo script).
- **GitLab:** Replayed via hand-authored recorded fixtures (`GitLabFixtureServer`) serving GitLab v4 REST API responses.

## Adding a New Compliance Collector

To add a new platform or provider:
1. Inherit from `soc2_evidence.collectors.base.BaseCollector`.
2. Implement `collect() -> list[CheckItem]`.
3. Map checks to corresponding SOC 2 Trust Services Criteria (for example, CC6.1 or CC8.1).
4. Register the check definitions in `controls.yaml` and update `docs/control-mapping.md`.
