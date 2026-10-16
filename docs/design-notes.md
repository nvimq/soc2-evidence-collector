# Architecture & Design Notes

## System Architecture

The `soc2-evidence-collector` is built as a modular Python 3.11+ compliance framework designed for deterministic execution, offline testability, and cryptographic auditability.

```mermaid
graph TD
    subgraph DataSources["Data Sources & External APIs"]
        AWS["AWS Services (boto3)<br/>IAM, S3, CloudTrail, Config, Organizations"]
        GL["GitLab v4 REST API (httpx)<br/>Approvals, Branches, Settings, CI Variables"]
    end

    subgraph CoreEngine["SOC 2 Evidence Engine"]
        Collectors["Collectors (BaseCollector)<br/>AwsIam, AwsS3, AwsCloudTrail, GitLab"]
        Models["Data Models (Pydantic)<br/>CheckItem, EvidenceBundle, BundleSummary"]
        Crypto["Crypto Engine (cryptography)<br/>Ed25519 Sign/Verify, Canonical JSON"]
        Reporter["Reporter Engine<br/>Markdown & Offline HTML Generator"]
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

---

## Key Design Principles

### 1. Deterministic Canonical Serialization
To guarantee reproducible cryptographic hashing across architectures and operating systems:
- JSON keys are lexicographically sorted (`sort_keys=True`).
- Separators are standardized to compact format without trailing spaces (`separators=(',', ':')`).
- UTF-8 byte encoding is enforced.
- Floats, nulls, and booleans follow strict JSON primitives.

### 2. Two-Tier Verification Tree
Instead of hashing only the whole file, the evidence bundle uses a two-tier verification model:
1. **Item-Level Digest:** Each evaluated check item receives an individual SHA-256 hash calculated over its canonical attributes (`framework_control`, `id`, `observed_data`, `reason`, `remediation`, `status`, `timestamp`, `title`).
2. **Bundle-Level Digest:** The top-level `bundle_digest` is the SHA-256 hash over the bundle metadata combined with the ordered list of item digests.
3. **Asymmetric Attestation:** The Ed25519 signature signs only the `bundle_digest`.

This structure gives the auditor granular visibility: if someone tampers with even one field in one check, the verifier pinpoint-identifies the exact check that was altered without guessing.

### 3. Graceful Degradation & Accurate Status Reporting
Checks should never crash or falsify results:
- If a service is absent or not supported (e.g. AWS Organizations in a standalone account), the status is explicitly set to `CheckStatus.NOT_COLLECTABLE` with the reason clearly articulated.
- If an unhandled exception occurs (e.g. unexpected network timeout), it yields `CheckStatus.ERROR` so the rest of the collection proceeds intact.

### 4. Zero-Cloud Local Development & Replay
The entire suite runs hermetically without real cloud accounts:
- **AWS:** Simulated locally via `moto` (`mock_aws` for unit tests; `ThreadedMotoServer` for CLI demos).
- **GitLab:** Replayed via hand-authored recorded fixtures (`GitLabFixtureServer`) modeling public GitLab v4 API responses.

---

## Adding a New Compliance Collector

To add a new platform or provider (e.g. GitHub or GCP):
1. Inherit from `soc2_evidence.collectors.base.BaseCollector`.
2. Implement `collect() -> List[CheckItem]`.
3. Map checks to corresponding SOC 2 Trust Services Criteria (e.g., CC6.1, CC8.1).
4. Register the check definitions in `controls.yaml` and update `docs/control-mapping.md`.
