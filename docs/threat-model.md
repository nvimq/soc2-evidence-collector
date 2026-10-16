# SOC 2 Evidence Collector Threat Model & Trust Guarantees

## 1. Scope & Objectives

The `soc2-evidence-collector` provides automated, cryptographic verification of point-in-time configuration evidence across AWS and GitLab infrastructure.

This document defines the security boundaries, cryptographic trust guarantees, attack surfaces, and explicit limitations of the collected evidence.

---

## 2. What the Evidence Bundle DOES Prove

| Property | Mechanism | Evidence Guarantee |
| :--- | :--- | :--- |
| **Origin Authenticity** | Asymmetric Ed25519 Signature | The bundle was generated or attested by the entity in possession of the private key corresponding to `public_key_fingerprint`. |
| **Bit-for-Bit Integrity** | Two-Tier SHA-256 Digest Tree | Any modification to a check's status, observed JSON payload, timestamp, or remediation string invalidates its `item_digest` and the top-level `bundle_digest`. |
| **Tamper Detection** | Cryptographic Verification CLI (`verify`) | Verification immediately identifies the exact item index and field altered by an adversary attempting to forge compliance outcomes. |
| **Canonical Reproducibility** | Deterministic JSON Serialization | Stable key sorting, fixed separators (`","`, `":"`), and strict UTF-8 encoding ensure cross-platform hash stability. |
| **Audit Traceability** | Raw Observed Data Included | The bundle preserves the underlying configuration state (e.g. bucket policy statements, user MFA device ARNs), enabling auditors to independently verify findings. |

---

## 3. What the Evidence Bundle DOES NOT Prove (Honest Limitations)

1. **Not a Formal Audit Opinion:**
   - Automated checks measure technical controls against codified heuristics. They do not constitute an AICPA SOC 2 Type 1 or Type 2 audit report, which evaluates human policies, operational procedures, organizational background checks, and auditor interviews.
2. **Time-of-Check vs. Time-of-Use (TOCTOU):**
   - Compliance evidence is valid **only at the exact timestamp of collection**. If a developer makes an S3 bucket public 5 minutes after collection, the signed bundle remains valid for the past moment in time. Automated collection must run periodically (e.g., hourly CI or daily Cron) to narrow the exposure window.
3. **Upstream API Trust Boundary:**
   - The collector trusts responses received from the target cloud provider APIs (`boto3` for AWS, `httpx` for GitLab). If AWS or GitLab APIs are spoofed or compromised via malicious DNS poisoning or compromised TLS certificates, the collector evaluates forged data.
4. **Key Management & Compromise:**
   - The Ed25519 signature attests that the bundle was signed by the specific private key. If the signing key is stored insecurely on an unhardened runner or exposed to unauthorized parties, malicious actors could generate signed bundles falsely claiming compliance.
   - In production, private keys should reside in AWS KMS, HashiCorp Vault, or hardware security modules (HSM), or use Sigstore/cosign keyless OIDC ephemeral identities.
5. **Partial Service Scope & Standalone Accounts:**
   - AWS accounts operating outside an AWS Organization cannot evaluate Service Control Policies (`aws-organizations-scp-enabled`). Such checks are recorded as `not_collectable` rather than failed, reflecting real-world architectural constraints.

---

## 4. Tamper Resistance Architecture

The bundle employs a two-tier cryptographic hash structure:

```mermaid
flowchart TD
    subgraph CheckItems["Individual Check Items"]
        C1["Check Item 1 (e.g. Root MFA)<br/>Canonical JSON"] --> H1["SHA-256 (item_digest)"]
        C2["Check Item 2 (e.g. S3 Public Access)<br/>Canonical JSON"] --> H2["SHA-256 (item_digest)"]
        CN["Check Item N (e.g. GitLab MR Approvals)<br/>Canonical JSON"] --> HN["SHA-256 (item_digest)"]
    end

    subgraph BundleDigest["Bundle Manifest"]
        H1 --> BM["Bundle Manifest<br/>{bundle_id, timestamp, environment, [item_digests]}"]
        H2 --> BM
        HN --> BM
        BM --> BD["SHA-256 (bundle_digest)"]
    end

    subgraph Signature["Ed25519 Signature"]
        BD --> SIG["Ed25519 Sign(bundle_digest)<br/>Private Key"]
        SIG --> BS["BundleSignature<br/>{algorithm, fingerprint, signature_base64}"]
    end
```

### Tamper Scenarios & Detection:
- **Scenario A: Attacker flips check status from `fail` to `pass`:**
  - `item.compute_digest()` differs from recorded `item.item_digest`. Verification fails: `Item at index N digest mismatch`.
- **Scenario B: Attacker flips status and recalculates `item.item_digest`:**
  - `bundle.compute_bundle_digest()` differs from recorded `bundle.bundle_digest`. Verification fails: `Bundle digest mismatch`.
- **Scenario C: Attacker recalculates `bundle_digest`:**
  - Ed25519 signature fails cryptographic verification: `Ed25519 signature verification failed (digest does not match signature)`.
- **Scenario D: Attacker signs tampered bundle with their own key:**
  - Verification fails: `Public key mismatch: bundle signed by fingerprint '...', but provided key fingerprint is '...'`.

---

## 5. Security & Operational Recommendations

1. **Ephemeral Execution & Secret Isolation:**
   - Ensure `AWS_ACCESS_KEY_ID` and `GITLAB_TOKEN` are injected as short-lived environment variables or IAM instance profiles / OIDC credentials.
2. **Offline Public Key Distribution:**
   - Commit the public key (`demo_pubkey.pem`) to the repository or audit portal, while keeping the signing private key securely in a secret manager.
3. **Continuous Periodic Evidence Collection:**
   - Run the collector on a scheduled GitHub Actions workflow or cron job, committing or archiving signed bundles to immutable S3 buckets with Object Lock enabled.
