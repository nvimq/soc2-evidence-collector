# SOC 2 Continuous Compliance Evidence Report

> **Notice:** Reference implementation report. Controls mapped by the author for continuous validation; does not constitute a formal certified auditor's opinion.

## Executive Summary

- **Bundle ID:** `soc2-ecda9a9bb0c6`
- **Collected At:** 2026-10-16T19:27:10.046969+00:00
- **Collector Version:** `0.1.0`
- **Digital Signature:** Signed (Ed25519) - `6d736512c292c4e6...` (signed at 2026-10-16T19:27:10.048398+00:00)
- **Bundle Digest:** `f525536fae1311881e2ce569bdcf8a535444948cebb7169c30a814c89187483e`

| Metric | Count | Percentage |
| :--- | :--- | :--- |
| **Total Evaluated Checks** | 21 | 100% |
| **Passed Checks** | 15 | 75.0% |
| **Failed Checks** | 5 | 25.0% |
| **Not Collectable / Skipped** | 1 | - |
| **Execution Errors** | 0 | - |

## Control Findings by Trust Services Criteria

### CC6.1: Logical and Physical Access Controls - Authentication & Infrastructure Boundaries
*The entity implements logical access security software, infrastructure, and architectures over protected information assets.*

| Status | Check ID | Title | Summary / Reason |
| :--- | :--- | :--- | :--- |
| **PASS** | `aws-iam-root-mfa` | Root Account Multi-Factor Authentication | Root MFA is enabled |
| **PASS** | `aws-iam-root-access-keys` | Root Account Access Keys Revoked | No active root access keys found |
| **FAIL** | `aws-iam-user-mfa` | IAM Users Console MFA Enforced | 1 console user(s) lack MFA: bob |
| **PASS** | `aws-iam-password-policy` | IAM Strong Password Policy Enforced | Password policy meets strength requirements (min length >= 14, uppercase, lowercase, numbers, symbols) |

**Remediation Guidance:**
- **`aws-iam-user-mfa`**: Require all IAM users with console login profiles to activate MFA.

### CC6.2: Access Credentials Lifecycle - Rotation & Deprovisioning
*Prior to issuing credentials, the entity registers users; credentials are periodically rotated and inactive credentials removed.*

| Status | Check ID | Title | Summary / Reason |
| :--- | :--- | :--- | :--- |
| **PASS** | `aws-iam-key-rotation` | IAM Access Keys Rotated within 90 Days | All 1 active access keys are within 90 days age limit |
| **PASS** | `aws-iam-unused-credentials` | Unused IAM Credentials Deprovisioned | No credentials inactive for more than 90 days |

### CC6.3: Least Privilege & Segregation of Duties - Code Changes & Approvals
*Access to data, software, and systems is granted based on authorization and role-based segregation of duties.*

| Status | Check ID | Title | Summary / Reason |
| :--- | :--- | :--- | :--- |
| **PASS** | `gitlab-mr-approvals` | Merge Request Mandatory Peer Approvals | Merge requests require 2 approval(s), reset on push, overrides disabled |
| **PASS** | `gitlab-protected-branches` | Default & Production Branch Protection | Default branch is protected and force push is disallowed |

### CC6.6: Boundary Protection & Network Transport Security
*The entity protects systems and network boundaries from unauthorized access, including enforcing encrypted transmission.*

| Status | Check ID | Title | Summary / Reason |
| :--- | :--- | :--- | :--- |
| **FAIL** | `aws-s3-public-access-block` | S3 Account & Bucket Public Access Block Enabled | 2 of 3 bucket(s) lack complete Public Access Block |
| **FAIL** | `aws-s3-tls-enforced` | S3 Buckets Deny Insecure (Non-TLS/HTTP) Transport | 2 of 3 bucket(s) lack TLS enforcement policy: dev-public-assets, audit-logs-bucket |
| *SKIP* | `aws-organizations-scp-enabled` | AWS Organizations Service Control Policies (SCP) Active | AWS Organizations is not enabled for this standalone account; SCP check skipped |

**Remediation Guidance:**
- **`aws-s3-public-access-block`**: Enable all 4 S3 Public Access Block settings (BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets).
- **`aws-s3-tls-enforced`**: Attach bucket policy explicitly denying access when 'aws:SecureTransport' is false.

### CC6.7: Data Protection at Rest & Cryptographic Key Management
*The entity protects data in storage using encryption and approved key management systems.*

| Status | Check ID | Title | Summary / Reason |
| :--- | :--- | :--- | :--- |
| **FAIL** | `aws-s3-default-encryption` | S3 Bucket Default Encryption Enabled | 2 of 3 S3 bucket(s) lack default encryption: dev-public-assets, audit-logs-bucket |
| **FAIL** | `aws-s3-versioning` | S3 Bucket Object Versioning Enabled | 2 of 3 bucket(s) lack object versioning: dev-public-assets, audit-logs-bucket |
| **PASS** | `aws-cloudtrail-kms` | CloudTrail Log Files Encrypted with Customer Managed KMS Key | KMS encryption configured on trail(s): secops-audit-trail |

**Remediation Guidance:**
- **`aws-s3-default-encryption`**: Enable default SSE-S3 (AES256) or SSE-KMS encryption on unencrypted S3 buckets.
- **`aws-s3-versioning`**: Enable versioning on all production and sensitive S3 buckets.

### CC7.1: Continuous Configuration Monitoring & Infrastructure Inventory
*The entity monitors infrastructure configuration changes and detects unauthorized deviations.*

| Status | Check ID | Title | Summary / Reason |
| :--- | :--- | :--- | :--- |
| **PASS** | `aws-config-recorder-active` | AWS Config Recording & Delivery Channel Active | Active recording confirmed for recorder(s): default-recorder with delivery channel |

### CC7.2: Security Event Logging & Audit Log Integrity
*The entity generates security audit logs, monitors events, and ensures log integrity across multi-region infrastructure.*

| Status | Check ID | Title | Summary / Reason |
| :--- | :--- | :--- | :--- |
| **PASS** | `aws-cloudtrail-enabled` | AWS CloudTrail Multi-Region Trail Exists | Multi-region trail(s) present: secops-audit-trail |
| **PASS** | `aws-cloudtrail-logging-active` | CloudTrail Trail Actively Recording Events | Active logging confirmed on trail(s): secops-audit-trail |
| **PASS** | `aws-cloudtrail-log-validation` | CloudTrail Log File Integrity Validation Enabled | Log file validation enabled on: secops-audit-trail |

### CC8.1: Change Management, CI/CD Pipeline Gates & Deployment Integrity
*The entity authorizes, tests, and validates software and infrastructure changes prior to implementation.*

| Status | Check ID | Title | Summary / Reason |
| :--- | :--- | :--- | :--- |
| **PASS** | `gitlab-pipeline-success-required` | Merge Requests Require Successful CI Pipelines | Merge requests enforce successful CI pipeline and resolved discussions |
| **PASS** | `gitlab-ci-variables-protected` | Sensitive CI/CD Variables Marked Protected and Masked | All 2 CI variables are marked protected and masked |
| **PASS** | `gitlab-job-token-scope` | CI/CD Inbound Job Token Scope Restricted | Inbound CI/CD job token access is restricted to authorized project allowlists |

---
## Verification Guide

To verify the authenticity and detect tampering in this evidence bundle:
```bash
soc2-evidence verify bundle.json --pubkey public_key.pem
```
