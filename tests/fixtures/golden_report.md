# SOC 2 Continuous Compliance Evidence Report

> **Notice:** Reference implementation report. Controls mapped by the author for continuous validation; does not constitute a formal certified auditor's opinion.

## Executive Summary

- **Bundle ID:** `golden-bundle-001`
- **Collected At:** 2026-10-17T12:00:00Z
- **Collector Version:** `0.1.0`
- **Digital Signature:** Signed (Ed25519) - `e3b8f813815d617a...` (signed at 2026-10-16T19:19:55.552863+00:00)
- **Bundle Digest:** `fb6f81125aa826de52400ae94b9a93d8b1c3979c9a0384fca8dc29f2d01172d0`

| Metric | Count | Percentage |
| :--- | :--- | :--- |
| **Total Evaluated Checks** | 3 | 100% |
| **Passed Checks** | 2 | 66.7% |
| **Failed Checks** | 1 | 33.3% |
| **Not Collectable / Skipped** | 0 | - |
| **Execution Errors** | 0 | - |

## Control Findings by Trust Services Criteria

### CC6.1: Logical and Physical Access Controls - Authentication & Infrastructure Boundaries
*The entity implements logical access security software, infrastructure, and architectures over protected information assets.*

| Status | Check ID | Title | Summary / Reason |
| :--- | :--- | :--- | :--- |
| **PASS** | `aws-iam-root-mfa` | Root Account Multi-Factor Authentication | Root MFA is enabled |

### CC6.3: Least Privilege & Segregation of Duties - Code Changes & Approvals
*Access to data, software, and systems is granted based on authorization and role-based segregation of duties.*

| Status | Check ID | Title | Summary / Reason |
| :--- | :--- | :--- | :--- |
| **PASS** | `gitlab-mr-approvals` | Merge Request Mandatory Peer Approvals | 2 approvals required |

### CC6.7: Data Protection at Rest & Cryptographic Key Management
*The entity protects data in storage using encryption and approved key management systems.*

| Status | Check ID | Title | Summary / Reason |
| :--- | :--- | :--- | :--- |
| **FAIL** | `aws-s3-default-encryption` | S3 Bucket Default Encryption Enabled | 1 of 3 buckets lacks default encryption |

**Remediation Guidance:**
- **`aws-s3-default-encryption`**: Enable SSE-S3 on all S3 buckets

---
## Verification Guide

To verify the authenticity and detect tampering in this evidence bundle:
```bash
soc2-evidence verify bundle.json --pubkey public_key.pem
```
