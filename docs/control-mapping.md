# SOC 2 Trust Services Criteria Control Mapping

> **Author Disclaimer:** The control mappings documented herein are defined by the author for technical reference and automated continuous validation. They do **not** constitute legal advice, a formal audit opinion, or a certified SOC 2 compliance evaluation. Formal compliance requires engagement with an accredited CPA / AICPA auditor.

## Overview

The `soc2-evidence-collector` evaluates infrastructure against the AICPA SOC 2 2017 / 2022 Trust Services Criteria (TSC) focusing on **Security (Common Criteria)**:

| TSC Category | ID | Control Focus | Implemented Checks |
| :--- | :--- | :--- | :--- |
| **Logical & Physical Access** | **CC6.1** | Boundary Protection, Authentication & MFA | `aws-iam-root-mfa`, `aws-iam-root-access-keys`, `aws-iam-user-mfa`, `aws-iam-password-policy` |
| **Access Management** | **CC6.2** | Credential Lifecycle, Rotation & Deprovisioning | `aws-iam-key-rotation`, `aws-iam-unused-credentials` |
| **Least Privilege** | **CC6.3** | Segregation of Duties & Code Review | `gitlab-mr-approvals`, `gitlab-protected-branches` |
| **Boundary Protection** | **CC6.6** | Perimeter Guardrails & Transport Security | `aws-s3-public-access-block`, `aws-s3-tls-enforced`, `aws-organizations-scp-enabled` |
| **Data Protection** | **CC6.7** | Data at Rest & Encryption Key Management | `aws-s3-default-encryption`, `aws-s3-versioning`, `aws-cloudtrail-kms` |
| **Configuration Monitoring**| **CC7.1** | Infrastructure Drift & Asset Change Tracking | `aws-config-recorder-active` |
| **Security Event Logging** | **CC7.2** | Audit Trail Collection & Digest Validation | `aws-cloudtrail-enabled`, `aws-cloudtrail-logging-active`, `aws-cloudtrail-log-validation` |
| **Change Management** | **CC8.1** | CI/CD Quality Gates & Release Protection | `gitlab-pipeline-success-required`, `gitlab-ci-variables-protected`, `gitlab-job-token-scope` |

---

## Detailed Control Specifications

### CC6.1 - Logical Access Controls

*The entity implements logical access security software, infrastructure, and architectures over protected information assets to protect them from security events.*

| Check ID | Title | Data Source | Pass Criteria | Remediation |
| :--- | :--- | :--- | :--- | :--- |
| `aws-iam-root-mfa` | Root Account MFA | `iam:GetAccountSummary` (`AccountMFAEnabled`) | `AccountMFAEnabled == 1` | Enable virtual or hardware MFA on the AWS root account via AWS Console. |
| `aws-iam-root-access-keys` | Root Access Keys Revoked | `iam:GetAccountSummary` (`AccountAccessKeysPresent`) | `AccountAccessKeysPresent == 0` | Delete root account access keys and use IAM roles for all administrative tasks. |
| `aws-iam-user-mfa` | Console Users MFA Enforced | `iam:ListUsers`, `iam:GetLoginProfile`, `iam:ListMFADevices` | All console users have >= 1 active MFA device | Require all users with console passwords to activate MFA. |
| `aws-iam-password-policy` | Strong Password Policy | `iam:GetAccountPasswordPolicy` | Min length >= 14, uppercase, lowercase, numbers, symbols | Configure IAM account password policy to meet minimum complexity requirements. |

### CC6.2 - Access Credentials Lifecycle

*Prior to issuing credentials, the entity registers users; credentials are periodically rotated and inactive credentials removed.*

| Check ID | Title | Data Source | Pass Criteria | Remediation |
| :--- | :--- | :--- | :--- | :--- |
| `aws-iam-key-rotation` | Access Keys Rotated <= 90 Days | `iam:ListAccessKeys` (`CreateDate`) | No active access keys older than 90 days | Rotate access keys older than 90 days or migrate workloads to IAM Roles for EC2/EKS. |
| `aws-iam-unused-credentials` | Unused Credentials Deprovisioned | `iam:GenerateCredentialReport`, `iam:GetCredentialReport` | No passwords or keys inactive for > 90 days | Disable or delete user accounts and keys inactive for greater than 90 days. |

### CC6.3 - Least Privilege & Code Review

*Access to data, software, and systems is granted based on authorization and role-based segregation of duties.*

| Check ID | Title | Data Source | Pass Criteria | Remediation |
| :--- | :--- | :--- | :--- | :--- |
| `gitlab-mr-approvals` | Mandatory Peer Approvals | `GET /api/v4/projects/:id/approvals` | `approvals_before_merge >= 1`, `reset_approvals_on_push == true`, `disable_overriding_approvers_per_merge_request == true` | Require at least 1 independent peer approval before merging code; reset approvals upon new commits. |
| `gitlab-protected-branches` | Default Branch Protection | `GET /api/v4/projects/:id/protected_branches` | Default branch protected; `allow_force_push == false` | Protect `main`/`master` branch from direct force pushes. |

### CC6.6 - Boundary Protection & Transport Security

*The entity protects systems and network boundaries from unauthorized access, including enforcing encrypted transmission.*

| Check ID | Title | Data Source | Pass Criteria | Remediation |
| :--- | :--- | :--- | :--- | :--- |
| `aws-s3-public-access-block` | S3 Public Access Block | `s3:GetPublicAccessBlock` | All 4 flags (`BlockPublicAcls`, `IgnorePublicAcls`, `BlockPublicPolicy`, `RestrictPublicBuckets`) `True` | Enable all 4 S3 Block Public Access controls on all buckets. |
| `aws-s3-tls-enforced` | S3 Deny Insecure Transport | `s3:GetBucketPolicy` | Bucket policy has `Deny` with condition `aws:SecureTransport: "false"` | Attach bucket policy explicitly denying requests over unencrypted HTTP. |
| `aws-organizations-scp-enabled` | Organizations SCP Active | `organizations:DescribeOrganization`, `organizations:ListRoots`, `organizations:ListPolicies` | FeatureSet `ALL` and SCP enabled on root | Enable all features and activate Service Control Policies (marked `not_collectable` on standalone accounts). |

### CC6.7 - Data Protection & Key Management

*The entity protects data in storage using encryption and approved key management systems.*

| Check ID | Title | Data Source | Pass Criteria | Remediation |
| :--- | :--- | :--- | :--- | :--- |
| `aws-s3-default-encryption` | S3 Default Encryption | `s3:GetBucketEncryption` | ServerSideEncryptionConfiguration present (AES256 or aws:kms) | Enable default SSE-S3 or SSE-KMS encryption on all S3 storage buckets. |
| `aws-s3-versioning` | S3 Object Versioning | `s3:GetBucketVersioning` | Status == `Enabled` | Enable versioning on S3 buckets for immutable retention and accidental deletion prevention. |
| `aws-cloudtrail-kms` | CloudTrail KMS Encryption | `cloudtrail:DescribeTrails` (`KmsKeyId`) | Customer managed KMS key configured on active trail | Specify a customer-managed KMS CMK for CloudTrail trail encryption. |

### CC7.1 - Configuration Monitoring

*The entity monitors infrastructure configuration changes and detects unauthorized deviations.*

| Check ID | Title | Data Source | Pass Criteria | Remediation |
| :--- | :--- | :--- | :--- | :--- |
| `aws-config-recorder-active` | AWS Config Active Recording | `config:DescribeConfigurationRecorderStatus`, `config:DescribeDeliveryChannels` | Recorder active with `recording == true` and S3 delivery channel | Start configuration recorder and assign S3 delivery channel. |

### CC7.2 - Security Event Logging

*The entity generates security audit logs, monitors events, and ensures log integrity across multi-region infrastructure.*

| Check ID | Title | Data Source | Pass Criteria | Remediation |
| :--- | :--- | :--- | :--- | :--- |
| `aws-cloudtrail-enabled` | Multi-Region CloudTrail Exists | `cloudtrail:DescribeTrails` | `IsMultiRegionTrail == true` | Create a multi-region CloudTrail trail capturing events across all AWS regions. |
| `aws-cloudtrail-logging-active` | CloudTrail Actively Logging | `cloudtrail:GetTrailStatus` | `IsLogging == true` | Call `StartLogging` on configured CloudTrail trails. |
| `aws-cloudtrail-log-validation` | CloudTrail Log Validation | `cloudtrail:DescribeTrails` | `LogFileValidationEnabled == true` | Enable digest validation to ensure audit logs cannot be tampered with undetected. |

### CC8.1 - Change Management & CI/CD Deployment Gates

*The entity authorizes, tests, and validates software and infrastructure changes prior to implementation.*

| Check ID | Title | Data Source | Pass Criteria | Remediation |
| :--- | :--- | :--- | :--- | :--- |
| `gitlab-pipeline-success-required` | CI Pipeline Must Succeed | `GET /api/v4/projects/:id` | `only_allow_merge_if_pipeline_succeeds == true` and `only_allow_merge_if_all_discussions_are_resolved == true` | Enable 'Pipelines must succeed' in project merge request settings. |
| `gitlab-ci-variables-protected` | Protected & Masked CI Variables | `GET /api/v4/projects/:id/variables` | All CI variables have `protected == true` and `masked == true` | Mark secrets and API tokens protected and masked to prevent leakage in unapproved branches. |
| `gitlab-job-token-scope` | Restricted CI_JOB_TOKEN Scope | `GET /api/v4/projects/:id/ci/job_token_scope` | `inbound_enabled == true` | Restrict inbound job token permissions to explicitly allowlisted projects. |
