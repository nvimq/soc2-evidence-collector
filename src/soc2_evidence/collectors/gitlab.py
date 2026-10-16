"""GitLab continuous-compliance evidence collector."""

from __future__ import annotations

import os
from typing import List, Optional, Union

import httpx

from soc2_evidence.collectors.base import BaseCollector
from soc2_evidence.models import CheckItem, CheckStatus


class GitLabCollector(BaseCollector):
    """Collects continuous-compliance evidence from GitLab REST API v4 for SOC 2 CC6.3 & CC8.1."""

    collector_name = "gitlab"

    def __init__(
        self,
        base_url: Optional[str] = None,
        private_token: Optional[str] = None,
        project_id: Union[int, str] = 101,
        timeout: float = 10.0,
    ) -> None:
        self.base_url = (base_url or os.getenv("GITLAB_URL") or "https://gitlab.com").rstrip("/")
        self.private_token = private_token or os.getenv("GITLAB_TOKEN") or "mock-gitlab-token"
        self.project_id = str(project_id)
        self.timeout = timeout

    def _client(self) -> httpx.Client:
        headers = {
            "PRIVATE-TOKEN": self.private_token,
            "Accept": "application/json",
            "User-Agent": "soc2-evidence-collector/0.1.0",
        }
        return httpx.Client(base_url=self.base_url, headers=headers, timeout=self.timeout)

    def collect(self) -> List[CheckItem]:
        items: List[CheckItem] = []
        items.append(self.check_mr_approvals())
        items.append(self.check_protected_branches())
        items.append(self.check_pipeline_success_required())
        items.append(self.check_ci_variables_protected())
        items.append(self.check_job_token_scope())
        return items

    def check_mr_approvals(self) -> CheckItem:
        """SOC 2 CC6.3: Verify merge requests require mandatory peer approval and reset on push."""
        try:
            with self._client() as client:
                resp = client.get(f"/api/v4/projects/{self.project_id}/approvals")
                if resp.status_code == 404:
                    return self.make_item(
                        check_id="gitlab-mr-approvals",
                        title="Merge Request Mandatory Peer Approvals",
                        framework_control="CC6.3",
                        status=CheckStatus.FAIL,
                        observed_data={"project_id": self.project_id, "status_code": 404},
                        remediation="Ensure project exists and merge request approvals are configured.",
                        reason=f"GitLab project {self.project_id} or approvals endpoint not found",
                    )
                resp.raise_for_status()
                data = resp.json()

            approvals_before_merge = data.get("approvals_before_merge", 0)
            reset_on_push = data.get("reset_approvals_on_push", False)
            no_overrides = data.get("disable_overriding_approvers_per_merge_request", False)

            compliant = approvals_before_merge >= 1 and reset_on_push and no_overrides
            status = CheckStatus.PASS if compliant else CheckStatus.FAIL

            deficiencies = []
            if approvals_before_merge < 1:
                deficiencies.append(
                    f"approvals_before_merge={approvals_before_merge} (min 1 required)"
                )
            if not reset_on_push:
                deficiencies.append("reset_approvals_on_push is disabled")
            if not no_overrides:
                deficiencies.append("overriding approvers per MR is allowed")

            reason = (
                f"Merge requests require {approvals_before_merge} approval(s), reset on push, overrides disabled"
                if compliant
                else f"Approval policy deficiencies: {', '.join(deficiencies)}"
            )

            return self.make_item(
                check_id="gitlab-mr-approvals",
                title="Merge Request Mandatory Peer Approvals",
                framework_control="CC6.3",
                status=status,
                observed_data={
                    "project_id": self.project_id,
                    "approvals_before_merge": approvals_before_merge,
                    "reset_approvals_on_push": reset_on_push,
                    "disable_overriding_approvers_per_merge_request": no_overrides,
                },
                remediation="Configure at least 1 required approval, enable reset on push, and disallow per-MR approver overrides.",
                reason=reason,
            )
        except Exception as exc:
            return self.make_item(
                check_id="gitlab-mr-approvals",
                title="Merge Request Mandatory Peer Approvals",
                framework_control="CC6.3",
                status=CheckStatus.ERROR,
                observed_data={},
                remediation="Review GitLab MR approval configuration",
                reason=f"Failed to query GitLab approvals: {exc}",
            )

    def check_protected_branches(self) -> CheckItem:
        """SOC 2 CC6.3: Verify default and release branches are protected and force push is disabled."""
        try:
            with self._client() as client:
                resp = client.get(f"/api/v4/projects/{self.project_id}/protected_branches")
                resp.raise_for_status()
                branches = resp.json()

            if not branches:
                return self.make_item(
                    check_id="gitlab-protected-branches",
                    title="Default & Production Branch Protection",
                    framework_control="CC6.3",
                    status=CheckStatus.FAIL,
                    observed_data={"project_id": self.project_id, "protected_branches": []},
                    remediation="Add protected branch rule for main/default branch.",
                    reason="No protected branches configured for project",
                )

            # Check if default/main branch is protected without force push
            main_protected = False
            force_push_allowed = False

            for b in branches:
                name = b.get("name")
                if name in ("main", "master"):
                    main_protected = True
                    if b.get("allow_force_push", True):
                        force_push_allowed = True

            compliant = main_protected and not force_push_allowed
            status = CheckStatus.PASS if compliant else CheckStatus.FAIL

            if not main_protected:
                reason = "Default branch (main/master) is not protected"
            elif force_push_allowed:
                reason = "Protected branch allows force pushes"
            else:
                reason = "Default branch is protected and force push is disallowed"

            return self.make_item(
                check_id="gitlab-protected-branches",
                title="Default & Production Branch Protection",
                framework_control="CC6.3",
                status=status,
                observed_data={
                    "project_id": self.project_id,
                    "branch_count": len(branches),
                    "main_protected": main_protected,
                    "force_push_allowed": force_push_allowed,
                },
                remediation="Protect default branch and disable 'Allowed to force push' in Repository settings.",
                reason=reason,
            )
        except Exception as exc:
            return self.make_item(
                check_id="gitlab-protected-branches",
                title="Default & Production Branch Protection",
                framework_control="CC6.3",
                status=CheckStatus.ERROR,
                observed_data={},
                remediation="Protect default branch",
                reason=f"Failed to query GitLab protected branches: {exc}",
            )

    def check_pipeline_success_required(self) -> CheckItem:
        """SOC 2 CC8.1: Verify merge requests require successful CI pipeline execution."""
        try:
            with self._client() as client:
                resp = client.get(f"/api/v4/projects/{self.project_id}")
                resp.raise_for_status()
                project = resp.json()

            pipe_succeeds = project.get("only_allow_merge_if_pipeline_succeeds", False)
            discussions_resolved = project.get(
                "only_allow_merge_if_all_discussions_are_resolved", False
            )

            compliant = bool(pipe_succeeds and discussions_resolved)
            status = CheckStatus.PASS if compliant else CheckStatus.FAIL

            reasons = []
            if not pipe_succeeds:
                reasons.append("only_allow_merge_if_pipeline_succeeds is disabled")
            if not discussions_resolved:
                reasons.append("only_allow_merge_if_all_discussions_are_resolved is disabled")

            reason = (
                "Merge requests enforce successful CI pipeline and resolved discussions"
                if compliant
                else f"Merge gate deficiencies: {', '.join(reasons)}"
            )

            return self.make_item(
                check_id="gitlab-pipeline-success-required",
                title="Merge Requests Require Successful CI Pipelines",
                framework_control="CC8.1",
                status=status,
                observed_data={
                    "project_id": self.project_id,
                    "only_allow_merge_if_pipeline_succeeds": pipe_succeeds,
                    "only_allow_merge_if_all_discussions_are_resolved": discussions_resolved,
                },
                remediation="Enable 'Pipelines must succeed' and 'All discussions must be resolved' in Project Merge Requests settings.",
                reason=reason,
            )
        except Exception as exc:
            return self.make_item(
                check_id="gitlab-pipeline-success-required",
                title="Merge Requests Require Successful CI Pipelines",
                framework_control="CC8.1",
                status=CheckStatus.ERROR,
                observed_data={},
                remediation="Enable required pipeline success",
                reason=f"Failed to query GitLab project settings: {exc}",
            )

    def check_ci_variables_protected(self) -> CheckItem:
        """SOC 2 CC8.1: Verify project CI/CD variables are marked protected and masked."""
        try:
            with self._client() as client:
                resp = client.get(f"/api/v4/projects/{self.project_id}/variables")
                resp.raise_for_status()
                variables = resp.json()

            if not variables:
                return self.make_item(
                    check_id="gitlab-ci-variables-protected",
                    title="Sensitive CI/CD Variables Marked Protected and Masked",
                    framework_control="CC8.1",
                    status=CheckStatus.PASS,
                    observed_data={"project_id": self.project_id, "variable_count": 0},
                    remediation="Ensure sensitive CI variables are protected and masked.",
                    reason="No project CI/CD variables configured",
                )

            unprotected = []
            unmasked = []
            for var in variables:
                key = var.get("key", "UNKNOWN")
                if not var.get("protected", False):
                    unprotected.append(key)
                if not var.get("masked", False):
                    unmasked.append(key)

            compliant = not (unprotected or unmasked)
            status = CheckStatus.PASS if compliant else CheckStatus.FAIL

            deficiencies = []
            if unprotected:
                deficiencies.append(f"unprotected: {', '.join(unprotected)}")
            if unmasked:
                deficiencies.append(f"unmasked: {', '.join(unmasked)}")

            reason = (
                f"All {len(variables)} CI variables are marked protected and masked"
                if compliant
                else f"CI variable deficiencies: {'; '.join(deficiencies)}"
            )

            return self.make_item(
                check_id="gitlab-ci-variables-protected",
                title="Sensitive CI/CD Variables Marked Protected and Masked",
                framework_control="CC8.1",
                status=status,
                observed_data={
                    "project_id": self.project_id,
                    "total_variables": len(variables),
                    "unprotected_keys": unprotected,
                    "unmasked_keys": unmasked,
                },
                remediation="Mark sensitive CI/CD variables as 'Protected' and 'Masked' in Settings > CI/CD > Variables.",
                reason=reason,
            )
        except Exception as exc:
            return self.make_item(
                check_id="gitlab-ci-variables-protected",
                title="Sensitive CI/CD Variables Marked Protected and Masked",
                framework_control="CC8.1",
                status=CheckStatus.ERROR,
                observed_data={},
                remediation="Review CI/CD variables",
                reason=f"Failed to query GitLab variables: {exc}",
            )

    def check_job_token_scope(self) -> CheckItem:
        """SOC 2 CC8.1: Verify inbound CI_JOB_TOKEN scope restriction is active."""
        try:
            with self._client() as client:
                resp = client.get(f"/api/v4/projects/{self.project_id}/ci/job_token_scope")
                if resp.status_code == 404:
                    return self.make_item(
                        check_id="gitlab-job-token-scope",
                        title="CI/CD Inbound Job Token Scope Restricted",
                        framework_control="CC8.1",
                        status=CheckStatus.NOT_COLLECTABLE,
                        observed_data={"status_code": 404},
                        remediation="Verify GitLab version supports job token scope (14.4+).",
                        reason="Job token scope endpoint returned 404 Not Found (API unsupported or disabled on instance)",
                    )
                resp.raise_for_status()
                data = resp.json()

            inbound_enabled = bool(data.get("inbound_enabled", False))
            status = CheckStatus.PASS if inbound_enabled else CheckStatus.FAIL
            reason = (
                "Inbound CI/CD job token access is restricted to authorized project allowlists"
                if inbound_enabled
                else "Inbound CI/CD job token scope restriction is disabled"
            )

            return self.make_item(
                check_id="gitlab-job-token-scope",
                title="CI/CD Inbound Job Token Scope Restricted",
                framework_control="CC8.1",
                status=status,
                observed_data={
                    "project_id": self.project_id,
                    "inbound_enabled": inbound_enabled,
                },
                remediation="Enable 'Limit access to this project with a CI_JOB_TOKEN' in CI/CD settings.",
                reason=reason,
            )
        except Exception as exc:
            return self.make_item(
                check_id="gitlab-job-token-scope",
                title="CI/CD Inbound Job Token Scope Restricted",
                framework_control="CC8.1",
                status=CheckStatus.ERROR,
                observed_data={},
                remediation="Review job token scope",
                reason=f"Failed to query job token scope: {exc}",
            )
