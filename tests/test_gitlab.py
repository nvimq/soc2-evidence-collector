"""Tests for GitLab continuous-compliance evidence collector with fixture replay."""

import pytest

from soc2_evidence.collectors.gitlab import GitLabCollector
from soc2_evidence.models import CheckStatus
from soc2_evidence.server.gitlab_mock import GitLabFixtureServer


@pytest.fixture(scope="module")
def gitlab_server():
    """Start in-process GitLab fixture server for test suite."""
    server = GitLabFixtureServer()
    server.start()
    yield server
    server.stop()


def test_gitlab_compliant_project(gitlab_server):
    """Compliant project 101 must pass all 5 GitLab checks."""
    collector = GitLabCollector(
        base_url=gitlab_server.base_url,
        private_token="mock-token",
        project_id=101,
    )
    items = collector.collect()
    assert len(items) == 5

    for item in items:
        assert item.status == CheckStatus.PASS, f"Check {item.id} failed: {item.reason}"


def test_gitlab_mr_approvals_compliant(gitlab_server):
    """Verify MR approvals check on compliant project."""
    collector = GitLabCollector(base_url=gitlab_server.base_url, project_id=101)
    item = collector.check_mr_approvals()

    assert item.status == CheckStatus.PASS
    assert item.framework_control == "CC6.3"
    assert item.observed_data["approvals_before_merge"] == 2
    assert item.observed_data["reset_approvals_on_push"] is True
    assert item.observed_data["disable_overriding_approvers_per_merge_request"] is True


def test_gitlab_mr_approvals_non_compliant(gitlab_server):
    """Verify MR approvals check on non-compliant project 102."""
    collector = GitLabCollector(base_url=gitlab_server.base_url, project_id=102)
    item = collector.check_mr_approvals()

    assert item.status == CheckStatus.FAIL
    assert "approvals_before_merge=0" in item.reason
    assert "reset_approvals_on_push is disabled" in item.reason


def test_gitlab_protected_branches_compliant(gitlab_server):
    """Verify protected branches check on compliant project."""
    collector = GitLabCollector(base_url=gitlab_server.base_url, project_id=101)
    item = collector.check_protected_branches()

    assert item.status == CheckStatus.PASS
    assert item.framework_control == "CC6.3"
    assert item.observed_data["main_protected"] is True
    assert item.observed_data["force_push_allowed"] is False


def test_gitlab_protected_branches_non_compliant(gitlab_server):
    """Verify protected branches check on non-compliant project 102 (force push allowed)."""
    collector = GitLabCollector(base_url=gitlab_server.base_url, project_id=102)
    item = collector.check_protected_branches()

    assert item.status == CheckStatus.FAIL
    assert item.observed_data["force_push_allowed"] is True
    assert "allows force pushes" in item.reason


def test_gitlab_pipeline_success_compliant(gitlab_server):
    """Verify pipeline success check on compliant project."""
    collector = GitLabCollector(base_url=gitlab_server.base_url, project_id=101)
    item = collector.check_pipeline_success_required()

    assert item.status == CheckStatus.PASS
    assert item.framework_control == "CC8.1"
    assert item.observed_data["only_allow_merge_if_pipeline_succeeds"] is True


def test_gitlab_pipeline_success_non_compliant(gitlab_server):
    """Verify pipeline success check on non-compliant project 102."""
    collector = GitLabCollector(base_url=gitlab_server.base_url, project_id=102)
    item = collector.check_pipeline_success_required()

    assert item.status == CheckStatus.FAIL
    assert "only_allow_merge_if_pipeline_succeeds is disabled" in item.reason


def test_gitlab_ci_variables_compliant(gitlab_server):
    """Verify CI variables check on compliant project."""
    collector = GitLabCollector(base_url=gitlab_server.base_url, project_id=101)
    item = collector.check_ci_variables_protected()

    assert item.status == CheckStatus.PASS
    assert item.framework_control == "CC8.1"
    assert len(item.observed_data["unprotected_keys"]) == 0


def test_gitlab_ci_variables_non_compliant(gitlab_server):
    """Verify CI variables check on non-compliant project 102."""
    collector = GitLabCollector(base_url=gitlab_server.base_url, project_id=102)
    item = collector.check_ci_variables_protected()

    assert item.status == CheckStatus.FAIL
    assert len(item.observed_data["unprotected_keys"]) > 0


def test_gitlab_job_token_scope_compliant(gitlab_server):
    """Verify job token scope check on compliant project."""
    collector = GitLabCollector(base_url=gitlab_server.base_url, project_id=101)
    item = collector.check_job_token_scope()

    assert item.status == CheckStatus.PASS
    assert item.framework_control == "CC8.1"
    assert item.observed_data["inbound_enabled"] is True


def test_gitlab_job_token_scope_non_compliant(gitlab_server):
    """Verify job token scope check on non-compliant project 102."""
    collector = GitLabCollector(base_url=gitlab_server.base_url, project_id=102)
    item = collector.check_job_token_scope()

    assert item.status == CheckStatus.FAIL
    assert item.observed_data["inbound_enabled"] is False


def test_gitlab_network_error_handling():
    """Unreachable server should return ERROR status rather than crash."""
    collector = GitLabCollector(
        base_url="http://127.0.0.1:54321",  # Unused port
        project_id=101,
        timeout=0.2,
    )
    items = collector.collect()
    assert len(items) == 5
    for item in items:
        assert item.status == CheckStatus.ERROR
        assert "Failed to" in item.reason
