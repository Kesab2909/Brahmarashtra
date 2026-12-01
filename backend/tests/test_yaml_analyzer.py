"""Unit tests for deterministic PyYAML GitHub Actions security analyzer."""

from pathlib import Path

import pytest

from app.db.models import FindingSeverity, FindingType
from app.pipeline.yaml_analyzer import analyze_workflow_yaml

WORKFLOWS_DIR = Path(__file__).resolve().parent / "fixtures" / "workflows"


def _load_fixture(filename: str) -> str:
    return (WORKFLOWS_DIR / filename).read_text(encoding="utf-8")


def test_detects_static_aws_unpinned_write_all_and_missing_scanner() -> None:
    """Verify insecure deploy workflow triggers all expected static/IaC findings."""
    findings = analyze_workflow_yaml(
        _load_fixture("insecure_static_aws_and_tf.yml"),
        file_path=".github/workflows/deploy.yml",
    )
    by_rule = {f.rule_id: f for f in findings}

    assert "STATIC_AWS_KEY" in by_rule
    assert by_rule["STATIC_AWS_KEY"].finding_type == FindingType.STATIC_AWS_CREDENTIALS
    assert by_rule["STATIC_AWS_KEY"].severity == FindingSeverity.CRITICAL

    assert "UNPINNED_ACTION" in by_rule
    assert by_rule["UNPINNED_ACTION"].finding_type == FindingType.UNPINNED_ACTION
    assert by_rule["UNPINNED_ACTION"].severity == FindingSeverity.HIGH

    assert "WRITE_ALL_PERMS" in by_rule
    assert by_rule["WRITE_ALL_PERMS"].finding_type == FindingType.PERMISSIONS_WRITE_ALL
    assert by_rule["WRITE_ALL_PERMS"].severity == FindingSeverity.HIGH

    assert "MISSING_SCANNER" in by_rule
    assert by_rule["MISSING_SCANNER"].finding_type == FindingType.MISSING_IAC_SCANNER
    assert by_rule["MISSING_SCANNER"].severity == FindingSeverity.MEDIUM


def test_detects_pull_request_target_exposure() -> None:
    """Verify pull_request_target + PR head checkout triggers PR_TARGET_RISK (CRITICAL)."""
    findings = analyze_workflow_yaml(
        _load_fixture("insecure_pr_target.yml"),
        file_path=".github/workflows/pr-check.yml",
    )
    rules = {f.rule_id: f for f in findings}

    assert "PR_TARGET_RISK" in rules
    assert rules["PR_TARGET_RISK"].finding_type == FindingType.PULL_REQUEST_TARGET_EXPOSURE
    assert rules["PR_TARGET_RISK"].severity == FindingSeverity.CRITICAL
    assert "UNPINNED_ACTION" in rules


def test_detects_oidc_legacy_subject_claims() -> None:
    """Verify id-token: write without env/branch/immutable sub claims triggers OIDC_LEGACY_SUB."""
    findings = analyze_workflow_yaml(
        _load_fixture("legacy_oidc.yml"),
        file_path=".github/workflows/oidc.yml",
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "OIDC_LEGACY_SUB"
    assert findings[0].finding_type == FindingType.OIDC_MISCONFIGURATION
    assert findings[0].severity == FindingSeverity.MEDIUM


def test_detects_job_level_write_all_permissions() -> None:
    """Verify job-level permissions: write-all is flagged even when top-level is restricted."""
    yaml_text = """
name: Job Write All
on: push
permissions: read-all
jobs:
  build:
    runs-on: ubuntu-latest
    permissions: write-all
    steps:
      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11
"""
    findings = analyze_workflow_yaml(yaml_text)
    assert len(findings) == 1
    assert findings[0].rule_id == "WRITE_ALL_PERMS"
    assert findings[0].job_name == "build"


def test_hardened_workflow_produces_zero_findings() -> None:
    """Verify SHA-pinned OIDC workflow with Checkov and local/docker uses yields 0 findings."""
    findings = analyze_workflow_yaml(
        _load_fixture("hardened_deploy.yml"),
        file_path=".github/workflows/hardened-deploy.yml",
    )
    assert findings == []


@pytest.mark.parametrize(
    "bad_yaml",
    [
        "",
        "   \n\t ",
        "jobs:\n  build: [unclosed",
        "- just\n- a\n- list",
        "just a scalar string",
    ],
)
def test_malformed_or_non_mapping_yaml_returns_empty_list(bad_yaml: str) -> None:
    """Verify malformed YAML fails safely and returns an empty list."""
    assert analyze_workflow_yaml(bad_yaml) == []
