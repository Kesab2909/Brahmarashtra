"""Deterministic PyYAML-based GitHub Actions workflow security analyzer."""

import re
from dataclasses import dataclass
from typing import Any

import yaml

from app.db.models import FindingSeverity, FindingType

_SHA40_LOWER_RE = re.compile(r"^[0-9a-f]{40}$")
_TERRAFORM_CMD_RE = re.compile(r"\bterraform\s+(apply|plan)\b", re.IGNORECASE)
_IAC_SCANNER_RE = re.compile(r"\b(checkov|trivy)\b", re.IGNORECASE)
_UNTRUSTED_PR_REF_RE = re.compile(
    r"github\.event\.pull_request\.head|github\.head_ref",
    re.IGNORECASE,
)
_IMMUTABLE_SUB_CLAIM_RE = re.compile(
    r"(repo_id|org_id|repository_id|repository_owner_id|immutable)",
    re.IGNORECASE,
)
_STRICT_BRANCH_IF_RE = re.compile(
    r"(refs/heads/(main|master|prod|production)|github\.ref\s*==)",
    re.IGNORECASE,
)


@dataclass(frozen=True, slots=True)
class TechnicalFindingCandidate:
    """Structured security finding emitted before persistence."""

    rule_id: str
    finding_type: FindingType
    severity: FindingSeverity
    remediation_summary: str
    file_path: str | None = None
    job_name: str | None = None
    step_name: str | None = None
    raw_excerpt: str = ""


def _extract_triggers(workflow: dict[Any, Any]) -> Any:
    """Handle PyYAML's YAML 1.1 parsing of unquoted `on:` as boolean True."""
    if "on" in workflow:
        return workflow["on"]
    if True in workflow:
        return workflow[True]
    return None


def _has_pull_request_target(triggers: Any) -> bool:
    """Return True if workflow triggers on pull_request_target."""
    if isinstance(triggers, str):
        return triggers.strip() == "pull_request_target"
    if isinstance(triggers, list):
        return any(str(item).strip() == "pull_request_target" for item in triggers)
    if isinstance(triggers, dict):
        return "pull_request_target" in triggers
    return False


def _workflow_has_iac_scanner(jobs: dict[Any, Any]) -> bool:
    """Return True if Checkov or Trivy appears in any job or step."""
    for job in jobs.values():
        if not isinstance(job, dict):
            continue
        job_uses = job.get("uses")
        if isinstance(job_uses, str) and _IAC_SCANNER_RE.search(job_uses):
            return True
        steps = job.get("steps")
        if not isinstance(steps, list):
            continue
        for step in steps:
            if not isinstance(step, dict):
                continue
            for field in ("uses", "run", "name"):
                val = step.get(field)
                if isinstance(val, str) and _IAC_SCANNER_RE.search(val):
                    return True
    return False


def _is_write_all_permissions(permissions: Any) -> bool:
    """Return True if permissions block is the string 'write-all'."""
    return isinstance(permissions, str) and permissions.strip().lower() == "write-all"


def _grants_id_token_write(job_perms: Any, top_perms: Any) -> bool:
    """Return True when effective job permissions grant `id-token: write`."""
    effective = job_perms if job_perms is not None else top_perms
    if _is_write_all_permissions(effective):
        return True
    if isinstance(effective, dict):
        val = effective.get("id-token")
        return isinstance(val, str) and val.strip().lower() == "write"
    return False


def _has_strict_oidc_guard(
    job: dict[Any, Any],
    step: dict[Any, Any],
    raw_yaml: str,
) -> bool:
    """Return True if job/step enforces July 2026 immutable claims or branch/env guards."""
    env_val = job.get("environment")
    if isinstance(env_val, str) and env_val.strip():
        return True
    if isinstance(env_val, dict) and str(env_val.get("name", "")).strip():
        return True

    job_if = job.get("if")
    if isinstance(job_if, str) and _STRICT_BRANCH_IF_RE.search(job_if):
        return True

    step_with = step.get("with")
    if isinstance(step_with, dict):
        for val in step_with.values():
            if isinstance(val, str) and _IMMUTABLE_SUB_CLAIM_RE.search(val):
                return True

    if _IMMUTABLE_SUB_CLAIM_RE.search(raw_yaml):
        return True

    return False


def _is_pinned_uses_reference(uses_ref: str) -> bool:
    """Validate that external `uses:` target is pinned to a 40-char lowercase hex SHA."""
    ref = uses_ref.strip()
    if ref.startswith("./") or ref.startswith("docker://"):
        return True
    if "@" not in ref:
        return False
    _, version = ref.rsplit("@", 1)
    return bool(_SHA40_LOWER_RE.match(version.strip()))


def analyze_workflow_yaml(
    yaml_content: str,
    file_path: str | None = None,
) -> list[TechnicalFindingCandidate]:
    """Inspect a GitHub Actions workflow YAML string and return deterministic findings."""
    if not yaml_content or not yaml_content.strip():
        return []

    try:
        parsed = yaml.safe_load(yaml_content)
    except yaml.YAMLError:
        return []

    if not isinstance(parsed, dict):
        return []

    findings: list[TechnicalFindingCandidate] = []
    top_permissions = parsed.get("permissions")
    if _is_write_all_permissions(top_permissions):
        findings.append(
            TechnicalFindingCandidate(
                rule_id="WRITE_ALL_PERMS",
                finding_type=FindingType.PERMISSIONS_WRITE_ALL,
                severity=FindingSeverity.HIGH,
                file_path=file_path,
                remediation_summary=(
                    "Replace top-level `permissions: write-all` with `permissions: {}` "
                    "and grant minimal job-level permissions."
                ),
                raw_excerpt="permissions: write-all",
            )
        )

    jobs = parsed.get("jobs")
    if not isinstance(jobs, dict):
        return findings

    has_pr_target = _has_pull_request_target(_extract_triggers(parsed))
    has_iac_scanner = _workflow_has_iac_scanner(jobs)

    for raw_job_name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        job_name = str(raw_job_name)
        job_permissions = job.get("permissions")

        if _is_write_all_permissions(job_permissions):
            findings.append(
                TechnicalFindingCandidate(
                    rule_id="WRITE_ALL_PERMS",
                    finding_type=FindingType.PERMISSIONS_WRITE_ALL,
                    severity=FindingSeverity.HIGH,
                    file_path=file_path,
                    job_name=job_name,
                    remediation_summary=(
                        f"Replace job `{job_name}` `permissions: write-all` with least-privilege "
                        "read/id-token scopes."
                    ),
                    raw_excerpt=f"jobs.{job_name}.permissions: write-all",
                )
            )

        job_uses = job.get("uses")
        if isinstance(job_uses, str) and not _is_pinned_uses_reference(job_uses):
            findings.append(
                TechnicalFindingCandidate(
                    rule_id="UNPINNED_ACTION",
                    finding_type=FindingType.UNPINNED_ACTION,
                    severity=FindingSeverity.HIGH,
                    file_path=file_path,
                    job_name=job_name,
                    remediation_summary=(
                        f"Pin reusable workflow `{job_uses}` to a 40-character commit SHA."
                    ),
                    raw_excerpt=f"uses: {job_uses}",
                )
            )

        steps = job.get("steps")
        if not isinstance(steps, list):
            continue

        id_token_write = _grants_id_token_write(job_permissions, top_permissions)

        for idx, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            step_name = str(step.get("name") or f"step_{idx + 1}")
            uses = step.get("uses")
            step_with = step.get("with") if isinstance(step.get("with"), dict) else {}
            step_env = step.get("env") if isinstance(step.get("env"), dict) else {}
            run_cmd = step.get("run")

            if isinstance(uses, str):
                uses_clean = uses.strip()
                action_repo = uses_clean.split("@", 1)[0].lower()

                if not _is_pinned_uses_reference(uses_clean):
                    findings.append(
                        TechnicalFindingCandidate(
                            rule_id="UNPINNED_ACTION",
                            finding_type=FindingType.UNPINNED_ACTION,
                            severity=FindingSeverity.HIGH,
                            file_path=file_path,
                            job_name=job_name,
                            step_name=step_name,
                            remediation_summary=(
                                f"Pin `{uses_clean}` to an immutable 40-character lowercase "
                                "hex commit SHA."
                            ),
                            raw_excerpt=f"uses: {uses_clean}",
                        )
                    )

                if action_repo == "aws-actions/configure-aws-credentials":
                    has_static_with = any(
                        key in step_with and step_with[key]
                        for key in ("aws-access-key-id", "aws-secret-access-key")
                    )
                    has_static_env = any(
                        key in step_env and step_env[key]
                        for key in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY")
                    )
                    if has_static_with or has_static_env:
                        findings.append(
                            TechnicalFindingCandidate(
                                rule_id="STATIC_AWS_KEY",
                                finding_type=FindingType.STATIC_AWS_CREDENTIALS,
                                severity=FindingSeverity.CRITICAL,
                                file_path=file_path,
                                job_name=job_name,
                                step_name=step_name,
                                remediation_summary=(
                                    "Eliminate static AWS access keys and migrate to AWS OIDC "
                                    "federation (`role-to-assume`) with `id-token: write`."
                                ),
                                raw_excerpt=f"uses: {uses_clean} (static AWS key config)",
                            )
                        )
                    elif (
                        id_token_write
                        and step_with.get("role-to-assume")
                        and not _has_strict_oidc_guard(job, step, yaml_content)
                    ):
                        findings.append(
                            TechnicalFindingCandidate(
                                rule_id="OIDC_LEGACY_SUB",
                                finding_type=FindingType.OIDC_MISCONFIGURATION,
                                severity=FindingSeverity.MEDIUM,
                                file_path=file_path,
                                job_name=job_name,
                                step_name=step_name,
                                remediation_summary=(
                                    "Enforce GitHub July 2026 immutable `repo_id`/`org_id` OIDC "
                                    "subject claims and bind deployments to protected environments "
                                    "or branches."
                                ),
                                raw_excerpt=f"role-to-assume: {step_with.get('role-to-assume')}",
                            )
                        )

                if has_pr_target and action_repo == "actions/checkout":
                    ref_val = step_with.get("ref")
                    if isinstance(ref_val, str) and _UNTRUSTED_PR_REF_RE.search(ref_val):
                        findings.append(
                            TechnicalFindingCandidate(
                                rule_id="PR_TARGET_RISK",
                                finding_type=FindingType.PULL_REQUEST_TARGET_EXPOSURE,
                                severity=FindingSeverity.CRITICAL,
                                file_path=file_path,
                                job_name=job_name,
                                step_name=step_name,
                                remediation_summary=(
                                    "Avoid checking out untrusted PR head code inside a "
                                    "`pull_request_target` workflow; switch to `pull_request` "
                                    "or isolate untrusted builds."
                                ),
                                raw_excerpt=f"pull_request_target checkout ref: {ref_val}",
                            )
                        )

            if isinstance(run_cmd, str):
                if has_pr_target and _UNTRUSTED_PR_REF_RE.search(run_cmd):
                    findings.append(
                        TechnicalFindingCandidate(
                            rule_id="PR_TARGET_RISK",
                            finding_type=FindingType.PULL_REQUEST_TARGET_EXPOSURE,
                            severity=FindingSeverity.CRITICAL,
                            file_path=file_path,
                            job_name=job_name,
                            step_name=step_name,
                            remediation_summary=(
                                "Remove untrusted `pull_request.head` / `head_ref` execution "
                                "from privileged `pull_request_target` run steps."
                            ),
                            raw_excerpt=run_cmd.strip().splitlines()[0],
                        )
                    )

                if not has_iac_scanner and _TERRAFORM_CMD_RE.search(run_cmd):
                    findings.append(
                        TechnicalFindingCandidate(
                            rule_id="MISSING_SCANNER",
                            finding_type=FindingType.MISSING_IAC_SCANNER,
                            severity=FindingSeverity.MEDIUM,
                            file_path=file_path,
                            job_name=job_name,
                            step_name=step_name,
                            remediation_summary=(
                                "Add Checkov or Trivy static IaC scanning before running "
                                "`terraform plan` / `terraform apply`."
                            ),
                            raw_excerpt=run_cmd.strip().splitlines()[0],
                        )
                    )

    return findings
