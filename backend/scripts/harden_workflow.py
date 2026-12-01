"""Local CLI for hardening GitHub Actions workflows (<5 min public OSS Halo PRs)."""

from __future__ import annotations

import argparse
import difflib
import json
import os
import re
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

import httpx
import yaml

_SHA40_LOWER_RE = re.compile(r"^[0-9a-f]{40}$")
_USES_LINE_RE = re.compile(
    r"^(\s*(?:-\s*)?uses\s*:\s*)([\"']?)([^\s\"'#]+)([\"']?)(\s*(?:#.*)?)$"
)
_TOP_PERMS_RE = re.compile(r"^permissions\s*:\s*(.*)$")
_AWS_KEY_RE = re.compile(
    r"(?:AWS_ACCESS_KEY_ID|AWS_SECRET_ACCESS_KEY|aws-access-key-id|aws-secret-access-key)",
    re.IGNORECASE,
)
_RUN_KEY_RE = re.compile(r"^(\s*(?:-\s*)?)run\s*:\s*(.*)$")
_UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*((?:github\.event\.(?:issue|pull_request|comment|review|discussion|"
    r"head_commit|commits|workflow_run|pages)|github\.head_ref)[^}]*)\s*\}\}",
    re.IGNORECASE,
)
_PR_HEAD_CHECKOUT_RE = re.compile(
    r"(?:github\.event\.pull_request\.head|refs/pull/|head\.sha|head\.ref)",
    re.IGNORECASE,
)

# Built-in verified 40-char commit SHAs for common GitHub Actions.
KNOWN_ACTION_SHAS: dict[str, str] = {
    "actions/checkout@v4": "b4ffde65f46336ab88eb53be808477a3936bae11",
    "actions/checkout@v4.1.7": "b4ffde65f46336ab88eb53be808477a3936bae11",
    "actions/checkout@v3": "f43a0e5ff2bd294095638e5828693b396e2c2eb9",
    "actions/setup-node@v4": "60edb5dd545a775178f52524783378180af0d1f8",
    "actions/setup-python@v5": "39cd14951b08e74b54015e9e001cdefcaf8f8dec",
    "aws-actions/configure-aws-credentials@v4": "e3dd6a429d7300a6a4c196c26e071d42e0343502",
    "aws-actions/configure-aws-credentials@v4.0.2": "e3dd6a429d7300a6a4c196c26e071d42e0343502",
    "bridgecrewio/checkov-action@v12": "2619645238f3c425f45184550681f3802835a123",
    "bridgecrewio/checkov-action@master": "2619645238f3c425f45184550681f3802835a123",
    "aquasecurity/trivy-action@master": "b6643a29fecd7f34b3597bc6acb0a98b03d33ff8",
    "docker/setup-buildx-action@v3": "c47758b77c9736f4b2ef4073d4d51994fabfe349",
    "docker/login-action@v3": "9780b0c442fbb1117ed29e0efdff1e18412f7567",
    "hashicorp/setup-terraform@v3": "b9cd54a3c349d3f38e188169e5128488c9b48e20",
}


@dataclass(slots=True)
class HardeningReport:
    """Summary of transformations and deterministic security audit findings."""

    pinned_actions: list[dict[str, str]] = field(default_factory=list)
    already_pinned_actions: list[str] = field(default_factory=list)
    unresolved_actions: list[str] = field(default_factory=list)
    permissions_updated: bool = False
    permissions_mode: str = "contents: read"
    static_aws_findings: list[dict[str, Any]] = field(default_factory=list)
    script_injection_findings: list[dict[str, Any]] = field(default_factory=list)
    pr_target_findings: list[dict[str, Any]] = field(default_factory=list)
    oidc_migration_snippet: str | None = None


def load_github_token(explicit: str | None = None) -> str | None:
    """Load GITHUB_TOKEN from explicit arg, environment, or `backend/.env`."""
    if explicit and explicit.strip():
        return explicit.strip()
    if env_token := os.environ.get("GITHUB_TOKEN", "").strip():
        return env_token

    env_file = Path(__file__).resolve().parents[1] / ".env"
    if env_file.exists() and env_file.is_file():
        for raw_line in env_file.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            if key.strip() == "GITHUB_TOKEN":
                cleaned = value.strip().strip('"').strip("'")
                if cleaned:
                    return cleaned
    return None


def _build_oidc_migration_snippet(aws_region: str = "us-east-1") -> str:
    """Return drop-in AWS OIDC step and minimal IAM trust policy notes."""
    pin_sha = KNOWN_ACTION_SHAS["aws-actions/configure-aws-credentials@v4"]
    return (
        "```yaml\n"
        "permissions:\n"
        "  id-token: write\n"
        "  contents: read\n\n"
        "steps:\n"
        "  - name: Configure AWS credentials via OIDC\n"
        f"    uses: aws-actions/configure-aws-credentials@{pin_sha} # v4\n"
        "    with:\n"
        "      role-to-assume: arn:aws:iam::<AWS_ACCOUNT_ID>:role/github-actions-oidc-role\n"
        f"      aws-region: {aws_region}\n"
        "```\n\n"
        "Minimal IAM Trust Policy (`sts:AssumeRoleWithWebIdentity`):\n"
        "```json\n"
        "{\n"
        '  "Version": "2012-10-17",\n'
        '  "Statement": [{\n'
        '    "Effect": "Allow",\n'
        '    "Principal": { "Federated": "arn:aws:iam::<AWS_ACCOUNT_ID>:oidc-provider/'
        'token.actions.githubusercontent.com" },\n'
        '    "Action": "sts:AssumeRoleWithWebIdentity",\n'
        '    "Condition": {\n'
        '      "StringEquals": { "token.actions.githubusercontent.com:aud": '
        '"sts.amazonaws.com" },\n'
        '      "StringLike": { "token.actions.githubusercontent.com:sub": '
        '"repo:<ORG>/<REPO>:ref:refs/heads/main" }\n'
        "    }\n"
        "  }]\n"
        "}\n"
        "```"
    )


def _resolve_sha_via_github(
    action_repo: str,
    ref: str,
    *,
    token: str | None = None,
    transport: httpx.BaseTransport | None = None,
) -> str | None:
    """Resolve an action tag/branch to a 40-char commit SHA using GitHub REST API."""
    owner_repo = "/".join(action_repo.split("/")[:2])
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "ProjectBrahmastra-Hardener/0.2",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"

    with httpx.Client(transport=transport, timeout=10.0, headers=headers) as client:
        for endpoint in (
            f"https://api.github.com/repos/{owner_repo}/git/ref/tags/{ref}",
            f"https://api.github.com/repos/{owner_repo}/git/ref/heads/{ref}",
            f"https://api.github.com/repos/{owner_repo}/commits/{ref}",
        ):
            try:
                resp = client.get(endpoint)
            except httpx.HTTPError:
                continue
            if resp.status_code != 200:
                continue
            try:
                data = resp.json()
            except ValueError:
                continue
            if isinstance(data, list):
                exact = next(
                    (
                        item
                        for item in data
                        if isinstance(item, dict)
                        and item.get("ref") in {f"refs/tags/{ref}", f"refs/heads/{ref}"}
                    ),
                    None,
                )
                data = exact
            if not isinstance(data, dict):
                continue
            sha = data.get("sha") or (data.get("object") or {}).get("sha")
            obj_type = (data.get("object") or {}).get("type")
            if obj_type == "tag" and isinstance(sha, str):
                # Dereference annotated tag to underlying commit SHA.
                try:
                    tag_resp = client.get(
                        f"https://api.github.com/repos/{owner_repo}/git/tags/{sha}"
                    )
                    if tag_resp.status_code == 200:
                        tag_data = tag_resp.json()
                        target_sha = (tag_data.get("object") or {}).get("sha")
                        if isinstance(target_sha, str) and _SHA40_LOWER_RE.match(target_sha):
                            return target_sha
                except httpx.HTTPError:
                    pass
            if isinstance(sha, str) and _SHA40_LOWER_RE.match(sha):
                return sha
    return None


def _resolve_action_sha(
    uses_ref: str,
    *,
    resolve_live: bool = False,
    token: str | None = None,
    transport: httpx.BaseTransport | None = None,
    sha_cache: dict[str, str | None] | None = None,
) -> tuple[str | None, str | None, bool]:
    """Resolve `uses_ref` -> `(sha40, original_ref, already_pinned)`."""
    ref = uses_ref.strip()
    if ref.startswith(("./", "docker://")) or "@" not in ref:
        return None, None, False
    action_repo, version = ref.rsplit("@", 1)
    version_clean = version.strip()
    if _SHA40_LOWER_RE.match(version_clean):
        return None, None, True

    owner_repo = "/".join(action_repo.split("/")[:2]).lower()
    cache_key = f"{owner_repo}@{version_clean}"

    for lookup_key in (f"{action_repo.lower()}@{version_clean}", cache_key):
        if lookup_key in KNOWN_ACTION_SHAS:
            sha = KNOWN_ACTION_SHAS[lookup_key]
            if sha_cache is not None:
                sha_cache[cache_key] = sha
            return sha, version_clean, False

    if sha_cache is not None and cache_key in sha_cache:
        return sha_cache[cache_key], version_clean, False

    if resolve_live:
        sha = _resolve_sha_via_github(
            action_repo, version_clean, token=token, transport=transport
        )
        if sha_cache is not None:
            sha_cache[cache_key] = sha
        if sha is not None:
            return sha, version_clean, False
    return None, version_clean, False


def _restrict_top_level_permissions(
    lines: list[str],
    *,
    permissions_mode: str,
) -> tuple[list[str], bool]:
    """Tighten top-level/write-all permissions while preserving granular job permissions."""
    replacement_lines = (
        ["permissions: read-all"]
        if permissions_mode == "read-all"
        else ["permissions:", "  contents: read"]
    )

    out: list[str] = []
    idx = 0
    found_top_perms = False
    updated = False

    while idx < len(lines):
        line = lines[idx]
        match = _TOP_PERMS_RE.match(line)
        if match:
            found_top_perms = True
            inline_val = match.group(1).strip().lower()
            sub_idx = idx + 1
            existing_sublines: list[str] = []
            last_nonblank_idx = idx
            while sub_idx < len(lines) and (
                lines[sub_idx].startswith((" ", "\t")) or not lines[sub_idx].strip()
            ):
                if lines[sub_idx].strip():
                    last_nonblank_idx = sub_idx
                    if not lines[sub_idx].strip().startswith("#"):
                        existing_sublines.append(lines[sub_idx].strip().lower())
                sub_idx += 1

            # Stop after the last indented permissions line to preserve trailing blank lines.
            block_end = last_nonblank_idx + 1
            already_restricted = (
                (permissions_mode == "read-all" and inline_val == "read-all")
                or (
                    permissions_mode == "contents: read"
                    and existing_sublines == ["contents: read"]
                    and not inline_val
                )
            )
            if already_restricted:
                out.extend(lines[idx:block_end])
            else:
                out.extend(replacement_lines)
                updated = True
            idx = block_end
            continue

        # Tighten explicit `write-all` at job level, while preserving explicit `id-token: write`.
        if re.match(r"^\s+permissions\s*:\s*write-all\s*(?:#.*)?$", line, re.IGNORECASE):
            indent = line[: len(line) - len(line.lstrip())]
            if permissions_mode == "read-all":
                out.append(f"{indent}permissions: read-all")
            else:
                out.append(f"{indent}permissions:")
                out.append(f"{indent}  contents: read")
            updated = True
            idx += 1
            continue

        out.append(line)
        idx += 1

    if not found_top_perms:
        insert_at = 0
        for i, line in enumerate(out):
            if re.match(r"^(?:name|on|true)\s*:", line):
                insert_at = i + 1
                if re.match(r"^(?:on|true)\s*:", line):
                    j = i + 1
                    last_on_nonblank = i
                    while j < len(out) and (out[j].startswith((" ", "\t")) or not out[j].strip()):
                        if out[j].strip():
                            last_on_nonblank = j
                        j += 1
                    insert_at = last_on_nonblank + 1
                    break
        leading_blank = [""] if insert_at > 0 and out[insert_at - 1].strip() else []
        trailing_blank = [""] if insert_at < len(out) and out[insert_at].strip() else []
        new_out = [
            *out[:insert_at],
            *leading_blank,
            *replacement_lines,
            *trailing_blank,
            *out[insert_at:],
        ]
        return new_out, True

    return out, updated


def _env_var_suggestion(expr: str) -> str:
    tail = expr.strip().split(".")[-1]
    clean = re.sub(r"[^a-zA-Z0-9]+", "_", tail).strip("_").upper() or "EVENT_VALUE"
    return f"GH_{clean}"


def harden_workflow_yaml(
    yaml_text: str,
    *,
    permissions_mode: str = "contents: read",
    resolve_live: bool = False,
    annotate_aws: bool = True,
    token: str | None = None,
    transport: httpx.BaseTransport | None = None,
    sha_cache: dict[str, str | None] | None = None,
) -> tuple[str, HardeningReport]:
    """Harden a GitHub Actions workflow YAML string and return `(hardened_yaml, report)`."""
    parsed = yaml.safe_load(yaml_text)
    if not isinstance(parsed, dict):
        raise ValueError("Workflow file must parse to a YAML mapping.")

    if permissions_mode not in {"contents: read", "read-all"}:
        raise ValueError("permissions_mode must be 'contents: read' or 'read-all'.")

    local_cache: dict[str, str | None] = sha_cache if sha_cache is not None else {}
    report = HardeningReport(permissions_mode=permissions_mode)
    lines = yaml_text.splitlines()

    lines, perms_updated = _restrict_top_level_permissions(
        lines, permissions_mode=permissions_mode
    )
    report.permissions_updated = perms_updated

    has_pr_target = bool(
        re.search(r"^\s*pull_request_target\s*:", yaml_text, re.MULTILINE)
        or (
            isinstance(parsed.get("on", parsed.get(True)), dict)
            and "pull_request_target" in (parsed.get("on") or parsed.get(True) or {})
        )
        or (
            isinstance(parsed.get("on", parsed.get(True)), list)
            and "pull_request_target" in (parsed.get("on") or parsed.get(True) or [])
        )
    )

    hardened_lines: list[str] = []
    in_run_block = False
    run_block_indent = 0
    aws_region = "us-east-1"
    aws_todo_emitted_indent: int | None = None

    for line_no, line in enumerate(lines, start=1):
        stripped = line.strip()
        indent_len = len(line) - len(line.lstrip())

        if in_run_block and stripped and indent_len <= run_block_indent:
            in_run_block = False
        if aws_todo_emitted_indent is not None and stripped and (
            re.match(r"^\s*-\s+", line) or indent_len < aws_todo_emitted_indent
        ):
            aws_todo_emitted_indent = None

        region_match = re.search(r"aws-region\s*:\s*([a-z0-9-]+)", line, re.IGNORECASE)
        if region_match:
            aws_region = region_match.group(1)

        uses_match = _USES_LINE_RE.match(line)
        if uses_match:
            prefix, q1, uses_ref, q2, suffix = uses_match.groups()
            sha, orig_ref, already_pinned = _resolve_action_sha(
                uses_ref,
                resolve_live=resolve_live,
                token=token,
                transport=transport,
                sha_cache=local_cache,
            )
            if already_pinned:
                report.already_pinned_actions.append(uses_ref)
            elif sha is not None and orig_ref is not None:
                action_repo = uses_ref.rsplit("@", 1)[0]
                pinned_ref = f"{action_repo}@{sha}"
                existing_comment = suffix.strip()
                if not existing_comment:
                    comment = f"# {orig_ref}"
                elif orig_ref in existing_comment:
                    comment = existing_comment
                else:
                    comment = f"# {orig_ref} {existing_comment}"
                hardened_lines.append(f"{prefix}{q1}{pinned_ref}{q2} {comment}".rstrip())
                report.pinned_actions.append(
                    {"from": uses_ref, "to": pinned_ref, "original_ref": orig_ref}
                )
                continue
            elif orig_ref is not None:
                report.unresolved_actions.append(uses_ref)
                if annotate_aws and "TODO: pin" not in suffix:
                    hardened_lines.append(
                        f"{line}  # TODO: pin {uses_ref} to 40-char commit SHA"
                    )
                    continue

        if _AWS_KEY_RE.search(line):
            report.static_aws_findings.append(
                {
                    "line": line_no,
                    "content": stripped,
                    "remediation": (
                        "Replace static AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY with "
                        "GitHub OIDC (`permissions: id-token: write` + `role-to-assume`)."
                    ),
                }
            )
            if (
                annotate_aws
                and "OIDC" not in line
                and aws_todo_emitted_indent != indent_len
            ):
                indent = line[:indent_len]
                hardened_lines.append(
                    f"{indent}# SECURITY_TODO: Replace static AWS keys with OIDC "
                    "(`id-token: write` + `role-to-assume`)"
                )
                aws_todo_emitted_indent = indent_len

        if has_pr_target and _PR_HEAD_CHECKOUT_RE.search(line):
            report.pr_target_findings.append(
                {
                    "line": line_no,
                    "content": stripped,
                    "remediation": (
                        "Avoid checking out PR head refs inside `pull_request_target`; "
                        "split untrusted build into `pull_request` + `workflow_run`."
                    ),
                }
            )
            if annotate_aws and "pull_request_target" not in line:
                indent = line[:indent_len]
                hardened_lines.append(
                    f"{indent}# SECURITY_TODO: pull_request_target + PR head checkout "
                    "exposes repo secrets/GITHUB_TOKEN to untrusted PR code"
                )

        run_match = _RUN_KEY_RE.match(line)
        check_injection = False
        if run_match:
            run_val = run_match.group(2).strip()
            if run_val.startswith(("|", ">")):
                in_run_block = True
                run_block_indent = indent_len
            else:
                check_injection = True
        elif in_run_block:
            check_injection = True

        if check_injection:
            for expr_match in _UNTRUSTED_EXPR_RE.finditer(line):
                expr = expr_match.group(1).strip()
                env_var = _env_var_suggestion(expr)
                report.script_injection_findings.append(
                    {
                        "line": line_no,
                        "expression": f"${{{{ {expr} }}}}",
                        "recommended_env_var": env_var,
                        "remediation": (
                            f"Bind `${{{{ {expr} }}}}` to `env: {env_var}` and reference "
                            f'`"${env_var}"` instead of interpolating directly in `run:`.'
                        ),
                    }
                )
                if annotate_aws and "SECURITY_TODO:" not in line:
                    indent = line[:indent_len]
                    hardened_lines.append(
                        f"{indent}# SECURITY_TODO: Script injection risk via "
                        f"${{{{ {expr} }}}} -> bind via `env: {env_var}` first"
                    )

        hardened_lines.append(line)

    if report.static_aws_findings:
        report.oidc_migration_snippet = _build_oidc_migration_snippet(aws_region=aws_region)

    result_text = "\n".join(hardened_lines) + ("\n" if yaml_text.endswith("\n") else "")
    revalidated = yaml.safe_load(result_text)
    if not isinstance(revalidated, dict):
        raise ValueError("Hardened workflow did not validate as a YAML mapping.")
    return result_text, report


def render_pr_summary_markdown(
    workflow_name: str,
    report: HardeningReport,
) -> str:
    """Render a ready-to-paste GitHub Pull Request description summarizing hardening fixes."""
    perm_summary = (
        f"Updated permissions to `{report.permissions_mode}`"
        if report.permissions_updated
        else f"Already restricted (`{report.permissions_mode}`)"
    )
    pinned_suffix = (
        f" ({len(report.already_pinned_actions)} already pinned)."
        if report.already_pinned_actions
        else "."
    )
    lines: list[str] = [
        f"## Security Hardening: `{workflow_name}`",
        "",
        "### Summary of Fixes",
        f"- **Least-Privilege `GITHUB_TOKEN`:** {perm_summary}.",
        (
            f"- **Immutable Commit SHA Pinning:** Pinned **{len(report.pinned_actions)}** "
            f"action(s) to full 40-char commit SHAs{pinned_suffix}"
        ),
    ]
    if report.static_aws_findings:
        lines.append(
            f"- **Static AWS Credential Audit:** Flagged **{len(report.static_aws_findings)}** "
            "static key reference(s) for zero-secret AWS OIDC migration."
        )
    if report.script_injection_findings:
        lines.append(
            f"- **Script Injection Audit:** Flagged **{len(report.script_injection_findings)}** "
            "untrusted `${{ github.event.* }}` interpolation(s) inside `run:` blocks."
        )
    if report.pr_target_findings:
        lines.append(
            f"- **`pull_request_target` Audit:** Flagged **{len(report.pr_target_findings)}** "
            "PR head checkout reference(s) under `pull_request_target`."
        )

    lines.extend(["", "### SHA Pinning Table", "| Action | Original Ref | Pinned Commit SHA |"])
    lines.append("| --- | --- | --- |")
    if report.pinned_actions:
        for item in report.pinned_actions:
            action_repo = item["from"].rsplit("@", 1)[0]
            sha = item["to"].rsplit("@", 1)[-1]
            lines.append(f"| `{action_repo}` | `{item['original_ref']}` | `{sha}` |")
    else:
        lines.append("| _(none)_ | - | - |")

    if report.unresolved_actions:
        lines.extend(["", "### Unresolved Actions (Pin Manually)"])
        for act in report.unresolved_actions:
            lines.append(f"- `{act}`")

    if report.oidc_migration_snippet:
        lines.extend(["", "### AWS OIDC Drop-In Migration Snippet", report.oidc_migration_snippet])

    if report.script_injection_findings or report.pr_target_findings:
        lines.extend(["", "### Security Audit Warnings"])
        for finding in report.script_injection_findings:
            lines.append(
                f"- **Line {finding['line']} (Script Injection):** `{finding['expression']}` — "
                f"{finding['remediation']}"
            )
        for finding in report.pr_target_findings:
            lines.append(
                f"- **Line {finding['line']} (`pull_request_target`):** `{finding['content']}` — "
                f"{finding['remediation']}"
            )

    lines.extend(
        [
            "",
            "### Verification Checklist",
            (
                "- [ ] Confirmed hardened workflow YAML passes syntax validation "
                "and CI triggers cleanly."
            ),
            "- [ ] Verified pinned 40-char SHAs match expected release tags.",
            (
                "- [ ] Verified `persist-credentials: false` on `actions/checkout` "
                "steps where git push is not required."
            ),
            "- [ ] Confirmed any required job-level scopes (e.g. `id-token: write`) remain intact.",
        ]
    )
    if report.static_aws_findings:
        lines.append(
            "- [ ] Applied AWS IAM OIDC trust policy and removed legacy "
            "`AWS_ACCESS_KEY_ID` secrets."
        )
    if report.script_injection_findings:
        lines.append("- [ ] Moved untrusted `github.event.*` values into explicit `env:` bindings.")

    return "\n".join(lines) + "\n"


def _default_hardened_path(workflow_path: Path) -> Path:
    suffix = workflow_path.suffix or ".yml"
    return workflow_path.with_name(f"{workflow_path.stem}.hardened{suffix}")


def _default_pr_summary_path(workflow_path: Path) -> Path:
    return workflow_path.with_name(f"{workflow_path.stem}.pr-summary.md")


def _process_workflow_file(
    workflow_path: Path,
    *,
    args: argparse.Namespace,
    token: str | None,
    sha_cache: dict[str, str | None],
) -> tuple[Path, Path, str, str, HardeningReport]:
    raw_yaml = workflow_path.read_text(encoding="utf-8")
    hardened_yaml, report = harden_workflow_yaml(
        raw_yaml,
        permissions_mode=args.permissions,
        resolve_live=not args.offline,
        annotate_aws=not args.no_annotate,
        token=token,
        sha_cache=sha_cache,
    )
    pr_md = render_pr_summary_markdown(workflow_path.name, report)

    in_place = bool(args.in_place or args.write)
    target_yaml_path = (
        workflow_path
        if in_place
        else (args.output if args.output is not None else _default_hardened_path(workflow_path))
    )
    target_pr_path = _default_pr_summary_path(workflow_path)

    if args.stdout:
        print(hardened_yaml, end="")
    else:
        target_yaml_path.write_text(hardened_yaml, encoding="utf-8")
        target_pr_path.write_text(pr_md, encoding="utf-8")

    return target_yaml_path, target_pr_path, raw_yaml, hardened_yaml, report


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=(
            "Harden GitHub Actions workflows: pin actions to 40-char SHAs, "
            "tighten permissions, audit script-injection/pull_request_target, "
            "and emit OIDC + PR summary markdown."
        )
    )
    parser.add_argument(
        "workflow_path",
        nargs="?",
        type=Path,
        default=None,
        help="Path to a GitHub Actions .yml/.yaml file",
    )
    parser.add_argument(
        "--dir",
        type=Path,
        default=None,
        help="Batch harden all .yml/.yaml workflow files in a directory (e.g. .github/workflows)",
    )
    parser.add_argument(
        "--in-place",
        action="store_true",
        help="Overwrite the source workflow file(s) in-place with hardened YAML",
    )
    parser.add_argument(
        "-w",
        "--write",
        action="store_true",
        help="Alias for --in-place",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Write hardened YAML to a target file path (single-file mode)",
    )
    parser.add_argument(
        "--stdout",
        action="store_true",
        help="Print hardened YAML to stdout instead of writing .hardened.yml / .pr-summary.md",
    )
    parser.add_argument(
        "--permissions",
        choices=("contents: read", "read-all"),
        default="contents: read",
        help="Least-privilege top-level permissions target (default: contents: read)",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Disable live GitHub REST API SHA resolution (use built-in KNOWN_ACTION_SHAS only)",
    )
    parser.add_argument(
        "--resolve-live",
        action="store_true",
        help="Deprecated compatibility flag (live SHA resolution is enabled by default)",
    )
    parser.add_argument(
        "--no-annotate",
        action="store_true",
        help="Do not insert inline SECURITY_TODO comments",
    )
    parser.add_argument(
        "--diff",
        action="store_true",
        help="Print unified diff to stderr",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print structured JSON summary report to stderr",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for workflow hardening."""
    args = _parse_args(argv)
    if args.dir is None and args.workflow_path is None:
        print("Error: provide a workflow_path or --dir <workflows_dir>.", file=sys.stderr)
        return 2

    targets: list[Path] = []
    if args.dir is not None:
        if not args.dir.exists() or not args.dir.is_dir():
            print(f"Error: directory not found: {args.dir}", file=sys.stderr)
            return 2
        for candidate in sorted(args.dir.iterdir()):
            if (
                candidate.is_file()
                and candidate.suffix.lower() in {".yml", ".yaml"}
                and ".hardened." not in candidate.name
            ):
                targets.append(candidate)
        if not targets:
            print(f"Error: no workflow YAML files found in {args.dir}", file=sys.stderr)
            return 2
    elif args.workflow_path is not None:
        if not args.workflow_path.exists():
            print(f"Error: file not found: {args.workflow_path}", file=sys.stderr)
            return 2
        targets.append(args.workflow_path)

    token = load_github_token()
    sha_cache: dict[str, str | None] = {}
    json_reports: list[dict[str, Any]] = []

    for wf_path in targets:
        target_yaml_path, target_pr_path, raw_yaml, hardened_yaml, report = _process_workflow_file(
            wf_path,
            args=args,
            token=token,
            sha_cache=sha_cache,
        )
        if args.diff:
            diff_text = "".join(
                difflib.unified_diff(
                    raw_yaml.splitlines(keepends=True),
                    hardened_yaml.splitlines(keepends=True),
                    fromfile=str(wf_path),
                    tofile=str(target_yaml_path),
                )
            )
            if diff_text:
                print(diff_text, file=sys.stderr)

        if args.json:
            json_reports.append(
                {
                    "workflow": str(wf_path),
                    "hardened_path": str(target_yaml_path),
                    "pr_summary_path": str(target_pr_path),
                    **asdict(report),
                }
            )
        else:
            print(
                f"[harden_workflow] {wf_path.name}: pinned={len(report.pinned_actions)} "
                f"already_pinned={len(report.already_pinned_actions)} "
                f"unresolved={len(report.unresolved_actions)} "
                f"permissions_updated={report.permissions_updated} "
                f"aws_keys={len(report.static_aws_findings)} "
                f"script_inject={len(report.script_injection_findings)} "
                f"pr_target={len(report.pr_target_findings)}",
                file=sys.stderr,
            )
            if not args.stdout:
                print(
                    f"  wrote: {target_yaml_path} & {target_pr_path}",
                    file=sys.stderr,
                )

    if args.json:
        payload = json_reports[0] if len(json_reports) == 1 else json_reports
        print(json.dumps(payload, indent=2), file=sys.stderr)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
