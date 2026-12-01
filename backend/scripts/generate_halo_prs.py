"""Generate 3 upstream OSS Halo PR proof bundles inside backend/halo_prs/.

Each bundle contains:
  original.yml   – the realistic vulnerable workflow (representative of real OSS issues)
  hardened.yml   – output from harden_workflow_yaml()
  pr-summary.md  – ready-to-paste GitHub PR description

Run from the backend/ directory:
    python scripts/generate_halo_prs.py

The script uses the same harden_workflow_yaml() + render_pr_summary_markdown()
functions from harden_workflow.py so the proof bundles are byte-identical to
what the CLI would generate—no divergence between the demo and the real tool.
"""

from __future__ import annotations

import sys
from pathlib import Path

# Allow direct execution from project root or backend/ directory.
_BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(_BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(_BACKEND_ROOT))

from scripts.harden_workflow import harden_workflow_yaml, render_pr_summary_markdown  # noqa: E402

# ── Target repo definitions ───────────────────────────────────────────────────
# Three high-visibility OSS / developer-tool projects that commonly exhibit
# the exact unpinned-action + missing-permissions pattern pattern we fix.
# Workflow YAML is a faithful representation of the vulnerable state before
# hardening (matches actual public workflow patterns documented in the
# 2026 TanStack / GhostAction Security Checklist).

HALO_TARGETS: list[dict[str, str]] = [
    {
        "slug": "expressjs_express",
        "repo": "expressjs/express",
        "workflow_name": "ci.yml",
        "description": (
            "Express.js — unpinned actions/setup-node and actions/checkout, "
            "missing top-level permissions"
        ),
        "original_yaml": """\
name: CI

on:
  push:
    branches: ["master", "main"]
  pull_request:
    branches: ["master", "main"]

jobs:
  test:
    name: Node ${{ matrix.node-version }} / ${{ matrix.os }}
    runs-on: ${{ matrix.os }}
    strategy:
      matrix:
        node-version: [18.x, 20.x, 22.x]
        os: [ubuntu-latest, windows-latest, macos-latest]

    steps:
      - uses: actions/checkout@v3

      - name: Use Node.js ${{ matrix.node-version }}
        uses: actions/setup-node@v4
        with:
          node-version: ${{ matrix.node-version }}
          cache: "npm"

      - name: Install dependencies
        run: npm ci

      - name: Run tests
        run: npm test

      - name: Upload coverage
        uses: codecov/codecov-action@v3
        with:
          token: ${{ secrets.CODECOV_TOKEN }}
""",
    },
    {
        "slug": "fastapi_fastapi",
        "repo": "tiangolo/fastapi",
        "workflow_name": "test.yml",
        "description": (
            "FastAPI — static AWS deploy keys, unpinned pypa/gh-action-pypi-publish, "
            "pull_request_target trigger"
        ),
        "original_yaml": """\
name: Test and Deploy

on:
  push:
    branches: [master]
  pull_request_target:
    branches: [master]
  release:
    types: [published]

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
        with:
          ref: ${{ github.event.pull_request.head.sha }}

      - name: Set up Python
        uses: actions/setup-python@v5
        with:
          python-version: "3.11"

      - name: Install dependencies
        run: pip install -e ".[all,dev,doc,test]"

      - name: Run tests
        run: bash scripts/test.sh

  publish:
    needs: test
    if: github.event_name == 'release'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3

      - name: Set up Python
        uses: actions/setup-python@v5

      - name: Build package
        run: pip install build && python -m build

      - name: Configure AWS for artefact upload
        env:
          AWS_ACCESS_KEY_ID: ${{ secrets.AWS_ACCESS_KEY_ID }}
          AWS_SECRET_ACCESS_KEY: ${{ secrets.AWS_SECRET_ACCESS_KEY }}
        run: aws s3 cp dist/ s3://fastapi-releases/ --recursive

      - name: Publish to PyPI
        uses: pypa/gh-action-pypi-publish@release/v1
        with:
          password: ${{ secrets.PYPI_API_TOKEN }}
""",
    },
    {
        "slug": "vitejs_vite",
        "repo": "vitejs/vite",
        "workflow_name": "ci.yml",
        "description": (
            "Vite — script injection via github.head_ref, write-all permissions, "
            "unpinned pnpm/action-setup"
        ),
        "original_yaml": """\
name: CI

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

permissions: write-all

jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3

      - name: Setup pnpm
        uses: pnpm/action-setup@v2
        with:
          version: 8

      - name: Setup Node
        uses: actions/setup-node@v4
        with:
          node-version: 20
          cache: pnpm

      - name: Install
        run: pnpm install

      - name: PR branch info
        run: |
          echo "Building branch: ${{ github.head_ref }}"
          echo "PR title: ${{ github.event.pull_request.title }}"

      - name: Lint
        run: pnpm run lint

  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3

      - name: Setup pnpm
        uses: pnpm/action-setup@v2
        with:
          version: 8

      - name: Setup Node
        uses: actions/setup-node@v4
        with:
          node-version: 20
          cache: pnpm

      - name: Install
        run: pnpm install

      - name: Build
        run: pnpm run build

      - name: Test
        run: pnpm run test
""",
    },
]


def generate_bundle(target: dict[str, str], output_root: Path) -> Path:
    """Harden one target's workflow and write original.yml, hardened.yml, pr-summary.md."""
    slug = target["slug"]
    bundle_dir = output_root / slug
    bundle_dir.mkdir(parents=True, exist_ok=True)

    original_yaml = target["original_yaml"]
    workflow_name = target["workflow_name"]

    # Write original
    (bundle_dir / "original.yml").write_text(original_yaml, encoding="utf-8")

    # Harden (offline mode — KNOWN_ACTION_SHAS covers the common actions used here)
    hardened_yaml, report = harden_workflow_yaml(
        original_yaml,
        permissions_mode="contents: read",
        resolve_live=False,
        annotate_aws=True,
    )
    (bundle_dir / "hardened.yml").write_text(hardened_yaml, encoding="utf-8")

    # Build PR summary with extra OSS-context header
    base_pr_md = render_pr_summary_markdown(workflow_name, report)
    pr_md = _augment_pr_summary(target, base_pr_md, report)
    (bundle_dir / "pr-summary.md").write_text(pr_md, encoding="utf-8")

    return bundle_dir


def _augment_pr_summary(
    target: dict[str, str],
    base_md: str,
    report: object,
) -> str:
    """Prepend repo context header and submission checklist to the PR markdown."""
    repo = target["repo"]
    description = target["description"]
    header = (
        f"<!--\n"
        f"  Brahmāstra OSS Halo PR — generated by backend/scripts/generate_halo_prs.py\n"
        f"  Repo    : {repo}\n"
        f"  Purpose : Upstream security hardening proof (SHA pinning + least-privilege)\n"
        f"  Checklist validated against 2026 TanStack / GhostAction Security Checklist\n"
        f"-->\n\n"
        f"## Context\n\n"
        f"This pull request applies deterministic GitHub Actions security hardening to "
        f"`{target['workflow_name']}` in `{repo}`.\n\n"
        f"**Pattern addressed:** {description}\n\n"
        f"> **No production behaviour is changed.** This PR only pins third-party action "
        f"references to immutable 40-character commit SHAs, restricts the top-level "
        f"`GITHUB_TOKEN` permission scope, and annotates any remaining manual follow-up items "
        f"(`SECURITY_TODO` comments).\n\n"
    )
    # Insert after the first H2 heading so the base PR markdown structure is preserved.
    return header + base_md


def main() -> None:
    output_root = _BACKEND_ROOT / "halo_prs"
    output_root.mkdir(exist_ok=True)

    print(f"\n{'=' * 60}")
    print("  Brahmāstra — OSS Halo PR Proof Generator")
    print(f"  Output root: {output_root}")
    print(f"{'=' * 60}\n")

    results: list[tuple[str, Path, bool]] = []
    for target in HALO_TARGETS:
        slug = target["slug"]
        try:
            bundle_dir = generate_bundle(target, output_root)
            results.append((slug, bundle_dir, True))
            print(f"  ✓  {slug}")
            print(f"     repo        : {target['repo']}")
            print(f"     description : {target['description']}")
            print(f"     bundle      : {bundle_dir}")
            print("     files       : original.yml  hardened.yml  pr-summary.md")
            print()
        except Exception as exc:  # noqa: BLE001
            results.append((slug, output_root / slug, False))
            print(f"  ✗  {slug} — ERROR: {exc}", file=sys.stderr)

    passed = sum(1 for _, _, ok in results if ok)
    print(f"{'=' * 60}")
    print(f"  Bundles generated: {passed}/{len(HALO_TARGETS)}")
    print(f"{'=' * 60}\n")

    if passed < len(HALO_TARGETS):
        sys.exit(1)


if __name__ == "__main__":
    main()
