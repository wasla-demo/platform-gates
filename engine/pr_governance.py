#!/usr/bin/env python3
"""Deterministic AI PR & Commit Governance engine for Dark Factory.

Enforces enterprise pull-request policies without relying on an AI model to self-grade:
1. Conventional PR Title (matches squash-merge commit title `PR_TITLE`).
2. Structured branch naming (`feat/*`, `fix/*`, `ai/*`, `chore/*`, etc.).
3. No Ticket, No Merge (linked GitHub Issue `Closes/Fixes/Refs #N`, overridable via `override/no-issue`).
4. PR Blast-Radius guardrail (<= max_lines & <= max_files, overridable via `override/allow-large-pr`).
5. Anti-Tamper Diff Audit (blocks newly introduced bypass comments or deleted test files,
   overridable via `override/allow-suppression`).
6. PR description completeness (non-empty summary excluding HTML comments).
7. Auto-labeling (`size/*`, `ai/generated`, and `area/*`).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

CONVENTIONAL_TITLE_RE = re.compile(
    r"^(feat|fix|chore|refactor|docs|test|ci|perf|security|build|revert)"
    r"(\([A-Za-z0-9._/-]+\))?!?: .{3,}$"
)
REVERT_TITLE_RE = re.compile(r'^Revert ".+"$')
BRANCH_NAME_RE = re.compile(
    r"^(feat|fix|ai|chore|docs|refactor|hotfix|test|ci|perf|security|df|dependabot|release)/"
    r"[A-Za-z0-9._/-]+$"
)
LINKED_ISSUE_RE = re.compile(
    r"\b(?:closes|closed|close|fixes|fixed|fix|resolves|resolved|resolve|refs|ref)\s+"
    r"(?:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)?#\d+\b",
    re.IGNORECASE,
)
HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.DOTALL)
TEST_FILE_RE = re.compile(
    r"(?:^|/)tests?/|(?:\.|_)(?:test|spec)\.[A-Za-z0-9]+$|(?:^|/)test_[^/]+\.py$|(?:^|/)__tests__/"
)

# Tokens that silently disable security/lint/type checks or skip tests.
SUPPRESSION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("nosemgrep", re.compile(r"\bnosemgrep\b")),
    ("@ts-ignore", re.compile(r"@ts-ignore\b")),
    ("@ts-expect-error", re.compile(r"@ts-expect-error\b")),
    ("@ts-nocheck", re.compile(r"@ts-nocheck\b")),
    ("eslint-disable", re.compile(r"\beslint-disable\b")),
    ("gitleaks:allow", re.compile(r"gitleaks:allow\b")),
    ("trivy:ignore", re.compile(r"trivy:ignore\b")),
    ("zizmor: ignore", re.compile(r"zizmor:\s*ignore\b")),
    ("# noqa", re.compile(r"#\s*noqa\b")),
    ("# nosec", re.compile(r"#\s*nosec\b")),
    ("//nolint", re.compile(r"//\s*nolint\b")),
    ("# type: ignore", re.compile(r"#\s*type:\s*ignore\b")),
    ("#[allow(unsafe_code)]", re.compile(r"#\[allow\(\s*unsafe_code\s*\)\]")),
    ("pytest.mark.skip", re.compile(r"\bpytest\.mark\.skip\b")),
    ("@unittest.skip", re.compile(r"@unittest\.skip\b")),
    ("test.skip(", re.compile(r"\btest\.skip\s*\(")),
    ("test.only(", re.compile(r"\btest\.only\s*\(")),
    ("it.skip(", re.compile(r"\bit\.skip\s*\(")),
    ("describe.skip(", re.compile(r"\bdescribe\.skip\s*\(")),
    ("#[ignore]", re.compile(r"#\[ignore\]")),
)

DOC_SUFFIXES = (".md", ".rst", ".txt")
EXEMPT_AUDIT_PATHS = ("engine/pr_governance.py", "tests/test_platform_gates.py")

AREA_RULES: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...] = (
    ("area/security", (".gates/", ".semgrep/", "codeowners", "security.md", "security-policy"), ()),
    ("area/ci-cd", (".github/workflows/", "dockerfile", "docker-compose", ".github/dependabot.yml"), ()),
    (
        "area/deps",
        (
            "package-lock.json",
            "pnpm-lock.yaml",
            "yarn.lock",
            "cargo.lock",
            "pyproject.toml",
            "dependabot.yml",
            "requirements.txt",
            "requirements-dev.txt",
            "requirements.in",
        ),
        (),
    ),
    ("area/database", ("migrations/", "prisma/", "alembic/"), (".sql",)),
    ("area/frontend", ("next.config", "templates/", "index.html"), (".tsx", ".jsx", ".css", ".scss")),
    ("area/backend", (), (".rs", ".py", ".ts", ".go", ".mjs", ".cjs")),
)


def _compute_size_label(total_lines: int, max_lines: int) -> str:
    if total_lines > max_lines:
        return "size/XL"
    if total_lines < 50:
        return "size/XS"
    if total_lines < 200:
        return "size/S"
    if total_lines < 500:
        return "size/M"
    return "size/L"


def _is_dependabot(author: str, head_ref: str) -> bool:
    lower_author = (author or "").strip().lower()
    lower_ref = (head_ref or "").strip().lower()
    return lower_author in ("dependabot[bot]", "app/dependabot") and lower_ref.startswith("dependabot/")


def _is_audit_exempt(filename: str) -> bool:
    lower = filename.lower()
    if lower.endswith(DOC_SUFFIXES):
        return True
    return any(lower.endswith(exempt) for exempt in EXEMPT_AUDIT_PATHS)


def _detect_area_labels(files: list[dict[str, Any]]) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for f in files:
        fname = str(f.get("filename") or "").lower()
        base = fname.rsplit("/", 1)[-1]
        for label, tokens, suffixes in AREA_RULES:
            if label in seen:
                continue
            token_hit = any((tok in fname if "/" in tok else base == tok or tok in base and "." not in tok) for tok in tokens)
            suffix_hit = any(fname.endswith(suf) for suf in suffixes)
            if token_hit or suffix_hit:
                seen.add(label)
                found.append(label)
    return found


def _scan_anti_tamper(files: list[dict[str, Any]]) -> list[str]:
    findings: list[str] = []
    for f in files:
        filename = str(f.get("filename") or "")
        status = str(f.get("status") or "").lower()
        if status == "removed" and TEST_FILE_RE.search(filename):
            findings.append(f"Deleted test file: `{filename}`")
            continue
        if _is_audit_exempt(filename):
            continue
        patch = str(f.get("patch") or "")
        if not patch:
            continue
        for raw_line in patch.splitlines():
            if not raw_line.startswith("+") or raw_line.startswith("+++"):
                continue
            added = raw_line[1:]
            for token_label, pattern in SUPPRESSION_PATTERNS:
                if pattern.search(added):
                    findings.append(f"`{filename}` added `{token_label}`")
                    break
    return findings


def evaluate_pr(
    *,
    title: str,
    body: str,
    head_ref: str,
    author: str,
    labels: list[str],
    files: list[dict[str, Any]],
    require_issue: bool = True,
    max_lines: int = 800,
    max_files: int = 25,
    block_suppressions: bool = True,
) -> dict[str, Any]:
    """Evaluate a pull request against Dark Factory enterprise governance rules."""
    cleaned_title = (title or "").strip()
    cleaned_body = HTML_COMMENT_RE.sub("", body or "").strip()
    cleaned_ref = (head_ref or "").strip()
    cleaned_author = (author or "").strip()
    label_set = {str(lb).strip().lower() for lb in (labels or []) if str(lb).strip()}
    dependabot = _is_dependabot(cleaned_author, cleaned_ref)

    total_lines = sum(int(f.get("additions") or 0) + int(f.get("deletions") or 0) for f in files)
    file_count = len(files)
    size_label = _compute_size_label(total_lines, max_lines)

    labels_to_add: list[str] = [size_label]
    if dependabot:
        labels_to_add.append("area/deps")
    elif cleaned_author.lower().endswith("[bot]"):
        labels_to_add.append("ai/generated")
    for area in _detect_area_labels(files):
        if area not in labels_to_add:
            labels_to_add.append(area)

    checks: list[dict[str, str]] = []
    passed = True

    def record(rule_id: str, title_txt: str, status: str, detail: str) -> None:
        nonlocal passed
        if status == "fail":
            passed = False
        checks.append({"id": rule_id, "title": title_txt, "status": status, "detail": detail})

    # 1. Conventional PR Title
    if CONVENTIONAL_TITLE_RE.match(cleaned_title) or REVERT_TITLE_RE.match(cleaned_title):
        record("conventional-title", "Conventional PR Title", "pass", f"Valid title: `{cleaned_title}`")
    else:
        record(
            "conventional-title",
            "Conventional PR Title",
            "fail",
            "Use `type(scope): description` (e.g. `feat(auth): add session timeout`). "
            "Allowed types: feat, fix, chore, refactor, docs, test, ci, perf, security, build, revert.",
        )

    # 2. Branch Naming
    if BRANCH_NAME_RE.match(cleaned_ref):
        record("branch-name", "Structured Branch Name", "pass", f"Valid branch: `{cleaned_ref}`")
    else:
        record(
            "branch-name",
            "Structured Branch Name",
            "fail",
            f"Branch `{cleaned_ref}` must start with `feat/`, `fix/`, `ai/`, `chore/`, `docs/`, "
            "`refactor/`, `hotfix/`, `test/`, `ci/`, `perf/`, `security/`, `df/`, `dependabot/`, or `release/`.",
        )

    # 3. No Ticket, No Merge
    if dependabot:
        record("linked-issue", "Linked Issue (No Ticket, No Merge)", "skip", "Dependabot PR exempt.")
    elif not require_issue:
        record("linked-issue", "Linked Issue (No Ticket, No Merge)", "skip", "Disabled by policy.")
    elif "override/no-issue" in label_set:
        record("linked-issue", "Linked Issue (No Ticket, No Merge)", "warn", "Overridden by `override/no-issue`.")
    elif LINKED_ISSUE_RE.search(cleaned_body):
        record("linked-issue", "Linked Issue (No Ticket, No Merge)", "pass", "Found linked issue reference.")
    else:
        record(
            "linked-issue",
            "Linked Issue (No Ticket, No Merge)",
            "fail",
            "Link a GitHub Issue in the PR description (e.g. `Closes #12`, `Fixes #12`, or `Refs #12`). "
            "A human can exempt emergencies with label `override/no-issue`.",
        )

    # 4. PR Blast Radius
    if dependabot:
        record(
            "blast-radius",
            "PR Blast Radius",
            "skip",
            f"Dependabot PR exempt ({total_lines} lines, {file_count} files -> `{size_label}`).",
        )
    elif total_lines <= max_lines and file_count <= max_files:
        record(
            "blast-radius",
            "PR Blast Radius",
            "pass",
            f"{total_lines}/{max_lines} lines, {file_count}/{max_files} files (`{size_label}`).",
        )
    elif "override/allow-large-pr" in label_set:
        record(
            "blast-radius",
            "PR Blast Radius",
            "warn",
            f"Large PR ({total_lines} lines, {file_count} files) allowed via `override/allow-large-pr`.",
        )
    else:
        record(
            "blast-radius",
            "PR Blast Radius",
            "fail",
            f"PR exceeds limit ({total_lines}/{max_lines} lines, {file_count}/{max_files} files). "
            "Split into smaller PRs or ask a human reviewer to add `override/allow-large-pr`.",
        )

    # 5. Anti-Tamper Diff Audit
    if dependabot:
        record("anti-tamper", "Anti-Tamper Diff Audit", "skip", "Dependabot PR exempt.")
    elif not block_suppressions:
        record("anti-tamper", "Anti-Tamper Diff Audit", "skip", "Disabled by policy.")
    else:
        tamper = _scan_anti_tamper(files)
        if not tamper:
            record("anti-tamper", "Anti-Tamper Diff Audit", "pass", "No new bypass suppressions or deleted tests.")
        elif "override/allow-suppression" in label_set:
            record(
                "anti-tamper",
                "Anti-Tamper Diff Audit",
                "warn",
                f"Overridden via `override/allow-suppression` ({len(tamper)} finding(s)).",
            )
        else:
            preview = "; ".join(tamper[:5])
            extra = f" (+{len(tamper) - 5} more)" if len(tamper) > 5 else ""
            record(
                "anti-tamper",
                "Anti-Tamper Diff Audit",
                "fail",
                f"Detected bypass/test-tamper changes: {preview}{extra}. "
                "Fix the root cause or ask a human reviewer to add `override/allow-suppression`.",
            )

    # 6. PR Description Completeness
    if dependabot:
        record("pr-description", "PR Description Completeness", "skip", "Dependabot PR exempt.")
    elif len(cleaned_body) >= 20:
        record("pr-description", "PR Description Completeness", "pass", f"Description provided ({len(cleaned_body)} chars).")
    else:
        record(
            "pr-description",
            "PR Description Completeness",
            "fail",
            "Provide a short summary and verification notes (at least 20 characters excluding HTML comments).",
        )

    return {
        "passed": passed,
        "dependabot": dependabot,
        "total_lines": total_lines,
        "file_count": file_count,
        "size_label": size_label,
        "labels_to_add": labels_to_add,
        "checks": checks,
    }


def render_markdown_summary(result: dict[str, Any]) -> str:
    icon_map = {"pass": "✅", "fail": "❌", "warn": "⚠️", "skip": "➖"}
    verdict = "PASS" if result["passed"] else "BLOCKED"
    lines = [
        f"## PR Governance Gate — **{verdict}**",
        "",
        f"- **Blast radius:** {result['total_lines']} lines across {result['file_count']} file(s) (`{result['size_label']}`)",
        f"- **Auto-labels:** {', '.join(f'`{lb}`' for lb in result['labels_to_add'])}",
        "",
        "| Status | Check | Details |",
        "|---|---|---|",
    ]
    for chk in result["checks"]:
        icon = icon_map.get(chk["status"], "•")
        safe_detail = str(chk["detail"]).replace("|", "\\|")
        lines.append(f"| {icon} `{chk['status']}` | **{chk['title']}** | {safe_detail} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate a GitHub PR against Dark Factory governance rules.")
    parser.add_argument("--pr-json", required=True, help="Path to JSON file containing PR metadata.")
    parser.add_argument("--files-json", required=True, help="Path to JSON file containing PR files list.")
    parser.add_argument("--require-issue", default="true")
    parser.add_argument("--max-lines", type=int, default=800)
    parser.add_argument("--max-files", type=int, default=25)
    parser.add_argument("--block-suppressions", default="true")
    parser.add_argument("--output", help="Optional path to write JSON evaluation result.")
    parser.add_argument("--summary", help="Optional path to write Markdown summary.")
    args = parser.parse_args(argv)

    pr = json.loads(Path(args.pr_json).read_text(encoding="utf-8"))
    raw_files = json.loads(Path(args.files_json).read_text(encoding="utf-8"))
    files = raw_files if isinstance(raw_files, list) else []

    raw_labels = pr.get("labels") or []
    labels = [
        (lb.get("name") if isinstance(lb, dict) else str(lb))
        for lb in raw_labels
    ]
    head = pr.get("head") or {}
    user = pr.get("user") or {}

    result = evaluate_pr(
        title=str(pr.get("title") or ""),
        body=str(pr.get("body") or ""),
        head_ref=str(head.get("ref") or ""),
        author=str(user.get("login") or ""),
        labels=labels,
        files=files,
        require_issue=str(args.require_issue).strip().lower() == "true",
        max_lines=int(args.max_lines),
        max_files=int(args.max_files),
        block_suppressions=str(args.block_suppressions).strip().lower() == "true",
    )

    if args.output:
        Path(args.output).write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    if args.summary:
        Path(args.summary).write_text(render_markdown_summary(result), encoding="utf-8")
    if not args.output:
        print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
