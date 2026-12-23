#!/usr/bin/env python3
"""The decision layer: turn scanner findings into pass, warn or block.

    python .gates/policy.py --gitleaks gitleaks.json --trufflehog trufflehog.jsonl \
        --semgrep semgrep.json \
        --trivy trivy.json --trivy-image trivy-image.json \
        --zizmor zizmor.json --actionlint actionlint.json \
        --json-report policy.json --summary summary.md

Three outcomes, one per finding and one for the run:

    pass    nothing to say about it
    warn    it shows on the pull request and the run stays green
    block   the run fails

Two rules are hard-coded here and no file can reach them:

    * a verified secret is always block, and no suppression applies to it. Verified
      means one thing only: a scanner called the provider and the credential
      answered. TruffleHog is the only scanner here that can do that, so a hit from
      gitleaks is never called verified, however specific its rule looks. A pattern
      is a suspicion, not a confirmation;
    * a CRITICAL vulnerability with a fixed version published is always block,
      for the same reason: there is a known fix, so there is no argument.

Everything else is decided by .gates/security-policy.json, which lives in the
gate, so changing a threshold is a change to the gate and needs the label like
any other.

Two of the scanners read the workflow files themselves: zizmor audits what a
workflow grants and which actions it trusts, actionlint checks that the workflow
is a valid one at all. They are not a second opinion: their findings enter this
list, take a fingerprint, and are blocked, warned or suppressed by the same
thresholds as everything else.

Suppressions live in .gates/suppressions.json. An entry names one fingerprint, a
reason from the fixed list in the policy file, and an expiry date no more than
`max_days` away. An expired entry stops suppressing on its own, and the finding
comes back as whatever the policy says, which is block for anything at or above
the block threshold.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
POLICY_PATH = ROOT / ".gates" / "security-policy.json"
SUPPRESSIONS_PATH = ROOT / ".gates" / "suppressions.json"

SEVERITY_ORDER = ["info", "low", "medium", "high", "critical"]

# Rule id -> (category, file level). Two scanners that flag the same underlying
# problem share a category, and a file-level category fingerprints on the file
# alone, so the same issue from two tools collapses into one finding.
CATEGORIES: list[tuple[str, str, bool]] = [
    ("dockerfile.security.missing-user", "container.root-user", True),
    ("DS-0002", "container.root-user", True),
    ("run-shell-injection", "ci.shell-injection", False),
    ("github-actions-mutable-action-tag", "ci.unpinned-action", False),
    # zizmor sees the same two problems from the workflow side. Sharing the
    # category means a problem both tools report collapses into one row when they
    # point at the same text, and stays two rows when they do not.
    ("zizmor/template-injection", "ci.shell-injection", False),
    ("zizmor/unpinned-uses", "ci.unpinned-action", False),
    ("use-defused-xml", "python.unsafe-xml", False),
    ("dynamic-urllib-use", "python.dynamic-url", False),
    # Polyglot security categories (Rust, JavaScript/TypeScript, NestJS, Next.js, Python)
    ("eval-detected", "code.eval", False),
    ("child-process-exec", "code.cmdi", False),
    ("command-shell-injection", "code.cmdi", False),
    ("sql-template-injection", "code.sqli", False),
    ("sql-format-injection", "code.sqli", False),
    ("react-dangerously-set-innerhtml", "code.xss", False),
    ("tls-reject-unauthorized-false", "code.tls-disabled", False),
    ("tls-danger-accept-invalid-certs", "code.tls-disabled", False),
    ("cors-wildcard-credentials", "code.cors-wildcard", False),
    ("weak-crypto", "code.weak-crypto", False),
    ("mem-transmute", "code.unsafe-rust", False),
    ("unsafe-block", "code.unsafe-rust", False),
]


class PolicyError(Exception):
    """Anything that stops the layer from deciding: the run fails, never passes."""


def fingerprint(category: str, path: str, anchor: str) -> str:
    """A stable identity for one finding.

    The anchor is never a line number when the scanner gave us text: it is a hash
    of the matched source text, of the secret value, or of the package name. So
    adding a line above a finding does not change its identity and does not
    silently un-suppress it. The line number is only the fallback for a scanner
    that reported no matched text at all.

    The price: two findings that match byte-identical text in the same file
    collapse into one row. That is the same problem stated twice, and it is the
    only way to keep identity stable when lines move.
    """
    return hashlib.sha256(f"{category}|{path}|{anchor}".encode()).hexdigest()[:16]


def text_anchor(text: str) -> str:
    """A line-number-free identity for the source text a scanner matched."""
    collapsed = " ".join(str(text or "").split())
    if not collapsed:
        return ""
    return hashlib.sha256(collapsed.encode()).hexdigest()[:16]


def source_anchor(path: str, start: int, end: int) -> str:
    """Identity from the source text the scanner pointed at, read from the tree.

    The open-source semgrep engine reports extra.lines as the placeholder
    "requires login", so the matched text is taken from the checked-out file
    instead. Returns "" when the file or the range cannot be read, and the caller
    then falls back to the line number.
    """
    if not path or start <= 0:
        return ""
    try:
        target = (ROOT / path).resolve()
    except OSError:
        return ""
    if target != ROOT and ROOT not in target.parents:
        return ""
    try:
        lines = target.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    last = end if end and end >= start else start
    return text_anchor("\n".join(lines[start - 1 : last]))


def classify(rule_id: str) -> tuple[str, bool]:
    for prefix, category, file_level in CATEGORIES:
        if (
            rule_id.startswith(prefix)
            or rule_id == prefix
            or rule_id.endswith(f".{prefix}")
            or f".{prefix}." in rule_id
        ):
            return category, file_level
    return rule_id, False


def load_policy(path: Path = POLICY_PATH) -> dict:
    if not path.exists():
        raise PolicyError(f"{path.name} is missing, so no finding can be judged")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PolicyError(f"{path.name} is not readable JSON: {exc}") from exc
    verdict = raw.get("verdict") or {}
    block_at = str(verdict.get("block_at_or_above", "")).lower()
    warn_at = str(verdict.get("warn_at_or_above", "")).lower()
    if block_at not in SEVERITY_ORDER or warn_at not in SEVERITY_ORDER:
        raise PolicyError(f"{path.name} needs verdict.block_at_or_above and warn_at_or_above")
    if SEVERITY_ORDER.index(warn_at) > SEVERITY_ORDER.index(block_at):
        raise PolicyError(f"{path.name}: warn_at_or_above is above block_at_or_above")
    os_cap = str(verdict.get("os_packages_at_most", "block")).lower()
    if os_cap not in ("block", "warn"):
        raise PolicyError(f"{path.name}: verdict.os_packages_at_most must be block or warn")
    suppressions = raw.get("suppressions") or {}
    reasons = suppressions.get("reasons")
    max_days = suppressions.get("max_days")
    if not isinstance(reasons, list) or not reasons:
        raise PolicyError(f"{path.name} needs a non-empty suppressions.reasons list")
    if not isinstance(max_days, int) or max_days <= 0:
        raise PolicyError(f"{path.name} needs suppressions.max_days as a positive integer")
    secrets_policy = raw.get("secrets") or {}
    unverified_at_most = str(secrets_policy.get("unverified_at_most", "warn")).lower()
    if unverified_at_most not in ("block", "warn"):
        raise PolicyError(f"{path.name}: secrets.unverified_at_most must be block or warn")

    lint = raw.get("actionlint") or {}
    lint_map = lint.get("severity")
    if not isinstance(lint_map, dict) or not lint_map:
        raise PolicyError(
            f"{path.name} needs actionlint.severity, a non-empty map of error kind to severity"
        )
    graded = {}
    for kind, severity in lint_map.items():
        value = str(severity).lower()
        if value not in SEVERITY_ORDER:
            raise PolicyError(
                f"{path.name}: actionlint.severity[{kind}] is {severity!r}, "
                f"which is not one of {', '.join(SEVERITY_ORDER)}"
            )
        graded[str(kind)] = value
    lint_default = str(lint.get("default", "medium")).lower()
    if lint_default not in SEVERITY_ORDER:
        raise PolicyError(
            f"{path.name}: actionlint.default must be one of {', '.join(SEVERITY_ORDER)}"
        )
    return {
        "block_at": block_at,
        "warn_at": warn_at,
        "os_packages_at_most": os_cap,
        "reasons": reasons,
        "max_days": max_days,
        "actionlint_severity": graded,
        "actionlint_default": lint_default,
        "unverified_secret_at_most": unverified_at_most,
    }


def load_suppressions(policy: dict, path: Path = SUPPRESSIONS_PATH) -> dict[str, dict]:
    if not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise PolicyError(f"{path.name} is not readable JSON: {exc}") from exc
    entries = raw.get("entries") if isinstance(raw, dict) else None
    if not isinstance(entries, list):
        raise PolicyError(f"{path.name} has no entries list")
    today = date.today()
    ceiling = today + timedelta(days=int(policy["max_days"]))
    clean: dict[str, dict] = {}
    for index, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            raise PolicyError(f"suppression {index} is not an object")
        for key in ("fingerprint", "reason", "expires"):
            if not str(entry.get(key) or "").strip():
                raise PolicyError(f"suppression {index} is missing {key}")
        if entry["reason"] not in policy["reasons"]:
            raise PolicyError(
                f"suppression {index} uses reason {entry['reason']!r}, "
                f"which is not in {', '.join(policy['reasons'])}"
            )
        try:
            expires = date.fromisoformat(str(entry["expires"]))
        except ValueError as exc:
            raise PolicyError(f"suppression {index} has an expiry that is not a date") from exc
        if expires > ceiling:
            raise PolicyError(
                f"suppression {index} expires after the {policy['max_days']}-day ceiling"
            )
        digest = str(entry["fingerprint"]).strip().lower()
        if len(digest) != 16 or any(c not in "0123456789abcdef" for c in digest):
            raise PolicyError(
                f"suppression {index} has a fingerprint that is not 16 hex characters"
            )
        if digest in clean:
            raise PolicyError(f"suppression {index} repeats a fingerprint")
        clean[digest] = {"reason": entry["reason"], "expires": expires, "index": index}
    return clean


def _read_report(path: Path, tool: str):
    """The report, or a hard stop when it is not there.

    A scanner that produced no report is not a scanner that found nothing. Once
    the file is missing the two look identical, and the difference is the whole
    point of a gate, so a missing report stops the decision instead of quietly
    contributing zero findings.
    """
    if not path.exists():
        raise PolicyError(
            f"{tool}: no report at {path}. The scanner did not run, or its output was "
            "not collected, so this run cannot decide. Failing instead of passing on a "
            "partial scan."
        )
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise PolicyError(f"{tool}: the report at {path} is not valid JSON: {exc}") from exc


def normalise_gitleaks(path: Path) -> list[dict]:
    rows = _read_report(path, "gitleaks")
    findings = []
    for row in rows if isinstance(rows, list) else []:
        rule = str(row.get("RuleID") or "unknown")
        secret = str(row.get("Secret") or row.get("Match") or "")
        findings.append(
            {
                "tool": "gitleaks",
                "rule": rule,
                "path": str(row.get("File") or ""),
                "line": int(row.get("StartLine") or 0),
                "severity": "high",
                "message": str(row.get("Description") or "possible credential"),
                "anchor": hashlib.sha256(secret.encode()).hexdigest()[:16],
                # gitleaks matches a pattern. It never calls a provider, so it
                # cannot verify anything, and this layer will not pretend it did.
                "verified": False,
                "secret": True,
                "fixable": False,
            }
        )
    return findings


def normalise_semgrep(path: Path) -> list[dict]:
    raw = _read_report(path, "semgrep")
    findings = []
    for row in raw.get("results") or []:
        extra = row.get("extra") or {}
        severity = str(extra.get("severity") or "WARNING").lower()
        severity = {"error": "high", "warning": "medium", "info": "info"}.get(severity, "medium")
        start = int(((row.get("start") or {}).get("line")) or 0)
        end = int(((row.get("end") or {}).get("line")) or 0)
        path = str(row.get("path") or "")
        findings.append(
            {
                "tool": "semgrep",
                "rule": str(row.get("check_id") or "unknown"),
                "path": path,
                "line": start,
                "severity": severity,
                "message": str(extra.get("message") or "").splitlines()[0][:200],
                "anchor": source_anchor(path, start, end)
                or text_anchor(str(extra.get("lines") or "")),
                "verified": False,
                "fixable": False,
            }
        )
    return findings


# The OS families trivy names in Result.Type. Used only when trivy leaves
# Result.Class empty, which is the case that made an unfixable OS package block a
# run: the policy caps OS packages, and a cap that silently matches nothing is
# worse than no cap, because it looks like a decision.
OS_FAMILIES = {
    "alpine",
    "amazon",
    "azurelinux",
    "cbl-mariner",
    "chainguard",
    "debian",
    "mariner",
    "minimos",
    "oracle",
    "photon",
    "redhat",
    "rocky",
    "suse",
    "ubuntu",
    "wolfi",
}


def result_class(result: dict) -> str:
    """The class trivy gives a result, or the one it meant.

    trivy labels an OS result "os-pkgs" and a language result "lang-pkgs", and the
    policy caps OS packages because this repository cannot fix them. The label is
    not always present: an image scanned from a tar can come back with Class empty,
    and then the cap never fires and an unfixable package blocks the run. So when
    the label is missing it is inferred from what trivy does say: an OS result
    names its OS and version at the end of its target, and its Type is the OS
    family. Anything still unknown stays unknown, and unknown is never capped.
    """
    stated = str(result.get("Class") or "").strip().lower()
    if stated:
        return stated
    family = str(result.get("Type") or "").strip().lower()
    target = str(result.get("Target") or "")
    if family in OS_FAMILIES or re.search(r"\([a-z0-9.]+ [0-9][^)]*\)$", target):
        return "os-pkgs"
    return ""


def normalise_trivy(path: Path, tool: str = "trivy") -> list[dict]:
    raw = _read_report(path, tool)
    findings = []
    for result in raw.get("Results") or []:
        target = str(result.get("Target") or "")
        # "os-pkgs" or "lang-pkgs": an OS package is the base image's problem,
        # a language package is this repository's.
        pkg_class = result_class(result)
        for vuln in result.get("Vulnerabilities") or []:
            fixed = str(vuln.get("FixedVersion") or "").strip()
            findings.append(
                {
                    "tool": tool,
                    "rule": str(vuln.get("VulnerabilityID") or "CVE-unknown"),
                    "path": target,
                    "line": 0,
                    "severity": str(vuln.get("Severity") or "UNKNOWN").lower(),
                    "message": f"{vuln.get('PkgName')} {vuln.get('InstalledVersion')}"
                    + (f" -> {fixed}" if fixed else ", no fix published"),
                    "anchor": str(vuln.get("PkgName") or ""),
                    "class": pkg_class,
                    "verified": False,
                    "fixable": bool(fixed),
                }
            )
        for misconfig in result.get("Misconfigurations") or []:
            cause = misconfig.get("CauseMetadata") or {}
            cause_lines = (cause.get("Code") or {}).get("Lines") or []
            cause_text = " ".join(
                str(line.get("Content") or "")
                for line in cause_lines
                if isinstance(line, dict) and line.get("IsCause", True)
            )
            findings.append(
                {
                    "tool": tool,
                    "rule": str(misconfig.get("ID") or "MISCONFIG"),
                    "path": str(misconfig.get("Target") or target),
                    "line": int(cause.get("StartLine") or 0),
                    "severity": str(misconfig.get("Severity") or "UNKNOWN").lower(),
                    "message": str(misconfig.get("Title") or ""),
                    "class": pkg_class,
                    "anchor": text_anchor(cause_text)
                    or source_anchor(
                        str(misconfig.get("Target") or target),
                        int(cause.get("StartLine") or 0),
                        int(cause.get("EndLine") or 0),
                    ),
                    "verified": False,
                    "fixable": False,
                }
            )
    return findings


# zizmor grades its own findings, so its severity is read from the report rather
# than invented here. Its confidence is a separate axis and is not folded in.
ZIZMOR_SEVERITY = {
    "informational": "info",
    "low": "low",
    "medium": "medium",
    "high": "high",
}

# actionlint grades nothing: every error is an error. How each kind of error is
# graded therefore lives in .gates/security-policy.json under "actionlint", so it
# can be tuned the same way a threshold is, without touching this file.


def zizmor_location(row: dict) -> dict:
    """The primary location of a zizmor finding, or its first one.

    One finding carries several locations: the primary one is where the problem
    is, the others are the surrounding feature it was found in.
    """
    locations = [loc for loc in row.get("locations") or [] if isinstance(loc, dict)]
    for location in locations:
        symbolic = location.get("symbolic") or {}
        if str(symbolic.get("kind") or "") == "Primary":
            return location
    return locations[0] if locations else {}


def normalise_zizmor(path: Path) -> list[dict]:
    """zizmor --format=json: a flat array of workflow audit findings.

    This format counts lines from 0 (`row`), unlike every other scanner here, so
    the line is turned into a 1-based one before it reaches a fingerprint or an
    annotation. An ignored finding is one the workflow or the repository already
    told zizmor to skip, so it is not a finding for this layer either.
    """
    rows = _read_report(path, "zizmor")
    findings = []
    for row in rows if isinstance(rows, list) else []:
        if row.get("ignored"):
            continue
        determinations = row.get("determinations") or {}
        if isinstance(determinations, list):
            determinations = determinations[0] if determinations else {}
        severity = str(determinations.get("severity") or "medium").lower()
        location = zizmor_location(row)
        symbolic = location.get("symbolic") or {}
        local = (symbolic.get("key") or {}).get("Local") or {}
        path_text = str(local.get("verbatim_path") or "").removeprefix("./")
        concrete = location.get("concrete") or {}
        start = (concrete.get("location") or {}).get("start_point") or {}
        line = int(start.get("row") or 0) + 1 if path_text else 0
        feature = str(concrete.get("feature") or "")
        ident = str(row.get("ident") or "unknown")
        findings.append(
            {
                "tool": "zizmor",
                "rule": f"zizmor/{ident}",
                "path": path_text,
                "line": line,
                "severity": ZIZMOR_SEVERITY.get(severity, "medium"),
                "message": str(row.get("desc") or ident).splitlines()[0][:200],
                "anchor": text_anchor(feature) or source_anchor(path_text, line, line),
                "verified": False,
                "fixable": False,
            }
        )
    return findings


def normalise_actionlint(path: Path, policy: dict) -> list[dict]:
    """actionlint -format '{{json .}}': the workflow files parsed and checked.

    actionlint reports no severity, so the table in the policy file decides what
    each kind of error is worth. The anchor is the source line the error points
    at, read from the tree, so moving the workflow around does not change the
    fingerprint.
    """
    rows = _read_report(path, "actionlint")
    findings = []
    for row in rows if isinstance(rows, list) else []:
        kind = str(row.get("kind") or "unknown")
        path_text = str(row.get("filepath") or "")
        line = int(row.get("line") or 0)
        findings.append(
            {
                "tool": "actionlint",
                "rule": f"actionlint/{kind}",
                "path": path_text,
                "line": line,
                "severity": policy["actionlint_severity"].get(kind, policy["actionlint_default"]),
                "message": str(row.get("message") or "").splitlines()[0][:200],
                "anchor": source_anchor(path_text, line, line)
                or text_anchor(str(row.get("snippet") or "")),
                "verified": False,
                "fixable": False,
            }
        )
    return findings


def normalise_trufflehog(path: Path) -> list[dict]:
    """trufflehog --json: one JSON object per line, verified or not.

    This is the only scanner here that can confirm a credential is live: it takes
    the candidate and asks the provider. Verified is therefore the only source of
    a hard block on a secret, and an unverified hit stays a hit that the policy
    grades, not a silent pass.

    The anchor is the raw matched value, hashed, so the same credential found in
    another commit or by another detector keeps one identity.
    """
    findings = []
    if not path.exists():
        raise PolicyError(
            "trufflehog: no report at "
            f"{path}. The scanner did not run, or its output was not collected, so this "
            "run cannot decide. Failing instead of passing on a partial scan."
        )
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        row = json.loads(line)
        if not isinstance(row, dict):
            continue
        git = ((row.get("SourceMetadata") or {}).get("Data") or {}).get("Git") or {}
        raw = str(row.get("Raw") or row.get("RawV2") or row.get("Redacted") or "")
        detector = str(row.get("DetectorName") or "unknown")
        verified = bool(row.get("Verified"))
        findings.append(
            {
                "tool": "trufflehog",
                "rule": "trufflehog/" + detector.lower().replace(" ", "-"),
                "path": str(git.get("file") or ""),
                "line": int(git.get("line") or 0),
                "severity": "high" if verified else "medium",
                "message": f"{detector} credential"
                + (" (the provider confirmed it is live)" if verified else " (not verified)"),
                "anchor": hashlib.sha256(raw.encode()).hexdigest()[:16],
                "verified": verified,
                "secret": True,
                "fixable": False,
            }
        )
    return findings


def occurrences(findings: list[dict]) -> dict[int, int]:
    """How many earlier findings in the same file share this one's anchor.

    Two findings with byte-identical source text in one file are distinct
    locations, so the second and later ones carry a counter. Adding a line that
    matches nothing does not change any counter, which is the point: only another
    copy of the same text renumbers.
    """
    seen: dict[tuple[str, str, str], int] = {}
    counters: dict[int, int] = {}
    order = sorted(range(len(findings)), key=lambda i: (findings[i]["path"], findings[i]["line"]))
    for index in order:
        finding = findings[index]
        category, file_level = classify(finding["rule"])
        anchor = "" if file_level else finding["anchor"] or str(finding["line"])
        key = (category, str(finding["path"]), anchor)
        counters[index] = seen.get(key, 0)
        seen[key] = counters[index] + 1
    return counters


def decide(
    findings: list[dict], policy: dict, suppressions: dict[str, dict], today: date
) -> list[dict]:
    counters = occurrences(findings)
    for index, finding in enumerate(findings):
        category, file_level = classify(finding["rule"])
        finding["category"] = category
        anchor = "" if file_level else finding["anchor"] or str(finding["line"])
        if anchor and counters[index]:
            anchor = f"{anchor}#{counters[index]}"
        finding["fingerprint"] = fingerprint(category, finding["path"], anchor)
        finding["verdict"] = "pass"
        finding["why"] = ""

        # Hard rules first: no policy file and no suppression reaches these.
        if finding["verified"]:
            finding["verdict"] = "block"
            finding["why"] = "hard rule: verified secret"
            continue
        if finding["fixable"] and finding["severity"] == "critical":
            finding["verdict"] = "block"
            finding["why"] = "hard rule: CRITICAL with a published fix"
            continue

        suppression = suppressions.get(finding["fingerprint"])
        if suppression and suppression["expires"] >= today:
            finding["verdict"] = "suppressed"
            finding["why"] = f"suppressed until {suppression['expires']} ({suppression['reason']})"
            continue
        if suppression:
            finding["why"] = f"suppression expired on {suppression['expires']}"

        # A secret that nobody verified is a candidate, not a proven credential.
        # The policy file says what a candidate is worth: warn by default, so it is
        # visible on the pull request without stopping a merge, and block for a
        # repository that would rather stop.
        if finding.get("secret"):
            ceiling = policy["unverified_secret_at_most"]
            finding["verdict"] = ceiling
            finding["why"] = (
                "unverified secret: the pattern matched, no provider confirmed it is live, "
                f"and this policy grades an unverified hit at {ceiling}"
            )
            continue

        rank = (
            SEVERITY_ORDER.index(finding["severity"])
            if finding["severity"] in SEVERITY_ORDER
            else -1
        )
        if rank >= SEVERITY_ORDER.index(policy["block_at"]):
            finding["verdict"] = "block"
            finding["why"] = finding["why"] or f"severity {finding['severity']} at or above block"
        elif rank >= SEVERITY_ORDER.index(policy["warn_at"]):
            finding["verdict"] = "warn"
            finding["why"] = finding["why"] or f"severity {finding['severity']} at or above warn"

        # An OS package comes from the base image. Nobody can fix it from this
        # repository, so blocking a pull request on it only teaches people to
        # route around the gate. The policy caps it, and the hard rules above
        # still win: a CRITICAL with a published fix is a block whatever this says.
        cap = policy.get("os_packages_at_most", "block")
        if finding.get("class") == "os-pkgs" and cap != "block" and finding["verdict"] == "block":
            finding["verdict"] = cap
            finding["why"] = (
                f"{finding['why']}; capped at {cap} because it is an OS package, "
                "which this repository cannot fix"
            )
    return findings


def collapse(findings: list[dict]) -> list[dict]:
    """One row per fingerprint. The worst verdict wins, then the highest severity."""
    order = {"block": 0, "warn": 1, "pass": 2, "suppressed": 3}
    merged: dict[str, dict] = {}
    for finding in findings:
        key = finding["fingerprint"]
        current = merged.get(key)
        if current is None:
            merged[key] = dict(finding, tools=[finding["tool"]])
            continue
        current["tools"].append(finding["tool"])
        if order[finding["verdict"]] < order[current["verdict"]]:
            kept_tools = current["tools"]
            merged[key] = dict(finding, tools=kept_tools)
        elif (
            (SEVERITY_ORDER.index(finding["severity"]) if finding["severity"] in SEVERITY_ORDER else -1)
            > (SEVERITY_ORDER.index(current["severity"]) if current["severity"] in SEVERITY_ORDER else -1)
        ):
            current["severity"] = finding["severity"]
    for row in merged.values():
        row["tools"] = sorted(set(row["tools"]))
    return sorted(
        merged.values(),
        key=lambda row: (order[row["verdict"]], row["path"], row["line"]),
    )


def annotate(rows: list[dict]) -> None:
    """GitHub annotations: a warn shows on the pull request, a block fails it."""
    for row in rows:
        if row["verdict"] not in ("warn", "block"):
            continue
        level = "error" if row["verdict"] == "block" else "warning"
        where = f" file={row['path']}" + (f",line={row['line']}" if row["line"] else "")
        tools = "+".join(row["tools"])
        text = (
            f"[{tools}] {row['rule']} ({row['severity']}): {row['message']} "
            f"[{row['fingerprint']}]"
        )
        print(f"::{level}{where}::{text}")


def render(rows: list[dict], policy: dict) -> str:
    counts = {name: 0 for name in ("block", "warn", "suppressed", "pass")}
    for row in rows:
        counts[row["verdict"]] += 1
    lines = [
        "## security gate",
        "",
        f"**{counts['block']} block, {counts['warn']} warn, {counts['suppressed']} suppressed, "
        f"{counts['pass']} pass.** Verdict: " + ("**BLOCK**" if counts["block"] else "**PASS**"),
        "",
        f"Policy: block at `{policy['block_at']}` or above, "
        f"warn at `{policy['warn_at']}` or above. "
        "Verified secrets and fixable CRITICAL CVEs block regardless of this file.",
        "",
        "| verdict | tool | rule | where | severity | fingerprint | why |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for row in rows:
        where = f"`{row['path']}`" + (f":{row['line']}" if row["line"] else "")
        lines.append(
            f"| {row['verdict']} | {'+'.join(row['tools'])} | `{row['rule']}` | {where} "
            f"| {row['severity']} | `{row['fingerprint']}` | {row['why']} |"
        )
    classes: dict[str, int] = {}
    for row in rows:
        name = str(row.get("class") or "")
        if name:
            classes[name] = classes.get(name, 0) + 1
    if classes:
        lines.append("")
        lines.append(
            "Result classes the scans reported: "
            + ", ".join(f"`{name}` {count}" for name, count in sorted(classes.items()))
            + ". The OS-package cap only applies to `os-pkgs`, so this line is how you "
            "see it matching rather than assuming it does."
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    global ROOT
    parser = argparse.ArgumentParser(description="Judge scanner findings against the policy")
    parser.add_argument("--policy", type=Path, help="Path to security-policy.json")
    parser.add_argument("--suppressions", type=Path, help="Path to suppressions.json")
    parser.add_argument("--repo-root", type=Path, help="Caller repository root for source anchors")
    parser.add_argument("--gitleaks", type=Path)
    parser.add_argument("--trufflehog", type=Path)
    parser.add_argument("--semgrep", type=Path)
    parser.add_argument("--trivy", type=Path)
    parser.add_argument("--trivy-image", type=Path)
    parser.add_argument("--zizmor", type=Path)
    parser.add_argument("--actionlint", type=Path)
    parser.add_argument("--json-report", type=Path)
    parser.add_argument("--summary", type=Path)
    args = parser.parse_args(argv)

    if args.repo_root:
        ROOT = args.repo_root.resolve()
    policy_path = args.policy or (
        ROOT / ".gates" / "security-policy.json"
        if (ROOT / ".gates" / "security-policy.json").is_file()
        else Path(__file__).resolve().parent / "default-security-policy.json"
    )
    suppressions_path = args.suppressions or (ROOT / ".gates" / "suppressions.json")

    try:
        policy = load_policy(policy_path)
        suppressions = load_suppressions(policy, suppressions_path)
        findings: list[dict] = []
        if args.gitleaks:
            findings += normalise_gitleaks(args.gitleaks)
        if args.trufflehog:
            findings += normalise_trufflehog(args.trufflehog)
        if args.semgrep:
            findings += normalise_semgrep(args.semgrep)
        if args.trivy:
            findings += normalise_trivy(args.trivy)
        if args.trivy_image:
            findings += normalise_trivy(args.trivy_image, "trivy-image")
        if args.zizmor:
            findings += normalise_zizmor(args.zizmor)
        if args.actionlint:
            findings += normalise_actionlint(args.actionlint, policy)
        rows = collapse(decide(findings, policy, suppressions, date.today()))
    except PolicyError as exc:
        print(f"::error::policy layer cannot decide: {exc}")
        print(f"policy layer cannot decide: {exc}", file=sys.stderr)
        return 2
    except (OSError, json.JSONDecodeError) as exc:
        print(f"::error::scanner output is unreadable: {exc}")
        return 2

    annotate(rows)
    summary = render(rows, policy)
    print(summary)
    if args.summary:
        args.summary.write_text(summary, encoding="utf-8")
    if args.json_report:
        args.json_report.write_text(
            json.dumps(
                {
                    "verdict": "block" if any(r["verdict"] == "block" for r in rows) else "pass",
                    "policy": policy,
                    "findings": rows,
                },
                indent=2,
                default=str,
            )
            + "\n",
            encoding="utf-8",
        )
    return 1 if any(row["verdict"] == "block" for row in rows) else 0


if __name__ == "__main__":
    sys.exit(main())
