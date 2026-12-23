"""Verification suite for platform-gates workflows and central decision engine."""

from __future__ import annotations

import json
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS_DIR = ROOT / ".github" / "workflows"
SHA_PIN_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*@[0-9a-f]{40}$")


class TestWorkflowHardening(unittest.TestCase):
    def test_all_workflows_are_valid_yaml(self) -> None:
        files = sorted(WORKFLOWS_DIR.glob("*.yml"))
        self.assertGreaterEqual(len(files), 5)
        for wf in files:
            res = subprocess.run(
                ["ruby", "-ryaml", "-e", "YAML.load_file(ARGV[0])", str(wf)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, f"{wf.name}: {res.stderr}")

    def test_every_action_is_sha_pinned_and_checkouts_disable_persist_credentials(self) -> None:
        for wf in sorted(WORKFLOWS_DIR.glob("*.yml")):
            text = wf.read_text(encoding="utf-8")
            for match in re.finditer(r"^\s*-?\s*uses:\s*([^\s#]+)", text, re.M):
                ref = match.group(1)
                if ref.startswith("./.github/workflows/"):
                    self.assertTrue((ROOT / ref[2:]).is_file(), f"Missing local workflow {ref}")
                else:
                    self.assertRegex(
                        ref,
                        SHA_PIN_RE,
                        f"{wf.name} contains unpinned action: {ref}",
                    )
            # Every actions/checkout block must include persist-credentials: false
            checkout_count = len(re.findall(r"uses:\s*actions/checkout@", text))
            persist_false_count = len(re.findall(r"persist-credentials:\s*false", text))
            self.assertEqual(
                checkout_count,
                persist_false_count,
                f"{wf.name}: {checkout_count} checkout(s) vs {persist_false_count} persist-credentials: false",
            )

    def test_trivy_cache_and_retry_present(self) -> None:
        sg = (WORKFLOWS_DIR / "security-gate.yml").read_text(encoding="utf-8")
        self.assertIn("trivy-db-${{ steps.pin.outputs.digest }}", sg)
        self.assertIn("--skip-db-update", sg)
        self.assertIn("--offline-scan", sg)
        self.assertIn("retrying in", sg)

    def test_no_reserved_docker_cli_env_var_collision(self) -> None:
        # DOCKER_CONTEXT is reserved by the Docker CLI to select a builder/daemon context;
        # setting it to "." breaks `docker build` with `ERROR: no builder "." found`.
        for wf in sorted(WORKFLOWS_DIR.glob("*.yml")):
            text = wf.read_text(encoding="utf-8")
            self.assertNotRegex(
                text,
                r"^\s*DOCKER_CONTEXT\s*:",
                f"{wf.name} sets reserved Docker CLI env var DOCKER_CONTEXT",
            )

    def test_trivy_image_sarif_does_not_mount_cache_readonly(self) -> None:
        # Trivy `image` opens fanal/fanal.db (BoltDB) read-write even with --offline-scan.
        sg = (WORKFLOWS_DIR / "security-gate.yml").read_text(encoding="utf-8")
        image_section = sg.split("\n  image:\n", 1)[1].split("\n  workflows:\n", 1)[0]
        self.assertNotIn("/trivy-cache:ro", image_section)

    def test_examples_never_use_floating_main_or_secrets_inherit(self) -> None:
        examples_dir = ROOT / "examples"
        files = sorted(examples_dir.glob("*.yml"))
        self.assertGreaterEqual(len(files), 3)
        for ex in files:
            text = ex.read_text(encoding="utf-8")
            self.assertNotIn("@main", text, f"{ex.name} must pin a 40-char SHA, not @main")
            self.assertNotRegex(
                text,
                r"^\s*gates_ref:\s*main\b",
                f"{ex.name} must pin a 40-char SHA in gates_ref, not main",
            )
            self.assertNotIn(
                "secrets: inherit",
                text,
                f"{ex.name} must never use secrets: inherit",
            )


class TestCentralEngine(unittest.TestCase):
    def test_pins_check_and_value(self) -> None:
        chk = subprocess.run(
            [
                "python3",
                str(ROOT / "engine" / "pins.py"),
                "--pins-file",
                str(ROOT / "engine" / "pins.json"),
                "--repo-root",
                str(ROOT),
                "check",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(chk.returncode, 0, chk.stderr)

        val = subprocess.run(
            [
                "python3",
                str(ROOT / "engine" / "pins.py"),
                "--pins-file",
                str(ROOT / "engine" / "pins.json"),
                "value",
                "--name",
                "trivy-db",
            ],
            capture_output=True,
            text=True,
        )
        self.assertEqual(val.returncode, 0, val.stderr)
        self.assertIn("@sha256:", val.stdout)

    def test_policy_passes_clean_and_blocks_verified_secret(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            (d / "gitleaks.json").write_text("[]", encoding="utf-8")
            (d / "trufflehog.jsonl").write_text("", encoding="utf-8")
            (d / "zizmor.json").write_text("[]", encoding="utf-8")
            (d / "actionlint.json").write_text("[]", encoding="utf-8")

            clean = subprocess.run(
                [
                    "python3",
                    str(ROOT / "engine" / "policy.py"),
                    "--repo-root",
                    str(d),
                    "--policy",
                    str(ROOT / "engine" / "default-security-policy.json"),
                    "--gitleaks",
                    str(d / "gitleaks.json"),
                    "--trufflehog",
                    str(d / "trufflehog.jsonl"),
                    "--zizmor",
                    str(d / "zizmor.json"),
                    "--actionlint",
                    str(d / "actionlint.json"),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(clean.returncode, 0, clean.stdout + clean.stderr)

            # Inject a verified live secret -> must HARD BLOCK (exit 1)
            verified_hit = json.dumps(
                {
                    "DetectorName": "GitHub",
                    "Verified": True,
                    "Raw": "ghp_" + "fake0" * 8,
                    "SourceMetadata": {"Data": {"Git": {"file": "app/config.py", "line": 4}}},
                }
            )
            (d / "trufflehog.jsonl").write_text(verified_hit + "\n", encoding="utf-8")
            blocked = subprocess.run(
                [
                    "python3",
                    str(ROOT / "engine" / "policy.py"),
                    "--repo-root",
                    str(d),
                    "--policy",
                    str(ROOT / "engine" / "default-security-policy.json"),
                    "--gitleaks",
                    str(d / "gitleaks.json"),
                    "--trufflehog",
                    str(d / "trufflehog.jsonl"),
                    "--zizmor",
                    str(d / "zizmor.json"),
                    "--actionlint",
                    str(d / "actionlint.json"),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(blocked.returncode, 1, blocked.stdout + blocked.stderr)

    def test_polyglot_semgrep_rulepacks_valid_and_cover_all_languages(self) -> None:
        rules_dir = ROOT / "engine" / "rules"
        files = sorted(rules_dir.glob("*.yml"))
        self.assertGreaterEqual(len(files), 3)
        langs_seen: set[str] = set()
        rule_count = 0
        for rf in files:
            res = subprocess.run(
                [
                    "ruby",
                    "-ryaml",
                    "-rjson",
                    "-e",
                    "puts JSON.generate(YAML.load_file(ARGV[0]))",
                    str(rf),
                ],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, f"{rf.name}: {res.stderr}")
            doc = json.loads(res.stdout)
            rules = doc.get("rules") or []
            self.assertGreater(len(rules), 0, f"{rf.name} has no rules")
            for rule in rules:
                for key in ("id", "message", "severity", "languages"):
                    self.assertIn(key, rule, f"{rf.name}: rule missing {key}")
                langs_seen.update(rule["languages"])
                rule_count += 1
        for required_lang in ("rust", "javascript", "typescript", "python", "dockerfile"):
            self.assertIn(required_lang, langs_seen, f"Missing rule coverage for {required_lang}")
        self.assertGreaterEqual(rule_count, 25)

    def test_holdout_gate_keeps_token_out_of_build_job(self) -> None:
        hg = (WORKFLOWS_DIR / "holdout-gate.yml").read_text(encoding="utf-8")
        build_section = hg.split("\n  build-image:\n", 1)[1].split("\n  run-holdout:\n", 1)[0]
        self.assertNotIn("HOLDOUT_TOKEN", build_section)
        self.assertIn("HOLDOUT_TOKEN", hg.split("\n  run-holdout:\n", 1)[1])

    def test_policy_maps_polyglot_categories(self) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location("pg_policy", ROOT / "engine" / "policy.py")
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        cats = dict((k, v) for k, v, _ in mod.CATEGORIES)
        self.assertEqual(cats.get("sql-template-injection"), "code.sqli")
        self.assertEqual(cats.get("sql-format-injection"), "code.sqli")
        self.assertEqual(cats.get("tls-danger-accept-invalid-certs"), "code.tls-disabled")
        self.assertEqual(cats.get("tls-reject-unauthorized-false"), "code.tls-disabled")
        self.assertEqual(cats.get("child-process-exec"), "code.cmdi")
        self.assertEqual(cats.get("command-shell-injection"), "code.cmdi")
        self.assertEqual(cats.get("react-dangerously-set-innerhtml"), "code.xss")

    def test_deploy_gate_covers_all_providers_and_enforces_hygiene(self) -> None:
        dg_path = WORKFLOWS_DIR / "deploy-gate.yml"
        self.assertTrue(dg_path.is_file(), "deploy-gate.yml missing")
        text = dg_path.read_text(encoding="utf-8")

        res = subprocess.run(
            ["ruby", "-ryaml", "-rjson", "-e", "puts JSON.generate(YAML.load_file(ARGV[0]))", str(dg_path)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, f"Invalid YAML in deploy-gate.yml: {res.stderr}")
        doc = json.loads(res.stdout)
        jobs = doc.get("jobs") or {}

        for expected_job in (
            "build-and-attest",
            "deploy-ssh-docker",
            "deploy-aws",
            "deploy-gcp",
            "deploy-digitalocean",
            "deploy-kubernetes",
            "deploy-coolify",
            "deploy-cloudflare",
            "deploy-webhook",
            "probe-live",
            "alert-on-failure",
        ):
            self.assertIn(expected_job, jobs, f"Missing job {expected_job} in deploy-gate.yml")
            self.assertIn("permissions", jobs[expected_job], f"Missing permissions in {expected_job}")
            self.assertIn("timeout-minutes", jobs[expected_job], f"Missing timeout-minutes in {expected_job}")

        self.assertNotIn("secrets: inherit", text)
        self.assertNotIn("StrictHostKeyChecking=no", text)
        self.assertIn("StrictHostKeyChecking=yes", text)
        self.assertIn("persist-credentials: false", text)

        # Every uses: line must be pinned to a full 40-char commit SHA.
        for match in re.finditer(r"uses:\s*([^\s#]+)", text):
            ref = match.group(1)
            self.assertRegex(ref, r"@[0-9a-f]{40}$", f"Unpinned action ref in deploy-gate.yml: {ref}")

        # Verify no ${{ ... }} template interpolation directly inside run: blocks.
        for job_name, job_cfg in jobs.items():
            for step in job_cfg.get("steps") or []:
                run_script = step.get("run") or ""
                self.assertNotIn(
                    "${{",
                    run_script,
                    f"Template expression found inside run: in {job_name}/{step.get('name', '?')}",
                )

    def test_deploy_examples_are_pinned_and_safe(self) -> None:
        examples_dir = ROOT / "examples"
        expected_examples = (
            "deploy-ssh-vps.yml",
            "deploy-aws-ecs.yml",
            "deploy-gcp-cloudrun.yml",
            "deploy-kubernetes.yml",
            "deploy-cloudflare.yml",
            "deploy-coolify.yml",
            "deploy-webhook.yml",
        )
        for name in expected_examples:
            path = examples_dir / name
            self.assertTrue(path.is_file(), f"Missing example {name}")
            content = path.read_text(encoding="utf-8")
            self.assertNotIn("secrets: inherit", content, f"{name} must not use secrets: inherit")
            self.assertNotIn("@main", content, f"{name} must not use floating @main")
            self.assertRegex(
                content,
                r"deploy-gate\.yml@[0-9a-f]{40}",
                f"{name} must pin deploy-gate.yml to a 40-char SHA",
            )

    def test_pr_governance_engine_policies_and_overrides(self) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location("pr_gov", ROOT / "engine" / "pr_governance.py")
        assert spec is not None and spec.loader is not None
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)

        # Clean AI PR passes and gets ai/generated + size/XS + area/backend
        ok = mod.evaluate_pr(
            title="feat(api): add health endpoint",
            body="Summary: Adds /health JSON endpoint.\n\nCloses #42",
            head_ref="ai/42-health-endpoint",
            author="acme-df-coder[bot]",
            labels=[],
            files=[{"filename": "src/main.py", "status": "added", "additions": 20, "deletions": 2, "patch": "+def health():\n+    return {'ok': True}"}],
        )
        self.assertTrue(ok["passed"])
        self.assertIn("ai/generated", ok["labels_to_add"])
        self.assertIn("size/XS", ok["labels_to_add"])
        self.assertIn("area/backend", ok["labels_to_add"])

        # Bad title, bad branch, missing issue, empty description -> blocked
        bad = mod.evaluate_pr(
            title="update stuff",
            body="<!-- template comment -->",
            head_ref="patch1",
            author="alice",
            labels=[],
            files=[],
        )
        self.assertFalse(bad["passed"])
        failed_ids = {c["id"] for c in bad["checks"] if c["status"] == "fail"}
        self.assertEqual(failed_ids, {"conventional-title", "branch-name", "linked-issue", "pr-description"})

        # Missing issue passes with override/no-issue
        ov_issue = mod.evaluate_pr(
            title="fix: urgent typo correction",
            body="Fixes a critical typo in production config output.",
            head_ref="fix/typo",
            author="alice",
            labels=["override/no-issue"],
            files=[{"filename": "app/main.py", "status": "modified", "additions": 1, "deletions": 1, "patch": "+x = 2"}],
        )
        self.assertTrue(ov_issue["passed"])

        # Blast radius blocks >800 lines, override allows it
        big_file = [{"filename": "src/big.ts", "status": "modified", "additions": 900, "deletions": 10, "patch": ""}]
        big_blocked = mod.evaluate_pr(
            title="feat: big change",
            body="Implements major feature module cleanly. Closes #7",
            head_ref="feat/big",
            author="alice",
            labels=[],
            files=big_file,
        )
        self.assertFalse(big_blocked["passed"])
        self.assertEqual(big_blocked["size_label"], "size/XL")
        big_override = mod.evaluate_pr(
            title="feat: big change",
            body="Implements major feature module cleanly. Closes #7",
            head_ref="feat/big",
            author="alice",
            labels=["override/allow-large-pr"],
            files=big_file,
        )
        self.assertTrue(big_override["passed"])

        # Anti-tamper blocks added suppression & deleted test file, override allows
        bypass_token = "no" + "semgrep"
        tamper = mod.evaluate_pr(
            title="fix: quiet scanner",
            body="Adjusts helper validation and keeps service green. Closes #9",
            head_ref="fix/quiet",
            author="acme-df-coder[bot]",
            labels=[],
            files=[
                {"filename": "src/app.py", "status": "modified", "additions": 1, "deletions": 0, "patch": f"+eval(x)  # {bypass_token}"},
                {"filename": "tests/test_auth.py", "status": "removed", "additions": 0, "deletions": 50, "patch": ""},
            ],
        )
        self.assertFalse(tamper["passed"])
        tamper_override = mod.evaluate_pr(
            title="fix: quiet scanner",
            body="Adjusts helper validation and keeps service green. Closes #9",
            head_ref="fix/quiet",
            author="acme-df-coder[bot]",
            labels=["override/allow-suppression"],
            files=[{"filename": "src/app.py", "status": "modified", "additions": 1, "deletions": 0, "patch": f"+eval(x)  # {bypass_token}"}],
        )
        self.assertTrue(tamper_override["passed"])

        # Dependabot exempt from issue/size/description
        dep = mod.evaluate_pr(
            title="chore(deps): bump requests from 2.31 to 2.32",
            body="",
            head_ref="dependabot/pip/requests-2.32",
            author="dependabot[bot]",
            labels=[],
            files=[{"filename": "requirements.txt", "status": "modified", "additions": 1, "deletions": 1, "patch": ""}],
        )
        self.assertTrue(dep["passed"])
        self.assertTrue(dep["dependabot"])
        self.assertIn("area/deps", dep["labels_to_add"])

    def test_pr_governance_workflow_and_example_hardened(self) -> None:
        wf_path = WORKFLOWS_DIR / "pr-governance-gate.yml"
        ex_path = ROOT / "examples" / "caller-pr-governance.yml"
        self.assertTrue(wf_path.is_file())
        self.assertTrue(ex_path.is_file())
        wf_text = wf_path.read_text(encoding="utf-8")
        ex_text = ex_path.read_text(encoding="utf-8")
        self.assertIn("persist-credentials: false", wf_text)
        self.assertNotIn("secrets: inherit", wf_text)
        self.assertRegex(ex_text, r"pr-governance-gate\.yml@[0-9a-f]{40}")
        res = subprocess.run(
            ["ruby", "-ryaml", "-rjson", "-e", "puts JSON.generate(YAML.load_file(ARGV[0]))", str(wf_path)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        doc = json.loads(res.stdout)
        for job_name, job_cfg in (doc.get("jobs") or {}).items():
            for step in job_cfg.get("steps") or []:
                self.assertNotIn("${{", step.get("run") or "", f"Template injection in {job_name}")

    def test_project_sync_workflow_and_example_hardened(self) -> None:
        wf_path = WORKFLOWS_DIR / "project-sync.yml"
        ex_path = ROOT / "examples" / "caller-project-sync.yml"
        self.assertTrue(wf_path.is_file())
        self.assertTrue(ex_path.is_file())
        wf_text = wf_path.read_text(encoding="utf-8")
        ex_text = ex_path.read_text(encoding="utf-8")
        self.assertNotIn("secrets: inherit", wf_text)
        self.assertNotIn("pull_request_target", wf_text)
        self.assertNotIn("pull_request_target", ex_text)
        self.assertRegex(ex_text, r"project-sync\.yml@[0-9a-f]{40}")
        res = subprocess.run(
            ["ruby", "-ryaml", "-rjson", "-e", "puts JSON.generate(YAML.load_file(ARGV[0]))", str(wf_path)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        doc = json.loads(res.stdout)
        for job_name, job_cfg in (doc.get("jobs") or {}).items():
            self.assertIn("permissions", job_cfg)
            self.assertIn("timeout-minutes", job_cfg)
            for step in job_cfg.get("steps") or []:
                self.assertNotIn("${{", step.get("run") or "", f"Template injection in {job_name}")

    def test_audit_regressions_policy_pr_gov_deploy_and_examples(self) -> None:
        import importlib.util

        # 1. policy.classify() matches real prefixed Semgrep IDs & collapse() handles unknown severity
        pspec = importlib.util.spec_from_file_location("pg_pol_reg", ROOT / "engine" / "policy.py")
        assert pspec is not None and pspec.loader is not None
        pmod = importlib.util.module_from_spec(pspec)
        pspec.loader.exec_module(pmod)
        self.assertEqual(pmod.classify("js.security.audit.sql-template-injection")[0], "code.sqli")
        self.assertEqual(pmod.classify("rust.security.audit.sql-format-injection")[0], "code.sqli")
        self.assertEqual(pmod.classify("src.platform-gates.engine.rules.tls-reject-unauthorized-false")[0], "code.tls-disabled")
        collapsed = pmod.collapse([
            {"tool": "trivy", "rule": "R1", "path": "a", "line": 1, "severity": "unknown", "verdict": "warn", "fingerprint": "fp1", "message": "m", "why": "w"},
            {"tool": "semgrep", "rule": "R1", "path": "a", "line": 1, "severity": "high", "verdict": "warn", "fingerprint": "fp1", "message": "m", "why": "w"},
        ])
        self.assertEqual(collapsed[0]["severity"], "high")

        # 2. pr_governance rejects dependabot branch spoofing & HTML-comment ticket bypass
        gspec = importlib.util.spec_from_file_location("pg_gov_reg", ROOT / "engine" / "pr_governance.py")
        assert gspec is not None and gspec.loader is not None
        gmod = importlib.util.module_from_spec(gspec)
        gspec.loader.exec_module(gmod)
        spoof = gmod.evaluate_pr(
            title="chore(deps): spoofed PR",
            body="<!-- Closes #99 -->\nJust trying to skip checks without a real ticket.",
            head_ref="dependabot/fake-bypass",
            author="alice",
            labels=[],
            files=[{"filename": "src/app.py", "status": "modified", "additions": 10, "deletions": 0, "patch": "+x=1"}],
        )
        self.assertFalse(spoof["dependabot"])
        self.assertFalse(spoof["passed"])

        # 3. deploy-gate.yml probe-live depends on build-and-attest & ssh-docker has packages: read
        dg = (WORKFLOWS_DIR / "deploy-gate.yml").read_text(encoding="utf-8")
        probe_sec = dg.split("\n  probe-live:\n", 1)[1].split("\n  alert-on-failure:\n", 1)[0]
        self.assertIn("- build-and-attest", probe_sec)
        ssh_sec = dg.split("\n  deploy-ssh-docker:\n", 1)[1].split("\n  deploy-aws:\n", 1)[0]
        self.assertIn("packages: read", ssh_sec)

        # 4. Every tier caller example declares actions: read and pins a valid commit containing the file
        for ex in sorted((ROOT / "examples").glob("caller-*.yml")):
            txt = ex.read_text(encoding="utf-8")
            if any(t in txt for t in ("tier-1.yml", "tier-2.yml", "tier-3.yml")):
                self.assertIn("actions: read", txt, f"{ex.name} missing actions: read")
            for m in re.finditer(r"uses:\s*[^/]+/[^/]+/([^@]+)@([0-9a-f]{40})", txt):
                rel_wf, sha = m.group(1), m.group(2)
                if sha == "0" * 40:
                    continue
                if subprocess.run(["git", "-C", str(ROOT), "cat-file", "-t", sha], capture_output=True).returncode != 0:
                    continue
                chk = subprocess.run(["git", "-C", str(ROOT), "cat-file", "-e", f"{sha}:{rel_wf}"], capture_output=True)
                self.assertEqual(chk.returncode, 0, f"{ex.name} pins {sha} which lacks {rel_wf}")

        # 5. All deploy examples pin a commit that contains deploy-gate.yml
        for ex in sorted((ROOT / "examples").glob("deploy-*.yml")):
            txt = ex.read_text(encoding="utf-8")
            for m in re.finditer(r"uses:\s*[^/]+/[^/]+/([^@]+)@([0-9a-f]{40})", txt):
                rel_wf, sha = m.group(1), m.group(2)
                if sha == "0" * 40:
                    continue
                if subprocess.run(["git", "-C", str(ROOT), "cat-file", "-t", sha], capture_output=True).returncode != 0:
                    continue
                chk = subprocess.run(["git", "-C", str(ROOT), "cat-file", "-e", f"{sha}:{rel_wf}"], capture_output=True)
                self.assertEqual(chk.returncode, 0, f"{ex.name} pins {sha} which lacks {rel_wf}")

    def test_private_gates_read_token_wired_across_workflows(self) -> None:
        for wf_name in ("security-gate.yml", "pr-governance-gate.yml", "tier-1.yml", "tier-2.yml", "tier-3.yml"):
            txt = (WORKFLOWS_DIR / wf_name).read_text(encoding="utf-8")
            self.assertIn("GATES_READ_TOKEN:", txt, f"{wf_name} missing optional GATES_READ_TOKEN")
        for wf_name in ("security-gate.yml", "pr-governance-gate.yml"):
            txt = (WORKFLOWS_DIR / wf_name).read_text(encoding="utf-8")
            self.assertIn("token: ${{ secrets.GATES_READ_TOKEN || github.token }}", txt, f"{wf_name} missing checkout token fallback")
            # Ensure every gates_repo checkout passes the fallback token
            self.assertEqual(
                txt.count("repository: ${{ inputs.gates_repo }}"),
                txt.count("token: ${{ secrets.GATES_READ_TOKEN || github.token }}"),
                f"{wf_name} has a gates_repo checkout without GATES_READ_TOKEN fallback",
            )


if __name__ == "__main__":
    unittest.main()
