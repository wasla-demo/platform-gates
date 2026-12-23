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


if __name__ == "__main__":
    unittest.main()
