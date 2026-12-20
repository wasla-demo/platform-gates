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
                    "Raw": "ghp_fakeverifiedsecret000000000000000000",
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


if __name__ == "__main__":
    unittest.main()
