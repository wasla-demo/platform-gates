# platform-gates

Central, locked **Dark Factory** reusable workflow engine (`workflow_call`) for multi-repo and multi-company onboarding.

## Why Centralize?
- **One engine, zero drift:** `engine/policy.py`, `engine/pins.py`, `engine/pins.json`, and `engine/semgrep-pinned-rules.yml` live in one locked repository. Application repositories never copy the gate engine — they call it in ~20 lines.
- **Tamper-proof by architecture:** Even on a pull request to an app repo, `policy.py` and `pins.py` are checked out directly from `platform-gates` (never from the untrusted PR).
- **Trivy Public ECR rate-limit fix:** `trivy-db` is cached in GitHub Actions cache keyed by its exact immutable SHA-256 digest, reused offline between JSON and SARIF passes (`--skip-db-update --offline-scan`), and retried with exponential backoff on cold cache misses.

## Tiers

| Workflow | Target | Scanners & Checks |
|---|---|---|
| `tier-1.yml` | Production critical apps | Gitleaks + TruffleHog + Semgrep + Trivy FS + Trivy Image + Zizmor/Actionlint + Pins + Fail-Closed Policy + SARIF |
| `tier-2.yml` | Standard APIs / services | Gitleaks + TruffleHog + Semgrep + Trivy FS + Zizmor/Actionlint + Pins + Fail-Closed Policy + SARIF |
| `tier-3.yml` | Static sites / docs (<60s) | Gitleaks + TruffleHog + Zizmor/Actionlint + Fail-Closed Policy + SARIF |

See [examples/](examples/) for ready-to-drop SHA-pinned caller workflows (no floating `@main`, no `secrets: inherit`), or generate them automatically with `dark-factory-installer`:

```bash
./dark-factory onboard \
  --repo my-company/payments-api \
  --tier 2 \
  --central-gate-repo wasla-demo/platform-gates \
  --central-gate-ref 090e543d141d368767fb324bb0043d32cb2b2e94 \
  --codeowner @team-lead
```

## Verification

```bash
python3 -m unittest discover -s tests -v
python3 engine/pins.py --pins-file engine/pins.json --repo-root "$PWD" check
```
