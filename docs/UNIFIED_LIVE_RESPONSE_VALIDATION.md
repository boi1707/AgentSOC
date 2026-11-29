# Unified live response validation

Date: 2026-11-29 (Asia/Bangkok). Dedicated worktree from PR #23; original dirty checkout preserved.

Validated code revision: `d25d77e83cdc8ffcf1f788649d1ffd27c7324267`.
[All five Linux CI jobs passed](https://github.com/boi1707/AgentSOC/actions/runs/46268519214):
Python 3.12, Python 3.14, console, PHP broker, and isolated Docker/runtime/rollback/RC staging.
This final reporting update changes documentation only.

## Actual results

| Check | Result |
| --- | --- |
| Python 3.14 full suite, pinned dependencies, fake PHP broker | 781 passed, 2 failed, 1 skipped (230.88s); failures are existing short-deadline Wazuh retrieval timing tests |
| Python 3.12 full suite, pinned dependencies, fake PHP broker | 782 passed, 1 simulated-clock fixture failure, 1 skipped (218.06s); fixture corrected, all 6 PHP-backed tests then passed |
| Linux CI Python 3.12 full suite | 781 passed, 3 expected skips; Ruff, replay and shell checks passed |
| Linux CI Python 3.14 full suite | 781 passed, 3 expected skips; Ruff, replay and shell checks passed |
| Ruff lint and format | Passed; 102 Python files formatted |
| Frontend typecheck / ESLint / production build | Passed |
| Playwright Chromium | 10 passed in Linux CI (28.7s); 10 passed locally (37.4s), followed by 2 focused fixture/screenshot checks passing |
| PHP broker, fake PF | Passed: scope, revision, ownership, overlap, restart, expiration, suspension and unknown outcome |
| PHP syntax | All five broker PHP files passed |
| Shell syntax | Setup, alert, leak, RC staging and broker scripts passed |
| Offline replay | Passed: 2 alerts, 6 ledger calls; no cloud or SSH |
| Docker runtime / image rollback / RC namespace | Passed in Linux CI: image import smoke check, internal networking, shared backend/worker image, real session/CSRF HTTP, v8 migration, historical image rollback, RC socket/state isolation |
| Actual appliance / Telegram delivery / traffic / reboot | Not executed; operator acceptance required |

The paid-provider test remains disabled. The Linux matrix also skips two PHP protocol cases, which the separate PHP job executes successfully (6 tests passed); the portable local PHP suite passed as well. Local tests use isolated fixtures, disposable SQLite, mock HTTPS transports and a fake PHP PF table. Live response settings in tests do not contact the firewall. Earlier intermediate runs exposed obsolete text assertions and an inherited Playwright route teardown race; both were corrected. Existing timing-sensitive Wazuh retrieval assertions failed locally even in the final sequential Python 3.14 run: the 500ms simulated body-phase test expired in TLS, and the 250ms shared-deadline test expired before issuing a query. Production retrieval behavior and deadline thresholds are unchanged. All four deadline-related cases passed when rerun alone (2.34s), and both full Linux CI matrices passed without changing retrieval code or thresholds. The final pinned Python suites run sequentially. On Windows the launcher preloads sqlite3 and uses pytest `--capture=sys` with a PTY to avoid local DLL/import and subprocess handle issues. No production credentials, configuration or data were used.

Linux CI on the initial implementation passed both full Python matrix jobs and the PHP broker job. It identified a missing shared-module COPY in the external-service image and a browser fixture registration race; both are corrected, with an additional main-image import smoke check. The local PHP admission fixture now advances its simulated worker clock after the real API timestamp. The corrected revision passed all five CI jobs; no CI blocker remains. The main and external images include the complete shared helper package.

## Validation commands

```text
python -m pip install -r requirements-dev.lock
python -c "import sqlite3,pytest; raise SystemExit(pytest.main(['-q','--capture=sys','--tb=short']))"
python -m ruff check src scripts tests integrations
python -m ruff format --check src scripts tests integrations
npm ci --ignore-scripts
npm run typecheck
npm run lint
npm run build
npm run test:e2e
python -m scripts.replay
bash -n scripts/setup.sh scripts/send_test_alert.sh scripts/check_leaks.sh scripts/validate_rc_staging.sh integrations/pfsense/agentsoc_lease_broker integrations/pfsense/appliance-preflight.sh
php -l integrations/pfsense/<each PHP file>
php integrations/pfsense/test_lease_broker.php
```

For PHP-backed Python tests set `AGENTSOC_TEST_PHP` to the local PHP binary and, for the portable Windows fixture, `AGENTSOC_TEST_PHP_EXTENSION_DIR` to its extension directory. PHP runs with the PDO SQLite extension against a temporary fake PF table. No production PF command is issued.

## Coverage and remaining acceptance

New regressions cover standard/manual live policy, signed mode and fingerprint, cross-channel races, one action/lease, default denial, viewer/disabled/unknown users, groups, cross-thread access, expired/rejected/modified intents, changed firewall identity, unavailable readiness, expired acceptance, invalid provenance and protected sources. Poller tests exercise the real signed backend ingress, explicit opt-in and separate worker queue. Lifecycle tests cover producer sequence, reversed expiry/removal, duplicates, concurrent claims, two independent recipients, rate-limit retry, restart/unknown sends, legacy partial order and later reconciliation. Traffic records check target/lease scope, timestamps, idempotency and secret redaction. Browser regressions cover duration, countdown, backend refresh, draft/history persistence and selected confirmation.

Remaining actual acceptance: authorized short live leases from both channels/policies, both Telegram recipient message IDs including deliberately delayed notifications, independent baseline/interruption/recovery evidence, operator-reviewed ruleset reacceptance and certificate failure drills, outstanding-lease cleanup during admission suspension, and appliance reboot/startup review. This PR does not configure production startup or implement automated traffic probes. See [rollout, security review, migration and acceptance runbook](UNIFIED_LIVE_RESPONSE_UX.md).

## Changed files

- `.env.example`
- `Dockerfile`
- `README.md`
- `docs/UNIFIED_COPILOT.md`
- `docs/UNIFIED_LIVE_RESPONSE_UX.md`
- `docs/UNIFIED_LIVE_RESPONSE_VALIDATION.md`
- `frontend/e2e/assistant.spec.ts`
- `frontend/e2e/response-lifecycle.spec.ts`
- `frontend/src/AssistantPanel.tsx`
- `frontend/src/ResponseLifecycle.tsx`
- `frontend/src/style.css`
- `integrations/notification_gateway/README.md`
- `integrations/notification_gateway/notify_gateway.py`
- `integrations/rc_staging/Dockerfile`
- `integrations/shuffle/WORKFLOWS.md`
- `integrations/shuffle/agentsoc_bridge.py`
- `integrations/shuffle/lifecycle.py`
- `integrations/shuffle/response_labels.py`
- `integrations/telegram_poller/README.md`
- `integrations/telegram_poller/bridge.example.json`
- `integrations/telegram_poller/poller.py`
- `scripts/migration_lab.py`
- `scripts/validate_docker.py`
- `src/api/assistant.py`
- `src/api/copilot.py`
- `src/copilot.py`
- `src/copilot_actions.py`
- `src/managed_response.py`
- `src/migrations.py`
- `src/pfsense_broker.py`
- `src/settings.py`
- `src/storage.py`
- `src/telegram_response.py`
- `src/traffic_evidence.py`
- `tests/test_assistant_control.py`
- `tests/test_copilot_staging.py`
- `tests/test_integrated_release_candidate.py`
- `tests/test_lifecycle_ordering.py`
- `tests/test_live_copilot_broker.py`
- `tests/test_migration_readiness.py`
- `tests/test_notification_gateway.py`
- `tests/test_telegram_workflow.py`
- `tests/test_unified_live_ux.py`
- `tests/test_vt_sha256.py`
- `tests/test_wazuh_retrieval.py`
