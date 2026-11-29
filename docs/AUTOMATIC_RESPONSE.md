# Policy-governed automatic containment

AgentSOC defaults to `AUTO_RESPONSE_MODE=disabled`, `RESPONSE_MODE=dry-run` and `PFSENSE_LIVE_ENABLED=0`. Leave production settings at those values for this review.

## Admission and execution

The investigation worker evaluates policy in the same SQLite transaction that commits a completed run. Only a current, non-replay worker run can enter this path. The LLM's grounded attack recommendation is one prerequisite. The server independently checks current source and destination, the exact analyst-reviewed rule allowlist, network severity, and original received evidence. An alert's prose, conversational turns, and historical or retrieved-only context confer no authority.

The initial policy is scoped to the existing broker lab source `10.100.27.10` and destination `172.22.50.10`. Protected networks and the gateway guard still apply. At least two cited original network alerts with distinct valid source timestamps must match that direction, an approved rule ID, and level 12 or the configured high-severity threshold, whichever is higher. The timestamps and receipt times must be within the previous five minutes and no later than the run cutoff. Distinct observations are not independent sensor corroboration. The review of allowlisted rules and trusted ingest provenance is part of deployment acceptance.

Configuration is supplied to both API and worker through the existing environment mechanism.

| Setting | Default | Contract |
| --- | --- | --- |
| `AUTO_RESPONSE_MODE` | `disabled` | `dry-run` needs global dry-run and live analysis. `pfsense` needs the existing explicit live mode, live flag, verified broker acceptance and current worker readiness. Demo and SSH are unavailable to this policy. |
| `AUTO_RESPONSE_RULE_IDS` | empty | Explicit comma-separated list of 1–32 distinct numerical Wazuh rule IDs for reviewed network detections. An empty list prevents enabling the policy. |
| `AUTO_RESPONSE_TTL_SECONDS` | `120` | 5–300 seconds, capped by `PFSENSE_BLOCK_TTL_SECONDS`. |
| `AUTO_RESPONSE_MIN_CONFIDENCE` | `0.95` | Between 0.95 and 1 inclusive. If global confidence is higher, the higher limit applies. |

If policy fails or the broker is unavailable, the case remains in manual review. Dry-run records a policy decision without creating or calling a lease. Live admission creates one action per case and one bound lease. The actor is `service:automatic-response`, a reserved non-login identity. No human approval or Copilot intent is synthesized. Schema v7 adds an append-only policy decision table linked to the existing actions and leases. The existing lease's authorizing-principal field may contain the service identity while the action's human approval columns remain null.

Before activation the managed worker rechecks fresh evidence, policy fingerprint, expiry, service identity, broker identity and ruleset. Changes to policy prevent previously queued work from activating. The existing worker and appliance watchdog retain cleanup responsibility for owned leases after admission is suspended. An unresolved ownership conflict requires reconciliation. Runtime membership verification concerns the PF table. `blocked` and `traffic_verified` remain false for broker actions unless a separate contract establishes actual enforcement.

## Notifications and case mirroring

The policy path uses the existing event IDs, outbox retries, and per-`(event_id, chat_id)` fan-out. The live path publishes `response.queued`, `response.completed`, `response.expired`, `response.unblock.completed`, and `response.reconciliation_required` according to the same managed lease outcomes. Dry-run publishes a completed report. Only reviewable manual proposals include approval controls. Web and authenticated Telegram inquiry display the recorded policy reason and action state. TheHive updates the existing mirrored case and preserves the stored verdict.

The external Notification Gateway is reported to accept these event names. This repository retains the schema-v1 fields and `decision=approve` wire disposition for compatibility. Policy events add `authorization=policy`, `actor=service:automatic-response`, and `policy_id=lab-containment-v1` to distinguish service decisions from human approvals. Validate that the external gateway permits and forwards those fields. Update its external Shuffle formatter separately if it uses a copied helper or a custom formatter. Confirm that each of the two Telegram recipients has its own receipt and deduplication state. AgentSOC's successful webhook submission verifies gateway acceptance only.

## Staging acceptance and rollback

1. Use a separate Compose project, disposable SQLite and staging-only integrations. Run migration and verify preserved incidents, verdicts and manual records. Leave the broker unarmed. Start with `RESPONSE_MODE=dry-run`, `PFSENSE_LIVE_ENABLED=0` and `AUTO_RESPONSE_MODE=disabled`.
2. Enable the dry-run policy with a staged rule allowlist. Run `python -m pytest -q tests/test_automatic_response.py tests/test_live_copilot_broker.py`. Use isolated recorded provider responses and disposable telemetry to compare eligible decisions, benign and incomplete alerts, misleading alert text, duplicate IDs, protected targets, stale timestamps and manual review. Confirm dry-run makes no firewall writes.
3. Verify queue, expiry, ambiguous create recovery, and deduplication in the simulated protocol path. Inspect Web and private Telegram state, the two independent Telegram delivery receipts and the same TheHive case ID in actual isolated integration staging. Real appliance acceptance requires separate authorization and the [Lease Broker runbook](../integrations/pfsense/README.md). This PR does not arm the appliance.
4. To stop new automatic admission, set `AUTO_RESPONSE_MODE=disabled`. In an armed lab, also suspend broker admission and switch AgentSOC to dry-run while preserving the broker watchdog, mTLS mounts and cleanup worker. Wait for all owned actions to be removed and verify traffic recovery independently. Preserve the v7 database, response audit and broker journal. After verifying cleanup, test the previous matching images against a SQLite backup and restore the prior external bridge configuration if it changed. Earlier images cannot reconcile live automatic receipts.
