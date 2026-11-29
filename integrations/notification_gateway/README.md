# AgentSOC Notification Gateway

This standalone Linux service accepts authenticated AgentSOC envelopes from Shuffle and queues notifications for two configured private Telegram chats. It does not handle approvals or execute a response. The local archive `AgentSOC_Notify_Gateway.zip` supplied the legacy implementation for private ingress, digest handling, SQLite delivery and retry. The archive only accepted dry-run completions. The lifecycle validator in this directory was added against the version-controlled PR #18 producer and the PR #20 policy contract. The exact upgraded VPS source was unavailable for comparison. The archive's host-specific installer and sample recipient values are excluded.

Source archive SHA-256 `6f9c4792cd33ff42f9649a20d03f9bfd07bc163ba7adfd5b8d8e42e5f4c7851a`.

## Compatibility

| Envelope | Supported state and decision |
| --- | --- |
| `proposal.created` | Only Wazuh Level ≥ 8 is queued. Eligible dry-run attack proposals retain their versioned approval buttons. Ineligible proposals enter a digest without controls. |
| `response.queued` | `pending_execution` with approve and `not_verified`. |
| `response.completed` | `runtime_block_verified` with approve and `runtime_verified`. `block_failed` and `action_unknown` with approve and `not_verified`. `rejected` with reject and `not_verified`. |
| `response.expired` | `unblock_pending` with approve and `not_verified`. |
| `response.unblock.completed` | `runtime_unblock_verified` with approve and `runtime_verified`. `unblock_retained` and `unblock_failed` with approve and `not_verified`. |
| `response.reconciliation_required` | `reconciliation_required` with approve and `not_verified`. |

Rows for live responses require `blocked=false` and `traffic_verified=false`. PF table verification is not independent network traffic verification. Legacy dry-run completions accept dry-run, failure, unknown, and rejection states with the matching disposition. PR #20's `authorization=policy`, `actor=service:automatic-response` and `policy_id=lab-containment-v1` must appear together on an approved policy disposition. These notices identify the automatic response and carry no approval buttons. Incoming recipient values are replaced by the two configured private chat IDs.

The gateway reuses the repository's Shuffle formatter and preserves existing `as:` button payloads and Telegram poller compatibility. Updates continue through the external poller or authenticated bridge path. Preserve the real sender, original update ID, callback fields and exact signed bytes. The gateway sends plain text and never polls updates. Two pollers must never compete for the same bot.

## Install and stage

1. From the reviewed revision, stage `integrations/notification_gateway` and the complete `integrations/shuffle/` directory under one root-owned release directory. Keep the `integrations/` paths. Use Python 3.12 or newer. Run `python -m pytest -q tests/test_notification_gateway.py tests/test_telegram_workflow.py` from that checkout. In staging set up a separate network namespace or machine with the private bind address, a dedicated queue, a test bot, and two test private chats.
2. Create the unprivileged service user/group `agentsoc-telegram` if absent. Provision the JSON files with root ownership, group `agentsoc-telegram`, and mode `0640`. The notification config requires a unique, randomly generated URL-safe ingress key of at least 48 characters. The existing poller config supplies its bot token and exactly two numeric private chat IDs as keys under `users`. The sample bridge file shows only the subset this gateway reads. Keep the poller's existing backend URL and callback signing settings in its own configuration. Store real values outside the checkout.
3. Adapt the [systemd template](agentsoc-notify-gateway.service.example) to the reviewed staging release path and secrets. Keep one service process per delivery ledger. The gateway checks its private WireGuard bind. Restrict its port to the authorized Shuffle source with the existing private network ACL or authenticated TLS proxy. Have Shuffle inject `X-AgentSOC-Notify-Key` at its gateway POST step. The AgentSOC-to-Shuffle event ID is an idempotency key, so it cannot substitute for ingress authentication.
4. Use `systemd-analyze verify` on the resulting staging unit and start only that isolated service. Check `GET /health` on the private listener, then verify missing or incorrect ingress keys are rejected. A minimal authenticated level-7 proposal should report `accepted:false` and queue nothing. Test level 8, all five live lifecycle events using sanitized fixtures, legacy dry-run, and PR #20 policy metadata. Stage the poller and check callback round trips from both test chats with AgentSOC in dry-run and live response disabled. [systemd service execution and state directories](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)

Gateway HTTP 200 means the event was committed to the local queue, already known, or filtered. Verify the body and queue state. Telegram acceptance requires `ok=true`, a valid message ID for each recipient, and a corresponding SQLite row. It does not confirm the recipient read the message. The gateway retries known rate limits for the affected recipient. It records timeouts, ambiguous HTTP outcomes, missing acknowledgements, and interrupted sends as unknown. Inspect the receiving chat before authorizing a resend. Never replay an approval to repair notification delivery. Preserve recipient configuration during cutover. If a recipient is removed, its queued deliveries fail closed.

## Upgrade, backup and rollback

Stage the gateway separately from the AgentSOC Docker image and external poller. Confirm the schema and lifecycle matrix against the maintainer's sanitized deployed source before replacement. Capture the current release, unit settings and a consistent SQLite backup. The default queue is `/var/lib/agentsoc-telegram/notification.sqlite3`. Use SQLite's online backup mechanism, such as `sqlite3 /path/to/current.sqlite3 ".backup '/restricted/path/queue-backup.sqlite3'"`, then run `PRAGMA quick_check` on the copy. Keep the state directory local. Never copy only the main database file while WAL writes are active. [SQLite Online Backup API](https://www.sqlite.org/backup.html)

After separate release authorization, pause ingress or retain upstream retries during cutover. Stop the old gateway before starting the new revision with the same delivery ledger and preserved secrets. Keep the old release available. Verify health and delivery with an authorized staging fixture. If rollback is needed, pause incoming live lifecycle envelopes first. Older gateway versions can reject them, and any already queued live deliveries need explicit review. Stop the candidate, restore the prior application and unit, and validate the current ledger against that version. Prefer the current ledger when compatible so deduplication and message IDs are retained. Restoring an older ledger can replay already delivered notices, so reconcile later delivery records before reopening ingress. Keep unknown rows intact.

## Unified live response upgrade

See the [live response release runbook](../../docs/UNIFIED_LIVE_RESPONSE_UX.md) for the default-off Telegram live flags, signed mode and preview binding, database v8, gateway lifecycle ordering, and coordinated rollout/rollback. Stage the complete `integrations/shuffle/` directory with the poller and gateway because the shared formatter now imports sibling modules. Direct Shuffle sends bypass gateway monotonic handling; forward complete live lifecycle envelopes through the upgraded gateway. Preserve existing secrets, databases, ledgers, offsets and broker journal.
