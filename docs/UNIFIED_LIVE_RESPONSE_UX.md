# Unified live Copilot response release

Base: PR #23, `3e39e2d2b72646207808c68df51ce370df0351ee`.
Branch: `feat/unified-live-copilot-response-ux`. No deployment or appliance access is part of this change.

The production incident `f0bedc1db6cb47bb846c39a2d4f2931f`, action 3, lease
`610d5c77839943b981579bac682be2c0` is historical operator-reported acceptance.
It is not a result of development tests. No historical traffic evidence is backfilled.

## Configuration and human approval

Defaults remain dry-run and automatic response disabled. Existing automatic severity,
confidence, evidence and rule allowlist requirements are unchanged.

Enable Telegram live Copilot controls only after staging acceptance:

- Backend configuration: `TELEGRAM_LIVE_RESPONSE_ENABLED=1`.
- Poller bridge JSON: `"live_response_enabled": true` (a JSON boolean).
- Existing live gates still apply: `RESPONSE_MODE=pfsense`, `PFSENSE_LIVE_ENABLED=1`,
  live analysis, current independent acceptance, expected ruleset/identity, fresh worker readiness,
  approver role and trusted original evidence. Use the existing broker Compose overlay;
  the base Compose file deliberately overrides response mode to dry-run.

The poller signs `expected_response_mode` in the original authenticated payload. Missing
mode means dry-run for backward compatibility. `dry_run_required` remains enforced.
Changing the mode after preview fails closed. Live buttons include a 16-hex-character
intent fingerprint within Telegram's 64-byte limit. A matching durable preview receipt
is required for the mapped owner, private Telegram user/chat, thread and intent.
`/select <intent>` issues a new preview; `/confirm <intent> approve|reject` consumes the
same binding. A Web-created intent must first be selected/reviewed on Telegram.
Legacy `as:` buttons and `/approve`, `/ignore`, `/reject` remain dry-run-only, and response
operations require a private chat. Read-only conversations remain available in live mode.

Use `/link` to connect the existing Web thread, `/analyze <incident>` for context, then
`/prepare` for standard policy or `/prepare <your justification>` for manual analyst policy.
English/Vietnamese preparation requests use the same server evidence validator. For a
stored review verdict, write your reason after `because:` or `vì:`. Preparation never
executes. Generic agreement and model output do not authorize a response. Natural-language
Approve/Reject requests only expose confirmation for an explicitly selected prepared intent.
No arbitrary-target Telegram API is introduced.

Both channels use the same transaction and existing worker queue. Repeated or concurrent
confirmation returns the existing action, including a rejected/completed result, without
creating another lease. A changed investigation, intent fingerprint, evidence, firewall
identity or ruleset blocks new approval. The worker revalidates before admission.

## Durable lifecycle delivery

The original race spans two transactional outboxes (`shuffle_outbox` for activation and
`notification_outbox` for queue/expiry/removal), independent retries, asynchronous Shuffle
workflows, and a gateway that previously scheduled by arrival. HTTP completion order cannot
establish lifecycle order.

New envelopes retain schema version 1 and add `lifecycle_scope=action:<id>`, a transactional
`lifecycle_sequence`, and `lease_id` when available. Allocation and outbox insertion share
the state-change transaction. Sequence gaps from deduplicated outbox inserts are harmless.
Repeated managed lifecycle transitions have distinct event IDs; a later reconciliation or
failure can therefore follow an earlier success. Sequences are per action, never per IP.

The gateway persists the current producer sequence separately from immutable event payloads.
At delivery claim it formats earlier events as **historical, delayed**, explicitly stating
the latest known state. It serializes in-flight sends for each action/recipient; the two
recipients keep independent retry, unknown and delivered states. A rate-limited old event
can be delivered later as history. Restart marks ambiguous in-flight sends unknown instead
of blindly resending. Event and recipient receipts are retained.

Legacy events without a sequence cannot establish causal order against a sequenced
producer. The gateway now stores producer authority independently in
`lifecycle_ordering(scope,payload)`: the highest producer sequence and its event, the
legacy phase high-water mark, and a conservative unresolved legacy warning. The
`lifecycle_current` table is a derived projection, never a source of producer authority.
A legacy success cannot replace a sequenced reconciliation/failure, even at the same
removal phase. Incoming lower-sequence events cannot regain authority after legacy arrivals.

Mixed-version legacy observations are labelled **ORDERING UNCERTAIN**, with the latest
sequenced state and the observed event identified separately. Runtime membership in such
messages is explicitly an observation from that event. An unsequenced failure or retained-membership observation remains
visible and persists as an operator-review warning alongside the last sequenced state;
it does not pretend to be causally newer or older. Among unsequenced warnings, a stable
conservative diagnostic preference selects a summary, not a latest-event claim. Every
original event still has its own notification and immutable audit payload. Legacy-only
successes use their partial phase order; ambiguous legacy success cannot clear a warning.
A higher valid producer sequence can resolve a previous sequenced reconciliation. It
cannot prove the relative order of a separate unsequenced warning; that warning remains
explicitly uncertain and needs independent operator reconciliation.

Startup creates the ordering table additively and replays immutable events into metadata
using producer sequence/legacy phase and stable diagnostic selection, not receipt dates.
It then rebuilds current projections from that metadata. This repairs an already-regressed
pre-fix PR24 projection and survives an old gateway overwriting that projection during
rollback. Replaying events in a different enumeration order yields the same authority.
Every lifecycle delivery claim, including retries of already formatted messages, renders
from the original event plus current metadata. Delivered messages and their receipts are
not rewritten. Already delivered messages cannot be retracted, and an unacknowledged
Telegram request still has an unknown delivery outcome.

All live lifecycle workflows must forward the complete envelope unchanged through the
upgraded gateway. Bypassing it with direct Shuffle `sendMessage` does not provide this
ordering guarantee. Retain the existing ingress authentication and recipient allowlist.
Notifications distinguish verified runtime membership from independent traffic evidence,
with raw status, event, action and lease IDs in technical details. Vietnamese is the default;
an envelope with `language=en` uses English lifecycle labels.

## Database v8 and compatibility

Migration is transactional, additive and idempotent. It adds:

| Table | Purpose |
| --- | --- |
| `telegram_response_previews` | Owner/user/chat/thread/intent/mode/fingerprint preview binding |
| `response_event_sequences` | Transactional per-action producer counter |
| `operator_traffic_observations` | Append-only operator evidence, action and lease linkage |
| `pfsense_broker_diagnostics` | Latest worker probe diagnostic and time, without credentials |

Existing case, intent, conversation, draft, audit, callback, outbox and lease rows are preserved.
No existing backend columns change. Old source can read the upgraded database; do not delete
the extra tables or restore an old database over newer audit/lease state.

Gateway migration adds nullable `deliveries.lifecycle_scope` and
`lifecycle_current(scope,payload)` and `lifecycle_ordering(scope,payload)`. It reconstructs producer authority and conservative legacy observations from persisted events
without changing event digests or prior delivered receipts. Old event envelopes remain
accepted. Startup must run with the previous gateway stopped: one service owns each ledger.
The poller offset format is unchanged. Signed bodies now include a mode, so replaying an
old update ID across versions may produce a changed-content conflict. Preserve offsets
and backend callback receipts and inspect the action rather than retrying approval.

## UI timing and independent traffic evidence

The card shows preparation, approval deadline, approval/queue time, configured duration,
first observed activation, authoritative lease expiry, runtime and removal verification
separately. Actual admission time is explicitly unavailable: the broker protocol carries
an admission deadline, not a recorded admission timestamp. Activation is the worker's first
verified observation, not a fabricated exact appliance timestamp. Only a valid lease with
observed and desired membership present receives a countdown. Backend polling refreshes
cross-channel action state every five seconds while the panel is open.

An approver may record observations using the response card or authenticated, CSRF-protected
`POST /api/v1/assistant/threads/<thread>/actions/<intent>/traffic-observations`:

```json
{
  "id": "11111111111111111111111111111111",
  "lease_id": "22222222222222222222222222222222",
  "target": "10.100.27.10",
  "destination": "172.22.50.10",
  "baseline": true,
  "baseline_at": 1795900000,
  "provenance": "Operator console observation; sanitized capture reference"
}
```

Replace the illustrative IDs/time with current real observations. Optional `interruption`
and `recovery` booleans each require their corresponding `_at` Unix timestamp. False is a
recorded negative observation; omit unknown values. Baseline must precede recorded activation,
interruption must fall within that lease, recovery requires verified removal and an observation
after it. Future or older-than-24-hour observations are rejected. Direction/lease/ownership
must match, provenance is redacted before storage, IDs are idempotent and content changes
conflict. The server records operator identity and receipt time. Evidence stays explicitly
**operator-reported**, including negative outcomes; `traffic_verified` remains false. No
automatic sensor, scanning capability, remote shell or historical evidence fabrication is added.

## Security review

Option C is unchanged: firewall-local broker protocol, mTLS and client fingerprint checks,
ruleset fingerprint, ownership journal, expiration/reconciliation, protected ranges and
exclusive writer remain the authority. Scope remains source `10.100.27.10/32`, destination
`172.22.50.10`, table `AGENTSOC_BLOCKLIST`. Only the authorized worker receives the client key.
Backend readiness is a short-lived worker-published record; backend/Telegram/gateway make
no broker transport calls. Suspension immediately before a worker admission is enforced
again by the broker even if a previous readiness record has not yet expired.

The fingerprint binds run, target, original verdict, evidence, policy, human justification,
duration, deadlines, execution mode and firewall identity/ruleset. It is an integrity binding,
not a bearer authorization token. HMAC ingress, mapped enabled identity, current role,
thread ownership, current investigation, prepared state and evidence remain mandatory.
The existing SQLite write transaction serializes cross-channel approval. Ingress keys,
callback secrets, tokens, acceptance documents and database contents remain outside Git.

## Staging and production rollout

1. Complete the checks in `UNIFIED_LIVE_RESPONSE_VALIDATION.md`. Build one immutable reviewed
   image for backend and worker. Use a separate staging project/database, fake transports,
   separate test bot/users, gateway ledger and poller offset. Never reuse production state
   or point CI at the lab firewall. Rehearse v7→v8 upgrade, older-source read compatibility,
   rollback and outage handling on disposable copies.
2. Upgrade the gateway first while backend/poller live approval is disabled. Stop its previous
   service, back up SQLite using its backup API (or a stopped consistent directory copy),
   retain WAL/SHM consistency, secrets, ownership and service unit. Stage the complete
   `integrations/shuffle/` directory plus `integrations/notification_gateway/`; the formatter
   now has shared pure-Python modules. No extra gateway Python packages are required.
   Start one service, verify health and authenticated synthetic reordered events to both
   test recipients, duplicates, partial failure and restart.
3. Stop the old staging poller, preserve its latest `next_offset`, and stage
   `integrations/telegram_poller/` plus the same complete `integrations/shuffle/` directory.
   Keep root-owned external bridge configuration, original service identity and one poller
   per bot. Verify the staged unit with `systemd-analyze verify`. Start with the live JSON
   flag false and test conversation linking and dry-run controls.
4. Apply backend migration with admissions suspended, retain all persistent volumes and
   existing provider settings, and recreate backend/worker from the same image. Verify
   current users, conversations, drafts, history, audit, callback receipts, outboxes and
   outstanding leases. Inspect effective worker-only TLS mounts without printing secrets.
5. On the authorized staging lab, independently validate ruleset, identity and acceptance.
   Enable both Telegram flags, prepare a fresh short lease, test both human policies and
   both channels, then run the acceptance checklist below. Disable new admission on any
   unexpected result and preserve the cleanup worker, broker and journal.
6. Production rollout requires separate operator authorization after staging acceptance.
   Inventory effective VPS configuration and release paths; do not overwrite configuration
   with repository examples. Back up backend and gateway SQLite consistently and retain
   the broker journal, offset, source checksums and previous image. Repeat steps 2–5 with
   production-owned configuration and monitored short-lease acceptance. Keep automatic
   response disabled unless separately accepted under its existing policy. Do not merge
   or deploy this draft automatically.

## Diagnostics, ruleset changes and reboot runbook

`/health` reports `broker_acceptance_invalid`, `broker_acceptance_expired`,
`broker_acceptance_identity_changed`, `broker_admission_disabled`, or a worker probe reason
and observation time. Probe diagnostics distinguish suspension, identity/ruleset/ownership
conflict, authorization/identity rejection, unreachable/TLS failure and unknown observations.
These are triage categories, not a substitute for certificate-chain or ruleset inspection.

For SSH access changes or any ruleset drift: suspend admission locally (remove the broker's
`armed` marker using the approved operator procedure), disable Telegram live approval and
new live admission, preserve worker/broker cleanup and all journals. Independently compare
the full active ruleset with the accepted baseline; verify intended changes, rule/table
identity, protected networks and exclusive writer. Do not run a global apply from Copilot.
Review outstanding leases and recover from a trusted appliance console if their old cleanup
identity is no longer safe. Only after independent review update the broker's expected
ruleset and the backend/worker acceptance document to the same reviewed digest, then probe
readiness and perform a fresh short-lease acceptance. Never auto-accept drift or extend an
expired acceptance without renewed evidence. For TLS failures, inspect chain validity, IP
SAN, EKU, time, pinned client fingerprint and key permissions on the worker; never copy the
private key into backend or Telegram services.

Reboot persistence remains **unaccepted** until appliance operator review. Validate the
existing `agentsoc_lease_broker` rc.d template on the actual pfSense release: inspect
`sh -n`/required PHP and socket paths, root ownership, persistent journal, dedicated nginx
and PHP-FPM startup dependencies, and the supported pfSense boot registration mechanism.
It defaults to disabled. First run `service agentsoc_lease_broker onestart` suspended in
staging; inspect supervisor PID, socket ownership and dedicated listeners. Reboot that
staging appliance only with independent recovery access. Confirm actual service start,
unchanged identity/journal, read-only mTLS probe, expiry cleanup and traffic recovery before
approving persistent registration. The rc.d file's presence alone proves no pfSense reboot
persistence. This development task does not configure appliance startup.

## Safe rollback and acceptance checklist

First disable Telegram live flags and suspend new broker admissions. Switch AgentSOC to
dry-run/`PFSENSE_LIVE_ENABLED=0` while retaining broker URL, original identity acceptance,
worker TLS mounts and cleanup worker. Confirm every outstanding managed lease reaches
verified absence, or explicitly record retained/unknown membership and reconcile from the
operator console. Do not revoke cleanup credentials, erase the journal or stop the broker
while lease ownership is unresolved. Ruleset mismatch may block cleanup: keep records and
use independent recovery, never weaken identity checks. After cleanup, stop candidate
services, restore previous matching code/image/unit, and keep the newest database, gateway
ledger and offset. Preserve v8 tables for later re-upgrade. An older gateway loses monotonic
display protection, so pause live notifications until the ordering-capable gateway is restored.

- [ ] Effective automatic response remains disabled; thresholds and lab scope unchanged.
- [ ] Backend/gateway/poller have no broker client key; worker has the sole authorized key.
- [ ] Standard and manual analyst approval work from Web and Telegram; original review verdict retained.
- [ ] Unauthorized/viewer/group/cross-owner/thread/stale/expired/modified/mode-mismatched confirmations fail.
- [ ] Web/Telegram race produces one action/lease and both channels converge to authoritative state.
- [ ] Both recipients receive queue/activation/expiry/removal; delayed expiry is explicitly historical.
- [ ] Duplicate/retry/restart and partial delivery preserve audit and independent recipient receipts.
- [ ] Later reconciliation/failure remains visible after successful removal.
- [ ] TTL is readable; approval deadline differs from lease expiry; countdown uses active lease only.
- [ ] Independently observe baseline, interruption and recovery; record provenance/operator/times.
- [ ] Broker outage, suspension, stale/expired acceptance, TLS and ruleset drift fail closed.
- [ ] Expiration cleanup and recovery survive worker/broker restart; appliance reboot separately reviewed.
- [ ] Migration/rollback rehearsed without lost conversations, provider settings, ledger, offsets or journal.

Record lab evidence and recipient message IDs before marking these boxes accepted.

## Mixed-version fix deployment and rollback

This follow-up adds only the gateway `lifecycle_ordering` table and derived JSON metadata;
backend schema v8, broker protocol, TTL and client-key boundaries do not change. Stop the
single gateway owner, make a consistent SQLite backup, deploy the matching shared helper
and gateway files, and start it so transactional reconstruction completes before delivery
claims. Keep original event rows, digests, delivered bodies, message IDs and recipient
receipts. Test the four-event regression on a disposable ledger before operator rollout.
No manual rewrite of a current-state row or sequence counter is required.

Prefer retaining the fixed gateway while rolling producers back: unsequenced events remain
audited and explicitly uncertain. An older gateway ignores the additional table and can
still display regressed state while it runs; this fix cannot protect notifications sent
by old code. Pause its live notifications or retain the fixed gateway. Re-upgrading repairs
current state from independent metadata and stored events without replaying delivered
receipts. Do not delete the ordering table or event history when rolling back. No application
can infer the exact causal order of genuinely unsequenced observations without independent
evidence. These records may require operator review even after a newer sequenced success.
