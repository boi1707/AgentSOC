# Response lifecycle and Assistant workspace

The branch starts at PR #25 on main, commit af4c87b. The comparison uses synthetic dry-run incidents from the same disposable fixture.

| Before | After |
| --- | --- |
| [Floating Assistant at 1366 × 768](images/response-workspace-before.png) | [Docked Assistant at 1366 × 768](images/response-workspace-after.png) |

[Full-screen mobile Assistant at 390 × 844](images/response-workspace-mobile.png)

## Root cause

The Web preview showed the incident and run IDs in the same line and omitted the response intent ID. Telegram accepted a 32-character identifier but looked it up only as a prepared intent in the conversation. Incident and intent IDs share that format, so the lookup returned the same conflict for a wrong identifier type, expired intent, and stale investigation.

Incident Details exposed actions from the incident query. Prepared intents, the complete lease projection, and live cross-channel refresh were part of the Assistant thread history. Response Review reused the pending incident feed, so it could only show incident rows. Its query never saw intents, completed actions, or leases.

The Assistant used a fixed-position panel and independent CSS resizing. It occupied the same area as incident content and controls as it grew.

## Implementation

| Area | Code and behavior |
| --- | --- |
| Incident lifecycle | [IncidentResponses](../frontend/src/IncidentResponses.tsx) and [ResponseLifecycle](../frontend/src/ResponseLifecycle.tsx) show owner-scoped current and historical records outside the Assistant. Cards copy full identifiers, show the stored target and scope, and distinguish approval, worker observation, removal, and operator-reported traffic evidence. A live countdown requires verified membership and a future authoritative expiration. |
| Search | [Response Review](../frontend/src/main.tsx) uses [the response query](../src/response_review.py) through [authenticated endpoints](../src/api/v1.py). SQLite applies ownership, identifier and evidence matching, and filters before ordering, count, and pagination. Date controls use the operator’s local calendar and select inclusive days. |
| Telegram | [The Telegram adapter](../src/telegram_response.py), [signed ingress](../src/api/assistant.py), and [poller](../integrations/telegram_poller/poller.py) support /prepared in a linked private conversation. /select and the Review response button open a preview. A separate explicit decision checks the private user, chat, owner, thread, mode, and bound preview inside the existing write transaction. Unknown and foreign intents receive the same access error. |
| Lease and decisions | [The confirmation transaction](../src/copilot_actions.py) records the winning channel alongside the action. New human live leases receive a distinct lease ID and retain their original intent binding through the proposal key and action. Existing lease identifiers continue to resolve through the stored action and ownership data. |
| Assistant | [AssistantPanel](../frontend/src/AssistantPanel.tsx) and [layout CSS](../frontend/src/style.css) implement independent scrolling, pointer and keyboard resizing, expansion, a persistent width and layout preference, mobile return controls, and a multiline composer. Threads and drafts stay attached to their existing owners across incident navigation. Historical previews have no current confirmation controls. |

The broker protocol uses the stored proposal key to bind a Copilot lease to its intent. That key can therefore equal the intent ID. The Lease ID displayed on a historical record is the actual persisted identifier, including older records in which those IDs coincide. Approval channels are recorded for new Web and Telegram decisions. Older actions display an unknown channel. A rejected historical action can have a rejecting operator with no stored reason.

## Investigate and review in Telegram

In an authorized private chat, send /analyze with the incident ID or ask “Analyze the latest incident” or “Phân tích sự cố mới nhất”. The bot shows the current incident, the latest completed non-replay investigation, stored addresses and Wazuh evidence, and separate policy eligibility results. Evidence review and status refresh are available when the live approval capability is off. The last completed investigation can be displayed while a new run is pending, with response controls unavailable until the current run passes validation.

- One valid prepared intent opens its preview with Approve and Reject. The bot can switch to the intent’s already-authorized conversation to display that preview.
- Several valid intents produce a selection menu. The menu names the conversation, shows the target and policy, and includes timestamps to distinguish the previews.
- When there is no valid preview and the policy permits preparation, tap Prepare response or say “Prepare temporary containment” or “Chuẩn bị phản ứng”. Choose an eligible policy. For manual review, reply directly to the bot’s justification prompt. Then read the preview and explicitly approve or reject it.
- Use Refresh status or View response lifecycle to check the action, lease, and removal. The bot and Web use the same stored response and verification facts.
- /select and /confirm remain available for advanced use. If an expired or obsolete intent occupies the current run’s slot, Prepare response starts a fresh conversation and preserves the earlier intent in the history.

Inline controls bind the owner, Telegram user and chat, selected thread, scope, operation, and issuance time. A reply to the manual prompt also binds the intended run and execution mode. The decision transaction independently checks the intent, evidence, lease duration, mode, firewall identity, and ruleset. Discovery grants no execution authority.

## Migration compatibility

Schema v9 adds the response_decision_channels table and indexes on incident and action lookups. The upgrade is transactional and repeatable. It preserves v8 records, callback receipts, conversation history, drafts, leases, and outboxes. Old records have no decision-channel row, so the Web and Telegram filters only match recorded decisions. Older code can use the upgraded database and the existing lease journal. Decisions made while older code is running will have an unknown channel after re-upgrade.

Schema v10 adds the authorized Telegram conversation registry and backfills the existing selected links. Conversation switches keep the selected link separate from this authorization history. Only threads already authorized for the same private account are considered. Older application versions can read the original data and ignore the new registry.

## Automated verification

- Run the offline backend suite with Pytest. Enable the isolated PHP/SQLite protocol tests with the fixture configuration in the backend workflow. The paid provider exercise is opt-in.
- Playwright passed all 13 Chromium tests. The browser suite uses a disposable database and fixture observations. Backend tests drive lease activation and removal through an isolated broker transport.
- Ruff lint and formatting, TypeScript, ESLint, and the production frontend build passed.

The Telegram staging fixture runs the real poller, signed API, disposable SQLite, and fake firewall transport together. It covers the Web-to-Telegram preview, both Telegram-only policies, direct manual justification, multiple-intent selection, callback replay, protected scopes, and verified expiry and removal. Run it locally with the command below.

```sh
python -m pytest -q tests/test_telegram_incident_staging.py
```

## Staging verification

1. Build one candidate image and use a disposable SQLite copy, a fake pfSense broker and a private test bot. Preserve a consistent database backup, the poller offset, and the previous image. Start with the staging deployment’s existing approval and automatic-response settings.
2. Run the v10 migration twice, check database integrity, and compare incident, action, lease, thread, draft, and callback receipt counts with the backup. Check that a pre-upgrade decision shows an unknown channel.
3. Prepare a response on Web and link that conversation with the test bot. Run /analyze and verify that it immediately opens the existing preview. In a fresh bot conversation, prepare a standard response on an eligible incident. Repeat with a manual-analyst case and reply directly to the justification prompt. Compare the IDs and approval deadlines in both channels. Prepare another valid intent in a second authorized conversation and check that the bot asks which preview to open.
4. Try an incident ID, a lease ID, a wrong owned conversation, a foreign intent, an expired intent, and a stale run. Compare the response history before and after. Submit an explicit Telegram approval and repeat it from both channels. Confirm one action and one lease in the fake broker fixture and check that Incident Details reflects the winning channel after reload. Advance the fixture clock and verify removal.
5. Search a record beyond the first page by identifier, IP, and Wazuh rule ID. Apply status, channel, policy, mode, and date filters together. Repeat with a different test owner and confirm the private rows stay scoped. Resize and expand at 1366 × 768 and 1920 × 1080, switch incidents with a draft, and collapse back to Incident Details on mobile.
6. Exercise the rollback on the disposable copy and confirm that pending lease cleanup, message history, and callback deduplication still work. Record the build revision and test evidence before requesting rollout authorization.

## Rollback

Suspend new approvals through the staging deployment’s existing controls and keep lease cleanup running until outstanding membership has been verified or reconciled. Stop the staged poller before changing versions and preserve its latest offset. Restore the previous compatible application, worker, and poller versions using the newest consistent database and the existing broker journal and receipts. Keep the additive schema tables and indexes. Verify cleanup and read access before reopening approval. Apply the existing broker and notification operating procedures for unresolved membership. [Unified live response runbook](UNIFIED_LIVE_RESPONSE_UX.md)
