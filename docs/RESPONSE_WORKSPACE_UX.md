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

## Migration compatibility

Schema v9 adds the response_decision_channels table and indexes on incident and action lookups. The upgrade is transactional and repeatable. It preserves v8 records, callback receipts, conversation history, drafts, leases, and outboxes. Old records have no decision-channel row, so the Web and Telegram filters only match recorded decisions. Older code can use the upgraded database and the existing lease journal. Decisions made while older code is running will have an unknown channel after re-upgrade.

## Automated verification

- Pytest passed 918 tests in the full offline run. The two PHP/SQLite broker cases passed when enabled separately. The paid provider exercise stayed disabled.
- Playwright passed all 13 Chromium tests. The browser suite uses a disposable database and fixture observations. Backend tests drive lease activation and removal through an isolated broker transport.
- Ruff lint and formatting, TypeScript, ESLint, and the production frontend build passed.

## Staging verification

1. Build one candidate image and use a disposable SQLite copy, a fake pfSense broker and a private test bot. Preserve a consistent database backup, the poller offset, and the previous image. Start with the staging deployment’s existing approval and automatic-response settings.
2. Run v9 migration twice, check database integrity, and compare incident, action, lease, thread, draft, and callback receipt counts with the backup. Check that a pre-upgrade decision shows an unknown channel.
3. Prepare a standard response and a manual-analyst response. With the Assistant collapsed, open each incident and check the full IDs, deadline, and unallocated lease state. Copy the Telegram command, link the matching conversation, and run /prepared. Select one response using the command and one using the inline review control. Verify that each selection produces only a preview.
4. Try an incident ID, a lease ID, a wrong owned conversation, a foreign intent, an expired intent, and a stale run. Compare the response history before and after. Submit an explicit Telegram approval and repeat it from both channels. Confirm one action and one lease in the fake broker fixture and check that Incident Details reflects the winning channel after reload. Advance the fixture clock and verify removal.
5. Search a record beyond the first page by identifier, IP, and Wazuh rule ID. Apply status, channel, policy, mode, and date filters together. Repeat with a different test owner and confirm the private rows stay scoped. Resize and expand at 1366 × 768 and 1920 × 1080, switch incidents with a draft, and collapse back to Incident Details on mobile.
6. Exercise the rollback on the disposable copy and confirm that pending lease cleanup, message history, and callback deduplication still work. Record the build revision and test evidence before requesting rollout authorization.

## Rollback

Suspend new approvals through the staging deployment’s existing controls and keep lease cleanup running until outstanding membership has been verified or reconciled. Stop the staged poller before changing versions and preserve its latest offset. Restore the previous compatible application, worker, and poller versions using the newest consistent database and the existing broker journal and receipts. Keep the additive v9 table and indexes. Verify cleanup and read access before reopening approval. Apply the existing broker and notification operating procedures for unresolved membership. [Unified live response runbook](UNIFIED_LIVE_RESPONSE_UX.md)
