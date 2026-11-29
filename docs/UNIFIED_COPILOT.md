# Unified Web and Telegram Copilot

Web sessions and signed, mapped Telegram identities use the same SQLite conversation service. Natural chat and evidence-grounded investigations have separate model contracts. Response previews and confirmations remain server-authorized and preserve the existing response policy.

## Conversations

The Web conversation menu supports resuming, renaming, archiving and restoring threads. Navigation updates the context for the next question. Replies stay in the thread where the question was sent. **Older messages** loads the next page without dropping it when the latest page refreshes. Start or select a conversation before composing a draft. Drafts are saved in SQLite after redaction, are visible only to the Web account that owns the thread, and reload with the conversation. The browser stores only the last thread identifier. **Draft saved** confirms the server received it. Offline edits that never reach the server can be lost when the page closes. Review any redaction placeholders before sending a restored draft.

In a private bot chat, use **/new**, **/history**, **/use THREAD_ID**, **/analyze INCIDENT_ID** or send a follow-up question. To continue a Web thread, choose **Link Telegram** and send **/link CODE** to the private bot within five minutes. The signed Telegram sender must map to the local account that owns the thread. Telegram threads appear in Web history for that account. **/clear** archives the selected thread.

| Telegram chat | Available capabilities |
| --- | --- |
| Private chat with the bot | Incident queries, persistent threads, Web linking, action previews and explicit Copilot confirmations. |
| Group or channel | Help, operational status, and existing signed standard-response commands and notification buttons for mapped approvers. Incident queries, free-form Copilot chat, linking and Copilot intent controls are refused. Existing configured notifications are visible to group members, so only configure groups approved to receive them. |

There are limits of 100 threads per account, 120 exchanges per thread and 2,000 characters per message. Archived threads count toward the limit. The API can delete threads without response history. Action-bearing threads can be archived and retained for audit.

Natural chat can recall earlier user and assistant messages even when the active incident page changes. It considers up to 24 completed exchanges from the selected thread and sends at most eight exchanges, favoring recent turns and up to two older keyword matches. Provider retries keep the most recent turns and matching older context with smaller text limits. Known secrets and recognized sensitive text are redacted before model context is assembled. Recall is limited to retained redacted text, so use non-sensitive test markers.

Investigation prompts use stored incident evidence and scoped conversation background. Historical chat text never supplies a citation, verdict, or approval. Ask about an incident or use an explicit Telegram command such as `/analyze INCIDENT_ID` for an evidence view. Use the authenticated `/api/v1/assistant/query` endpoint for stateless evidence queries. Persistent turns return a `response_kind` of `conversation`, `investigation`, or `response`. Conversational results are plain text and may be a single identifier. Investigation answers retain citation references without storing normalized payloads.

## Dry-run confirmation

Ask to prepare containment, open **Prepare response** in Web, or use **/prepare** for standard policy and **/prepare JUSTIFICATION** for manual review in Telegram. To use conversational confirmation, choose **Select for chat** on the Web card or use **/select INTENT_ID** in private Telegram. Typing **Approve** or **Reject** shows a confirmation control only for that explicitly selected, current prepared intent. The operator must still press the bound control or send **/confirm INTENT_ID approve|reject**. A conversation switch in Telegram clears the selection.

- **Standard** retains the existing requirements for verdict, confidence, grounding, cited source, protected networks and current proposal.
- **Manual analyst** requires a stored review verdict and a human-written justification. The server checks that a single source and its traffic direction match original received Network evidence in the frozen run. The target must pass the existing lab allowlist and protected-address checks.
- Both require an enabled approver or administrator. An intent expires after at most 15 minutes and cannot outlive its run proposal. The dry-run plan is capped at 24 hours. One SQLite transaction revalidates policy and persists the result, audit and existing response outbox. Duplicate confirmations against a consumed intent return the existing result.

## Web API

All paths below are relative to **/api/v1/assistant/threads** and use existing session and CSRF protection.

| Method and path | Contract |
| --- | --- |
| GET / | List owned threads with limit and offset. |
| POST / | Create with optional title and incident_id. |
| GET /{thread} | Get thread metadata, saved draft, messages, and current response cards. Use limit and before for older messages. |
| PATCH /{thread} | Rename, update incident context, archive, or restore. |
| DELETE /{thread} | Delete a thread without response audit history. |
| PUT /{thread}/draft | Save bounded content and an increasing revision. Older requests cannot overwrite newer drafts. |
| POST /{thread}/messages | Submit message, language, optional incident_id, optional selected_intent_id, and request_key. Reuse the same key and payload for a retry. |
| POST /{thread}/telegram-link | Issue a five-minute, one-time private bot link. |
| POST /{thread}/actions | Prepare standard or manual_analyst intent with optional incident_id, justification and ttl. |
| POST /{thread}/actions/{intent} | Confirm the exact intent with decision approve or reject. |

Shuffle can forward the plain-text message and optional reply_markup from **query_reply(result)**. **query_text(result)** remains compatible and includes explicit textual confirmation commands.

If Telegram ingress runs as an external poller or an independently deployed Shuffle workflow, publish its bridge code separately. The poller must forward ordinary private text as well as slash commands, sign the original Telegram update ID, sender, chat, language and message, and preserve callback data for existing buttons. Use the updated `query_reply` helper to deliver the conversation `summary` exactly as plain text and continue forwarding `reply_markup` for prepared intents. If the poller uses a custom formatter, implement that equivalent dispatch on `response_kind`. The backend response retains `summary` and the existing envelope for older bridges. Keep Telegram `parse_mode` unset and leave proactive response notifications on their existing formatter. Verify the external bridge revision independently of the Docker image.

## Deployment and rollback

The memory change requires no migration. It uses existing thread, message and link tables and reads replies stored before this release. The integrated release adds schema v7 for automatic-response audit receipts. Run `python -m pytest -q tests/test_copilot_memory.py tests/test_copilot_staging.py` for isolated checks of memory, signed Telegram and confirmation compatibility. These tests use simulated providers and integration HTTP.

For staging, start API and worker from the same revision on one disposable SQLite copy with `RESPONSE_MODE=dry-run` and `PFSENSE_LIVE_ENABLED=0`. Use a test bot, dedicated Shuffle ingress, and isolated TheHive case space. Test an exact non-secret marker after Web reload, then continue the same thread in Telegram and return to Web for recall. Verify an unlinked thread and a different mapped user cannot see the marker. Run the [workflow acceptance checks](../integrations/shuffle/WORKFLOWS.md#copilot-staging-acceptance) for confirmation and notification delivery. Record the application and external bridge revisions. Production provider and external workflow acceptance require separate evidence.

For rollback, take a consistent SQLite backup, then start the previous matching API, worker and frontend image against a copy. Restore the prior external bridge revision if it was changed. Verify readiness, thread and message retention, original verdicts, action retention, and signed callback behavior before restoring service. The previous build can read conversations through the existing summary field, with its previous SOC-centric rendering and recall behavior.

## Future pfSense enforcement

Live writes require a separately approved design with conditional writes or independently enforced ownership, a dedicated alias, fresh target and evidence checks, durable leases and TTL, owned-only removal, restart reconciliation, and independent checks of rule application and observed traffic. The read-only REST adapter can inspect alias and runtime state. The current contract does not establish conditional updates or traffic-level verification. Keep writes disabled unless those capabilities are verified against the exact deployed pfSense API.

## Unified live response upgrade

See the [live response release runbook](UNIFIED_LIVE_RESPONSE_UX.md) for the default-off Telegram live flags, signed mode and preview binding, database v8, gateway lifecycle ordering, and coordinated rollout/rollback. Stage the complete `integrations/shuffle/` directory with the poller and gateway because the shared formatter now imports sibling modules. Direct Shuffle sends bypass gateway monotonic handling; forward complete live lifecycle envelopes through the upgraded gateway. Preserve existing secrets, databases, ledgers, offsets and broker journal.
