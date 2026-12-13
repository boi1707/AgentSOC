# README playback and capability audit

## Baseline and publication scope

Reviewed default branch: `eb1fee0903b3b2d27972087d9fef7626ee6835a8`, the merge of
documentation PR #27. Its application-code baseline includes `43fccf0` (Telegram
investigation and human approval) and `155d65c` (response lifecycle workspace),
merged through PR #26 at `66ff67b1b5d175ebf3290ee1405989908e214676`.
Both the unified live response branch (`351509a`) and earlier broker work
(`0ee1d9f`) are ancestors of the reviewed default branch. These capabilities are
not confined to an unmerged laboratory branch.

The Capstone media release targets `66ff67b1b5d175ebf3290ee1405989908e214676`.
This tag is a publication target, not proof of the exact executable deployed
during recording. The recordings do not contain a verifiable deployed build SHA;
the laboratory runtime revision remains unverified. They establish the three
selected recorded objectives, not arbitrary deployment acceptance.

## Reconciled capability statements

| Previous wording | Evidence and corrected scope |
| --- | --- |
| pfSense implementation pending; no adapter execution | Current `src/pfsense_broker.py`, `src/managed_response.py`, and `integrations/pfsense/` implement the separate mTLS lease-broker path. The pfREST diagnostics adapter remains read-only. Default startup remains dry-run with live gates off; deployed lab recordings show selected live containment and recovery. |
| The whole assistant is read-only and its conversation endpoint cannot participate in approval | Evidence explanations and retrieval remain bounded; the current Copilot also prepares durable intents. `src/api/copilot.py` exposes approver-only prepare/confirm routes, and `src/copilot_actions.py` requires an explicit approve/reject decision, ownership, current evidence, policy and mode validation. A model response or generic agreement does not itself authorize execution. |
| A fixed 24-hour automatic removal interval | Intents carry a TTL, bounded by server configuration. The selected containment demonstrations use a short lease, with a one-minute lease visible in DEMO 01. A universal 24-hour claim is not supported. |
| All live integrations remain unverified everywhere | Historical mock/CI reports retain their original revision and scope. The recordings supply selected laboratory evidence; they do not certify the current state of every deployment or the broader acceptance matrix. |

Source references:

- [Current Copilot API](../../src/api/copilot.py),
  [prepare/confirm policy](../../src/copilot_actions.py),
  [configuration gates](../../src/settings.py),
  [managed worker](../../src/managed_response.py), and
  [mTLS broker client](../../src/pfsense_broker.py).
- [Unified live response runbook](../UNIFIED_LIVE_RESPONSE_UX.md) and
  [revision-specific validation](../UNIFIED_LIVE_RESPONSE_VALIDATION.md).
- [Recording evidence and privacy limits](README.md).

No application, firewall, VPS, container, deployment configuration or production
service is modified by this documentation work.

## Supported attachment mechanism

Installed GitHub CLI: **2.107.0**. Its `gh pr create --help` and `gh pr edit --help`
document the repeatable `--attach` option. Uploads use that supported command;
no custom or undocumented upload endpoint is used.

[GitHub's CLI attachment documentation](https://docs.github.com/en/github-cli/github-cli/attaching-files-with-github-cli)
documents uploads and standalone video references. The
[file attachment documentation](https://docs.github.com/en/get-started/writing-on-github/working-with-advanced-formatting/attaching-files)
sets video limits at 10 MB for a repository owned by a Free account and 100 MB
for a paid account, subject to uploader eligibility. The public owner API does
not reveal the owner's plan; the applicable upload limit must therefore be
established through the supported upload mechanism rather than inferred.

Only previously sanitized release MP4s are eligible inputs. Their SHA-256 digests
must match the release assets before upload. The release and combined archive
remain unchanged; no MP4 or ZIP is committed to Git.

Attachment URLs, accepted sizes and browser results will be recorded here after
the supported uploads and actual playback checks complete.
