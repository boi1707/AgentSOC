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

## Accepted attachments and media verification

The supported `gh pr create --attach` upload to PR #28 accepted all three complete
sanitized recordings, including the largest at **17,774,017 bytes**, without
transcoding or reducing terminal/subtitle resolution. This verifies the applicable
repository/uploader route accepts these files above the documented Free-plan
10 MB limit. It is consistent with GitHub's documented paid-plan eligibility;
the owner's private billing plan/name was not exposed by the public API and is
not independently asserted here. No compression to a guessed limit was needed.

| Recording | Actual attachment URL | Bytes | Browser media duration |
| --- | --- | --- | --- |
| DEMO 01 | <https://github.com/user-attachments/assets/a8bf7dc3-b098-40f9-8302-28e90ef4f489> | 15,903,903 | 294.011 seconds |
| DEMO 02 | <https://github.com/user-attachments/assets/17cdd0f4-ab1a-4cfe-9bff-48f8fc06a8fd> | 17,774,017 | 251.844 seconds |
| DEMO 03 | <https://github.com/user-attachments/assets/1e6b225b-9a40-41b7-9ad7-c2659f5ff8eb> | 17,477,111 | 257.463 seconds |

Each attachment was downloaded anonymously with HTTP 200 and `video/mp4`, without
an attachment content-disposition header. SHA-256 digests match the existing
sanitized release assets exactly; the digests are recorded in the
[publication manifest](README.md). Only those sanitized inputs were uploaded.
All are 1920×1080, 30 fps, H.264, AAC, yuv420p and MP4 faststart, verified on the
downloaded attachment copies. Small differences between browser media duration
and frame-count duration reflect track timing, not an edit or a shortened video.

The README uses standalone attachment URLs separated by blank lines within three
independent collapsible demonstration sections. Individual release MP4 links, the
combined ZIP and the existing release remain available as downloads.

## Rendered README and browser validation

Tested the actual GitHub-rendered
[branch README](https://github.com/boi1707/AgentSOC/blob/docs/readme-architecture-video-playback/README.md),
not a local Markdown approximation. Browser: **Microsoft Edge 159.0.4402.55**,
headless, with fresh signed-out contexts and no authenticated session cookie.
Desktop viewport: **1440×1000**. Mobile viewport: **390×844**; this is viewport
testing in Edge, not a physical mobile device or a Safari/Firefox test.

| Browser check | Desktop | Mobile viewport |
| --- | --- | --- |
| DEMO 01: native Play click, advancing time and decoded 1080p frames | PASS | PASS |
| DEMO 02: native Play click, advancing time and decoded 1080p frames | PASS | PASS |
| DEMO 03: native Play click, advancing time and decoded 1080p frames | PASS | PASS |
| Seek to midpoint and near end; reach `ended` for all three | PASS | PASS |
| Browser download events while using Play | 0 | 0 |
| All eight top navigation links resolve and update the expected anchor | PASS | PASS |
| Architecture, topology and workflow appear before demonstrations | PASS | PASS |
| Three Mermaid diagrams render as SVG in GitHub's diagram frames | PASS | PASS |
| Original architecture SVG and all three existing screenshots load | PASS | PASS |

The project banner and twelve content sections follow the requested hierarchy.
Each demo is an independent disclosure; opening one does not require opening
another. The original README Mermaid definition and all original non-Mermaid
command blocks are preserved. The three screenshots and historical topology SVG
are unchanged. The SVG's SSH/nftables labels are explicitly identified as the
earlier topology rather than presented as the current pfSense path.

Markdownlint passes with the README's existing HTML elements permitted and bare
URLs permitted for GitHub's required standalone video syntax. Relative links,
heading order, command-block preservation and whitespace checks pass. This is a
documentation change; application tests were not rerun to claim new backend or
firewall acceptance. Repository CI is reported separately on the pull request.

GitHub's native players remain subject to browser codec/network support. The
full-quality release downloads provide an explicit fallback. The existing release
metadata, asset identities, sizes and SHA-256 digests and the combined ZIP are
checked against the pre-change snapshot; no release write/upload operation is
part of this change. No original unredacted recording is published.
