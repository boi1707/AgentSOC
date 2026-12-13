# Capstone 1 demonstration evidence

AgentSOC — An LLM-Assisted Pipeline for Security Incident Analysis and Response.
Team C1NE.05, Capstone Project 1, Duy Tan University.

## What these recordings establish

The three selected laboratory objectives were achieved: Web-approved temporary
containment and recovery, Telegram-approved temporary containment and recovery,
and an evidence-driven endpoint investigation without unauthorized blocking.
AgentSOC complements Wazuh; its LLM assessments remain subject to evidence and
human review. Firewall execution requires explicit authorization and server-side
policy validation. A pfSense lease limits containment duration.

The recordings do not establish enterprise readiness, guaranteed AI accuracy,
performance improvements, statistical benchmarks, or completion of the extended
acceptance matrix. RDP connection activity is not proof of brute force or lateral
movement. Suspicious PowerShell and EncodedCommand telemetry is not proof that
real malware executed.

## Evidence guide

Times below are approximate navigation ranges in the publication copies. Read the
visible incident identifiers before comparing evidence across screens.

| Recording | Approximate range | Evidence and interpretation |
| --- | --- | --- |
| DEMO 01 | 00:15–01:10 | Firewall/Wazuh evidence and an AgentSOC investigation; insufficient evidence remains a review decision. |
| DEMO 01 | 01:55–02:55 | Explicit manual analyst review and Web approval; the operator checks the target and prepares a short lease. |
| DEMO 01 | 02:40–04:10 | TCP/3389 interruption, subsequent recovery, and console runtime removal verification. The console's independent traffic field does not claim an automated traffic test. |
| DEMO 02 | 00:15–01:20 | Snort/Wazuh rule 100102 and an RDP connection attempt; available evidence does not establish brute force. |
| DEMO 02 | 01:30–02:40 | Telegram evidence review and explicit operator approval, followed by failed TCP/3389 probes. |
| DEMO 02 | 02:45–03:30 | TCP/3389 probes resume succeeding. The visible result reports 15 consecutive failures and 21 successes after recovery. These counts describe this demonstration only. |
| DEMO 03 | 00:00–01:50 | PowerShell activity, Wazuh/Sysmon evidence, and an uncertain GUI case involving a script-policy file alert. |
| DEMO 03 | 01:45–03:05 | Web/Telegram investigation explains the available evidence and its limitations. |
| DEMO 03 | 03:25–04:17 | A distinct terminal verification rerun finds rule 92057, completes investigation, and reports zero case firewall leases and no unauthorized firewall response. Do not merge this rerun's incident identity with the earlier GUI case. |

For the implementation and broader acceptance requirements, see
[pfSense integration](../PFSENSE_INTEGRATION.md),
[live response workflow](../UNIFIED_LIVE_RESPONSE_UX.md), and
[validation scope](../UNIFIED_LIVE_RESPONSE_VALIDATION.md).
The recorded laboratory sessions are separate from the repository's default
local mock/dry-run workflow and from tests that use simulated transports.

## Publication and privacy

The original archive and recordings are preserved outside Git. Only publication
copies are attached to the demonstration release. No MP4 or ZIP is committed to
repository history.

Opaque overlays conceal conversation-link credentials, unrelated Telegram chat
lists, a public address in unrelated history, browser/VM chrome, desktop taskbars,
and a password-manager overlay. Some surrounding history is also covered to keep
credentials hidden while the recording scrolls or switches windows. The overlay
is visible and labeled; it is not replacement interface content. Internal lab
addresses, incident identifiers and relevant telemetry remain where needed to
understand the demonstration.

Review covered the complete timeline at one-second visual/OCR samples (294, 252
and 257 samples), key evidence frames, sensitive scenes and transitions, and an
automated audio transcript of DEMO 02. The DEMO 01 and DEMO 03 audio tracks measure
digital silence. DEMO 02's automated transcript is low quality and is not used to
support technical claims. OCR and speech recognition are imperfect; this review
is not an exhaustive manual inspection of every video frame or an assurance that
all sensitive information can be detected automatically. No unredacted API key,
password value, bot token or private key was identified in the reviewed material.
The observed conversation-link credentials are covered in publication copies.

Publication copies retain 1920×1080 resolution, 30 fps and the original timeline,
using H.264 video, AAC audio, yuv420p and MP4 fast-start metadata. The release is marked as a pre-release so it is excluded from GitHub's latest
software release slot. The combined
archive contains exactly the three sanitized MP4 files. Release asset links are
downloads; the root README uses separate native GitHub video attachments for
playback and retains explicit full-quality release download links. See the
[README playback verification](PLAYBACK_VALIDATION.md).

The preserved thumbnail assets are 1280×720 WebP composites of actual interface
frames, with a consistent navy/cyan title and play symbol. Their crops exclude
linking credentials. Native players now replace those thumbnails in the README.

[Release and downloads](https://github.com/boi1707/AgentSOC/releases/tag/capstone1-demos). Uploaded assets were downloaded
and checked against the local SHA-256 digests; all three MP4s decoded successfully.

| Asset | Duration | Bytes |
| --- | --- | --- |
| [DEMO-01-Web-Approval.mp4](https://github.com/boi1707/AgentSOC/releases/download/capstone1-demos/DEMO-01-Web-Approval.mp4) | 4:54.00 | 15,903,903 |
| [DEMO-02-Telegram-Approval.mp4](https://github.com/boi1707/AgentSOC/releases/download/capstone1-demos/DEMO-02-Telegram-Approval.mp4) | 4:11.83 | 17,774,017 |
| [DEMO-03-Endpoint-Investigation.mp4](https://github.com/boi1707/AgentSOC/releases/download/capstone1-demos/DEMO-03-Endpoint-Investigation.mp4) | 4:17.43 | 17,477,111 |
| [AgentSOC-Capstone1-Demos.zip](https://github.com/boi1707/AgentSOC/releases/download/capstone1-demos/AgentSOC-Capstone1-Demos.zip) | — | 51,155,455 |

SHA-256 checksums:

```text
50d69dfdd1f68aa028c8e45307b801ab6b29f1b01c62fd280d4058121195d11b  DEMO-01-Web-Approval.mp4
dc25b60e6972380efae2fe021efe7dde187da4f2feca6ecaf55b5e76f2be666b  DEMO-02-Telegram-Approval.mp4
45bfb3c2c7729354f1cbe5e72a6fdfdcde14b8dab626dfae82fa8e53c3cfaf31  DEMO-03-Endpoint-Investigation.mp4
0542374cc178520fe6fb8cd51c318680ea2a60d677d93e1ad1d7bb920d31ff87  AgentSOC-Capstone1-Demos.zip
```
