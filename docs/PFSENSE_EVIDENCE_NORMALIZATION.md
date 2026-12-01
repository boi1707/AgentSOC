# pfSense network evidence normalization

## Root cause

The December 1 DEMO-01 Wazuh alert was a native rule 87702 correlation. The adapter
recognized the Snort-style `data.src_addr` field and the exact groups `snort`,
`network`, and `firewall`. The native `pf` decoder supplies `data.srcip` and
`data.dstip`, and rule 87702 supplies `pfsense` and `multiple_blocks`. AgentSOC
retained the addresses as generic evidence. The investigation snapshot consequently
contained zero network sources, so Manual Analyst preparation returned HTTP 409.
The stored review verdict was consistent with the evidence available to that run.
[Wazuh rules](https://github.com/wazuh/wazuh/blob/master/ruleset/rules/0540-pfsense_rules.xml)
[Wazuh decoder](https://github.com/wazuh/wazuh/blob/master/ruleset/decoders/0455-pfsense_decoders.xml)

## Accepted evidence and its limits

- Both rules require decoder `pf`, the `pfsense` group, and the corresponding
  `firewall_block` (87701) or `multiple_blocks` (87702) group. Both endpoints must
  be valid same-family IP addresses. Conflicting endpoint aliases, rule groups,
  decoder metadata, or a contradictory firewall action cannot fall through to the
  legacy network classifier.
- The normalized row preserves `srcip → dstip` as `src_ip → dst_ip` with canonical
  addresses. When present and supported, `protocol` becomes `proto`, `srcport` and
  `dstport` become integer `src_port` and `dst_port` (1–65535), and the row
  includes `action` and the numeric tracker from `data.id` as `firewall_rule_id`.
  Optional fields come from structured values. The tracker is distinct from
  the Wazuh rule ID and has no role in broker ruleset verification.
  [pfSense raw filter-log format](https://docs.netgate.com/pfsense/en/latest/monitoring/logs/raw-filter-format.html)
- Rule 87702 contributes one original `observation_type=correlation` evidence
  record per received external ID. Wazuh correlates by source. The record's destination and ports
  describe the delivered correlation record. Embedded prior log text and Wazuh
  counters do not produce packet rows, additional evidence IDs, or a packet count.
  AgentSOC's row `count` tracks grouped deliveries.
- Rule 87701 at native level 5 is accepted if forwarded and validated. Wazuh's
  stock rule uses `no_log` and this repository's Wazuh integration sample forwards
  level 7 and above. Some deployments will therefore see only 87702. Leave the
  Wazuh rules and forwarding configuration under their existing operator ownership.
  [AgentSOC Wazuh integration sample](../config/wazuh/integration.xml)
- A pfSense candidate's management address and agent name cannot create correlation
  keys. The Wazuh manager identity also stays out of correlation keys for other
  alerts. Windows/Sysmon and the configured Snort rule 100010 retain their evidence
  classes. Other network integrations can use the existing explicit network groups
  or Snort decoder. An ungrouped, unknown rule with only a decoded IP does not
  produce authorization-grade network evidence.

## Policy, investigation, and database compatibility

The authenticated ingest route stores the received payload and normalized JSON
independently. Incident grouping uses the normalized endpoint entities and copies
the evidence row into the investigation snapshot. Indexer retrieval remains scoped
to its existing Sysmon context. The evidence envelope and guarded investigation
inputs expose the new fields through the existing console views. Provider prompts
go through the existing pseudonymization and leak checks. The raw filter log and
embedded previous output stay in the original received payload.

The judge can retain a review or benign verdict. A correlation alone cannot
establish an attack, even if the model reports one. Standard Policy still requires
its attack, confidence, grounding, and cited-source checks. Manual Analyst Policy
still requires received, non-synthetic evidence and one unambiguous current network
source with the original direction. Live preparation and confirmation retain all
checks for a current completed non-replay live run, protected IPs, authorized lab
direction, named human role, broker readiness, firewall identity and ruleset, TTL,
intent expiry, and duplicate or replay protection. A prepared intent leaves the
firewall untouched. An explicit approval queues a separately validated lease.
Native pfSense evidence cannot satisfy the automatic response policy, including
when its Wazuh rule is allowlisted or overridden to a higher level.

The optional fields use the existing version 2 JSON evidence envelope and SQLite
schema. This release adds no migration or historical backfill. Existing stored
normalized rows, raw payloads, verdicts, and snapshots remain as recorded. Replay
uses the frozen evidence and carries its existing response restrictions. After
deployment, a genuine alert with a new external ID is normalized at reception and
can be used in a new investigation. Re-delivery of an old external ID remains a
duplicate.

## Staging validation

1. Wait for all jobs in [Backend checks](../.github/workflows/tests.yml), including the
   Python matrix, console, PHP fake-PF broker, and isolated Docker rollback jobs.
   Build one immutable, revision-labelled image for both application services.
2. Start the candidate in an isolated staging project with disposable SQLite state
   and an isolated Wazuh feed. Use the
   [isolated deployment instructions](../integrations/rc_staging/README.md) for
   the dry-run smoke test and the [live staging procedure](UNIFIED_LIVE_RESPONSE_UX.md)
   for readiness and authorization testing. Keep automatic response disabled and
   use a mocked broker for confirmation tests.
3. Observe a newly received, genuine staging 87702 delivery through the approved
   Wazuh feed. Compare its original payload, normalized envelope, and investigation
   evidence. Verify the direction and available metadata, one correlation evidence
   ID, and no shared management entity. Check the guarded network and judge inputs
   for pseudonymized endpoint and host values.
4. For a completed live review of an in-scope source and destination, prepare a
   Manual Analyst intent with an approver account. Verify its run ID, source, and
   evidence ID. Confirm Standard Policy rejects the review and that preparation
   leaves action and lease execution empty. Exercise explicit approval and expiry
   via the mocked broker. Confirm a replay of a historical generic snapshot still
   presents the original evidence.
5. Use a disposable copy of the staging database to rehearse an image rollback.
   Confirm preexisting evidence and verdicts are readable and that older binaries
   fail live preparation for evidence whose original direction their normalizer
   cannot verify. Reinstall the candidate image on the copy and verify fresh
   delivery again.

The isolated regression command is
`python -m pytest -q tests/test_pfsense_evidence.py tests/test_core.py tests/test_copilot.py tests/test_live_copilot_broker.py tests/test_automatic_response.py tests/test_wazuh_retrieval.py tests/test_sysmon_evidence.py`.

## Production deployment and rollback

Use a separately authorized operator maintenance window after staging acceptance.

1. Record current backend and worker image digests, the effective deployment
   configuration and health, and any unresolved lease work. Create an application
   backup with `python -m scripts.backup --db <database-path> --output <restricted-backup-path>`
   and validate the backup copy. Preserve configuration, persistent state, and
   broker cleanup credentials under existing operator procedures.
2. Hold new response approvals and coordinate ingress during the image swap.
   Recreate the backend and worker together from the same reviewed image using the
   existing production deployment configuration and broker overlay. Verify both
   image revisions, application and worker health, and broker readiness before
   resuming the approved flow. No firewall ruleset, broker acceptance, or Wazuh
   configuration change is required for this release.
3. Observe the next genuine production alert and check the original record and new
   investigation through the authorized UI. Confirm the normalized metadata and
   expected policy status. Retain historical cases for comparison without injecting
   or replaying signals into the production ingest feed.
4. If validation fails, suspend new approvals and use the
   [existing live-response rollback procedure](UNIFIED_LIVE_RESPONSE_UX.md#safe-rollback-and-acceptance-checklist)
   to preserve and reconcile any outstanding leases before stopping the cleanup
   worker. Restore the prior matched backend and worker images with their approved
   configuration and verify health before resuming ingress. Retain the current
   compatible SQLite database and broker journal. The previous normalizer will
   handle new pfSense deliveries as it did before this release, and its live policy
   can reject candidate-era pfSense evidence at the raw direction check. Use the
   consistent backup only if recovery of damaged state requires it.
