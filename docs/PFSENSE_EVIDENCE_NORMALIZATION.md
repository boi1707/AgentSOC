# pfSense and Snort 3 network evidence normalization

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

The first PR revision also narrowed the Snort fallback to the legacy decoder
or rule 100010. Production Snort 3 uses the Wazuh `json` decoder and the
`snort3` group, so DEMO-02 rule 100102 and the ICMP rule 100101 would have
lost their network classification. Rule 100116 had a legacy `network` group
and could bypass validation of the Snort 3 metadata.

The read-only VPS comparison of commit `fd929da` against 4,478 production alerts
found 29 rule 100116 alerts that changed from network to generic. Every affected
alert had a multicast destination, including `224.0.0.251` and `239.255.255.250`.
The shared validator rejected multicast at either endpoint. Snort 3 now accepts a
valid multicast destination as an observation and continues to reject multicast sources.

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
- The live ingest route admits level 7 and above for all decoders. The normalizer
  supports level-5 rule 87701 for offline and diagnostic evidence. Wazuh's stock
  rule uses `no_log`, and the repository Wazuh integration sample forwards level 7
  and above.
  [AgentSOC Wazuh integration sample](../config/wazuh/integration.xml)
- The Snort 3 JSON path requires decoder `json`, the explicit `agentsoc`,
  `snort3`, and `ids` groups, a Wazuh custom rule ID (100000–120000), and a
  positive numeric `data.sid`. When Snort supplies `data.rule` in
  `gid:sid:rev` format, its SID must match `data.sid`. Both structured
  `src_addr` and `dst_addr` must be valid same-family IPs. Endpoint aliases
  must agree. The reviewed fixtures cover rules 100101 (ICMP), 100102 (RDP),
  and 100116 (UDP). The Wazuh rule and Snort SID identify different layers of
  detection. Other rules that meet the same structural checks can also qualify.
  [Wazuh custom rules](https://documentation.wazuh.com/current/user-manual/ruleset/rules/custom.html)
  [Snort 3 JSON fields](https://docs.snort.org/start/alert_logging)
- Valid Snort 3 IPv4 and IPv6 multicast destinations retain their original
  address in the evidence row. Malformed, scoped, unspecified and loopback
  addresses still fail endpoint validation, as do multicast sources and
  conflicting aliases. Multicast destinations stay out of shared incident
  correlation keys. VirusTotal excludes multicast addresses both when it
  queues IP jobs and when it decides whether to send a request.
- An invalid recognized Snort 3 or pfSense candidate stays out of the legacy
  network path, even with a broad `network` or `firewall` group. Sensor agent
  names and management IPs stay out of correlation keys. The Wazuh manager
  identity also stays out of correlation keys for other alerts. Windows/Sysmon,
  the legacy Snort decoder and group, repository rule 100010, and the existing
  explicit groups for other network integrations retain their classifications.
  Endpoint fields alone do not establish network evidence for arbitrary JSON.

## Policy, investigation, and database compatibility

The authenticated ingest route stores the received payload and normalized JSON
independently. Incident grouping uses the normalized endpoint entities and copies
the evidence row into the investigation snapshot. Indexer retrieval remains scoped
to its existing Sysmon context. The evidence envelope and guarded investigation
inputs expose the new fields through the existing console views. Provider prompts
go through the existing pseudonymization and leak checks. The raw filter log and
embedded previous output stay in the original received payload.

The judge can retain a review or benign verdict. A correlation alone cannot
establish an attack, even if the model reports one. Multicast evidence, including
routine mDNS and SSDP, also requires independent current evidence to support an
attack verdict. Standard Policy still requires
its attack, confidence, grounding, and cited-source checks. Manual Analyst Policy
still requires received, non-synthetic evidence and one unambiguous current network
source with the original direction. Live preparation and confirmation retain all
checks for a current completed non-replay live run, protected IPs, authorized lab
direction, named human role, broker readiness, firewall identity and ruleset, TTL,
intent expiry, and duplicate or replay protection. A prepared intent leaves the
firewall untouched. An explicit approval queues a separately validated lease.
Native pfSense evidence cannot satisfy the automatic response policy, including
when its Wazuh rule is allowlisted or overridden to a higher level.
Multicast-only evidence cannot satisfy the existing live pfSense destination-scope
check. Legacy live SSH proposals also require a cited non-multicast observation
from the proposed source.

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
3. For DEMO-01, observe a new genuine rule 87702 delivery through the approved
   staging Wazuh feed. Compare the original payload, normalized envelope, and
   investigation evidence. Verify the direction, available metadata, one correlation
   evidence ID, and absence of shared management entities. Check the guarded inputs
   for pseudonymized endpoint and host values. Confirm correlation alone leaves
   Standard Policy and automatic response ineligible.
4. For DEMO-02, observe a new genuine Snort 3 rule 100102 RDP delivery. Verify
   network classification and original direction in its investigation. Check that
   ICMP 100101 and UDP 100116 also classify as network when available. For each
   completed, in-scope live review from DEMO-01 and DEMO-02, verify that Standard
   Policy rejects and that Manual Analyst preparation references the correct run,
   source, and evidence IDs. Confirm preparation creates no executing action or lease.
5. Exercise explicit approval, lease expiration, and replay rejection with the
   mocked broker. On an independently authorized staging appliance, repeat
   DEMO-02 using the existing live staging procedure. Record the approved lease,
   independently observed TCP interruption and recovery, and verified cleanup.
6. Use a disposable copy of the staging database to rehearse an image rollback.
   Confirm preexisting evidence and verdicts are readable and that older binaries
   fail live preparation for evidence whose original direction their normalizer
   cannot verify. Reinstall the candidate image on the copy and verify fresh
   delivery again.
7. Check rule 100116 for IPv4 and IPv6 multicast destinations. Compare the raw
   endpoints with both the normalized row and the investigation snapshot. Check
   that two unrelated sources sharing one multicast destination stay in separate
   incidents, enrichment queues no reputation request for the destination, and
   multicast-only evidence cannot prepare a live containment intent.
8. Repeat the VPS compatibility comparison against the same consistent snapshot
   of 4,478 alerts. Use the candidate image in a network-isolated container with
   a read-only snapshot mount. Compare the stored classification with the
   candidate normalizer and record aggregate results. Acceptance requires 4/4
   required samples, zero normalization errors, and zero net-to-non-net
   regressions. Verify that the 29 previously regressed rule 100116 multicast
   alerts stay network evidence and that the nine expected rule 87702 corrections
   still classify as network. Record the candidate SHA and corpus size.

The isolated regression command is
`python -m pytest -q tests/test_production_network_evidence.py tests/test_pfsense_evidence.py tests/test_core.py tests/test_copilot.py tests/test_live_copilot_broker.py tests/test_automatic_response.py tests/test_external_integrations.py tests/test_evidence_privacy_grounding.py tests/test_wazuh_retrieval.py tests/test_sysmon_evidence.py`.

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
3. Observe the next genuine pfSense and Snort 3 production deliveries and check the
   original records and new investigations through the authorized UI. Confirm the
   normalized metadata and expected policy status. Use historical cases for
   read-only comparison.
4. If validation fails, suspend new approvals and use the
   [existing live-response rollback procedure](UNIFIED_LIVE_RESPONSE_UX.md#safe-rollback-and-acceptance-checklist)
   to preserve and reconcile any outstanding leases before stopping the cleanup
   worker. Restore the prior matched backend and worker images with their approved
   configuration and verify health before resuming ingress. Retain the current
   compatible SQLite database and broker journal. The previous normalizer will
   handle new pfSense deliveries as it did before this release, and its live policy
   can reject candidate-era pfSense evidence at the raw direction check. Use the
   consistent backup only if recovery of damaged state requires it.
