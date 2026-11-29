# AgentSOC integrated release candidate

The integration branch starts at reviewed `main` commit `b93d69116186f8337851ab719c155999bc6447f8` (PR #18). The four source revisions were cherry-picked with provenance. The source PRs remain separate and unmerged.

| Source PR | Exact head | Integration commit |
| --- | --- | --- |
| [#19](https://github.com/boi1707/AgentSOC/pull/19) · Copilot memory | `49fe313c0f8d5aefde2a4cc372d4d82d4efec219` | `56087eb` |
| [#20](https://github.com/boi1707/AgentSOC/pull/20) · Automatic response policy | `159c98c86072f518ee8bc5bddddcc430acad45a1` | `4558141` |
| [#21](https://github.com/boi1707/AgentSOC/pull/21) · Notification Gateway | `febc612da16da2f6dd140f3015382c0d66e2023b` | `f551f4b` |
| [#22](https://github.com/boi1707/AgentSOC/pull/22) · Telegram poller | `f36f2f075f25a018f94a8c4b9a87e603db5ab820` | `e9e97a7` |

Git resolved the overlapping code without textual conflicts. The assistant API keeps both shared thread routing and the signed dry-run dispatch guard. The Copilot keeps the memory-first intent check. Mixed Vietnamese-English operational time-window queries use the current evidence overview even when an old case page is selected. Web renders conversation replies separately from incident cards, and its automatic response state remains distinct from manual approvals. The shared Shuffle bridge preserves signed callbacks, private replies and policy lifecycle labels. The combined schema is v7.

## Isolated topology

Use [this standalone Compose file](compose.yml) on a disposable Linux VM with Docker Compose v2. Keep production networks, mounts, bots, credentials and data outside the VM. The backend and worker share the RC-only `backend-state` volume. Web and ingest are published only to host loopback, by default port 18000. Open the browser in the VM or use a tunnel to the authorized staging host.

The two external services share the **RC backend container's** network namespace. The poller allows only `http://127.0.0.1:8000` in the explicit RC profile. The gateway listens only at `127.0.0.1:8788` there. This port is not published. The gateway ledger and poller offset are on independent project-scoped volumes, `gateway-state` and `poller-state`. The external programs' production defaults still use the original WireGuard endpoints and paths. The RC flag does not allow an arbitrary endpoint or state path. [Compose service networking](https://docs.docker.com/reference/compose-file/services/#network_mode)

## Ordered staging rollout

1. Review the exact candidate revision, systemd unit diffs and image build. Provision files from [rc.env](rc.env.example), [backend.env](backend.env.example), [bridge.json](bridge.example.json) and [notify.json](notify.example.json) outside the checkout. Use an unused test bot and two private test chats. Create the second mapped local account in the staging backend. Use a newly generated callback secret matching only the RC backend and poller, and a different newly generated gateway ingress key. Keep these files root-owned and give the stage container's group 10001 read access to its mounted JSON files with mode `0640`.
2. From the RC checkout, define the project command below and start the app before the external services. The file pins `RESPONSE_MODE=dry-run`, `PFSENSE_LIVE_ENABLED=0` and `AUTO_RESPONSE_MODE=disabled`. It disables broker, Indexer, TheHive, VirusTotal and external Shuffle connections. The default LLM is mock. A paid provider test needs separate authorization and an independent test key.

   ```bash
   rc() {
     docker compose --project-name agentsoc-copilot-rc --env-file /etc/agentsoc-copilot-rc/rc.env \
       -f integrations/rc_staging/compose.yml "$@"
   }
   rc --profile telegram config --quiet
   rc build backend notification-gateway
   rc up -d --wait backend worker
   rc up -d --wait notification-gateway
   # Start the poller only after verifying this is the dedicated test bot.
   rc up -d --wait telegram-poller
   ```

   The Telegram services are profiled and started explicitly. For independent systemd operation use `agentsoc-copilot-rc.service`, `agentsoc-copilot-rc-external@notification-gateway.service` and `agentsoc-copilot-rc-external@telegram-poller.service`. Validate the staging units before starting them and keep production unit names untouched. [Compose profiles](https://docs.docker.com/compose/how-tos/profiles/)

3. Check backend readiness, linked private thread state, exact recall, signed callback rejection, and dry-run results. Use the [combined regression suite](../../tests/test_integrated_release_candidate.py) for offline acceptance. For controlled gateway ingress, submit a sanitized event **inside** the gateway namespace using its staging config for authentication. The following probe is intentionally filtered and must create no Telegram delivery:

   ```bash
   rc exec -T notification-gateway python - <<'PY'
   import json
   from urllib.request import Request, urlopen
   from integrations.notification_gateway.notify_gateway import read_config
   data = {"event": "proposal.created", "event_id": "staging:level7", "case_id": "staging-probe", "priority": 7}
   req = Request("http://127.0.0.1:8788/notify", json.dumps(data).encode(),
                 {"Content-Type": "application/json", "X-AgentSOC-Notify-Key": read_config()["ingress_key"]})
   with urlopen(req, timeout=5) as response:
       assert json.load(response) == {"success": True, "accepted": False, "reason": "filtered"}
   PY
   ```

   Replay only synthetic notification envelopes or verified test-outbox payloads. Verify both recipients independently by Telegram message ID and by the gateway's delivery records. A successful gateway webhook is queue acceptance. The RC topology uses local envelope submission, so isolated external Shuffle forwarding still requires its own staging acceptance.

## Backups and rollback

Take a consistent app SQLite backup with `rc exec -T backend python -m scripts.backup --db /app/data/agentsoc.db --output /app/data/rc-app.backup.sqlite3`. Copy the backup to restricted storage with `rc cp`. Stop the staging poller before capturing `/var/lib/agentsoc-rc/poller/next_offset`. Back up the gateway ledger with SQLite's online backup API or stop the gateway after ingress and capture a consistent copy. Run `PRAGMA quick_check` on both restored SQLite copies. Keep secrets outside source and use separate protected storage for release metadata, units, checksums and offsets.

On rollback, pause staging ingress first and stop the poller and gateway before stopping the backend and worker. Preserve both ledgers, callback receipts and the newest polling offset. Test previous versions against disposable copies before replacing RC images. Keep the original volumes, and avoid `down --volumes` during rollback. The previous v6 source can read the tested migrated copy, but cannot authorize or reconcile automatic-policy leases. A future armed environment must suspend admission and verify owned cleanup before image rollback. Exact external release parity requires sanitized deployed file checksums and staging comparison.

## Acceptance evidence

- Python regression suites cover owner isolation, memory and provider retry, mixed-language routing, shared threads, manual approvals and both callback families. Browser automation checks exact recall after reload with a simulated provider.
- The automatic response suite passes actual live-fixture policy outbox events to the gateway validator and verifies independent recipient rows. It exercises all five lifecycle types across activation, expiry and reconciliation. The dedicated PHP job checks the broker against fake PF. No real firewall behavior is inferred.
- The migration suite executes the exact historical v6 source with a populated conversation and checks v7 preservation and v6 reopening of a copy. The existing Docker gate independently checks the historical image against a migrated copy. A second Docker step checks the RC loopback listener and separate writable state with a filtered event and a poller setup probe. It does not start Telegram polling.
- Remaining live acceptance includes provider behavior, Telegram delivery and callback receipts for both test chats, external Shuffle forwarding, deployed source comparison, and pfSense verification in a separately authorized lab.
