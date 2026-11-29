import json
import logging
import threading
import time
import uuid

import httpx

from .agents import analyze
from .anon import Anon
from .incident import Grouper
from .llm import LLM
from .managed_response import MODE, ManagedResponse
from .pfsense_broker import LIVE_MODE, LeaseBrokerClient, broker_acceptance
from .shuffle import deliver_pending
from .storage import Store
from .thehive import sync_pending
from .tools import ToolRequest
from .tools import execute as execute_tool
from .virustotal import enrich_pending
from .wazuh_retrieval import retrieve

log = logging.getLogger("agentsoc.service")


class Service:
    def __init__(
        self,
        settings,
        *,
        managed_transport=None,
        managed_clock=time.time,
        indexer_transport=None,
        broker_worker=False,
        broker_http_transport=None,
    ):
        self.settings = settings
        self.store = Store(settings.db, host_ips=settings.host_ips)
        if managed_transport is not None:
            if settings.response_mode != "dry-run" or settings.pfsense_live_enabled or settings.demo:
                raise ValueError("Managed simulation requires a non-demo dry-run configuration")
            self.store.managed = ManagedResponse(self.store, settings, managed_transport, clock=managed_clock)
        elif settings.pfsense_broker_url or settings.response_mode == LIVE_MODE:
            proof = broker_acceptance(
                settings, current=settings.response_mode == LIVE_MODE and settings.pfsense_live_enabled
            )
            broker = (
                LeaseBrokerClient.from_settings(settings, transport=broker_http_transport)
                if broker_worker
                else None
            )
            self.store.managed = ManagedResponse(
                self.store, settings, broker, clock=managed_clock, proof=proof
            )
        self.llm = LLM(settings, self.store)
        self.indexer_transport = indexer_transport
        self.owner = uuid.uuid4().hex
        self.lock = threading.Lock()
        self.managed_warning_at = 0

    def tick_managed(self):
        if self.store.managed is not None:
            return self.store.managed.tick()
        now = time.monotonic()
        if now >= self.managed_warning_at:
            self.managed_warning_at = now + 60
            with self.store.connect() as db:
                unresolved = db.execute(
                    """SELECT count(*) FROM managed_block_leases l JOIN actions a ON a.id=l.action_id
                    WHERE a.mode IN (?,?) AND (l.next_retry_at>=0 OR a.result IN ('unblock_failed','reconciliation_required'))""",
                    (MODE, LIVE_MODE),
                ).fetchone()[0]
            if unresolved:
                log.warning("managed.execution_unavailable", extra={"details": {"unresolved": unresolved}})
        return False

    def tick(self, now=None):
        with self.lock:
            self.store.recover(stale_only=True)
            self.store.heartbeat(self.owner)
            with self.store.connect() as db:
                db.execute("BEGIN IMMEDIATE")
                group = Grouper(
                    gap=self.settings.gap,
                    quiet=self.settings.quiet,
                    host_ips=self.settings.host_ips,
                    hi=self.settings.hi_level,
                    cap=self.settings.cap,
                )
                rows = db.execute(
                    "SELECT * FROM inbox WHERE case_id IS NULL AND correlation_status='pending' ORDER BY received,rowid"
                ).fetchall()
                for row in rows:
                    group.add(json.loads(row["alert"]), row["received"], json.loads(row["normalized"]))
                for incident in group.ready(now):
                    cid = self.store.enqueue(incident, db=db, settings=self.settings)
                    log.info(
                        "incident.created",
                        extra={
                            "case_id": cid,
                            "details": {
                                "alert_count": len(incident["raw_ids"]),
                                "dropped_rows": incident["dropped_rows"],
                            },
                        },
                    )
                for case in db.execute(
                    "SELECT * FROM cases WHERE status='queued' AND latest_run_id IS NULL"
                ).fetchall():
                    self.store.new_run(case["id"], db=db, settings=self.settings)
            for _ in range(20):
                job = self.store.claim_job(self.owner, lease=self.settings.lease_seconds)
                if not job:
                    break
                self.handle(job["case_id"], job=job)
            self.store.heartbeat(self.owner)

        # External I/O is outside the analysis transaction and never changes job success.
        if not self.settings.demo:
            for name, enabled, operation in (
                ("virustotal", self.settings.vt_key, enrich_pending),
                ("thehive", self.settings.thehive_url, sync_pending),
                ("shuffle", self.settings.shuffle_hook, deliver_pending),
            ):
                if enabled:
                    try:
                        operation(self.store, self.settings)
                    except Exception:
                        log.warning(name + ".cycle_failed")
                    finally:
                        self.store.heartbeat(self.owner)

    def handle(self, cid, job=None):
        if job is None:
            raise ValueError("Investigation requires a claimed durable job")
        run = self.store.get_run(job["run_id"])
        anon = Anon(
            self.settings.hosts,
            secrets=(
                self.settings.ingest_key,
                self.settings.approve_key,
                self.settings.llm_key,
                self.settings.admin_password,
                self.settings.tg_token,
                *self.settings.integration_secrets,
            ),
        )
        self.llm.run_id, self.llm.attempt = run["id"], job["attempts"]
        self.llm.prompt_version = run["prompt_version"]
        with self.store.connect() as db:
            db.execute(
                "UPDATE runs SET parameters=? WHERE id=?",
                (
                    json.dumps(
                        {
                            "temperature": 0,
                            "max_tokens": 2048,
                            "max_prompt_bytes": 262144,
                            "min_confidence": self.settings.confidence,
                            "evidence_cap": self.settings.cap,
                        }
                    ),
                    run["id"],
                ),
            )
            db.execute(
                "UPDATE runs SET provider=?,model=?,mode=? WHERE id=?",
                (
                    "mock" if self.settings.llm_mode == "mock" else "openai-compatible",
                    self.settings.llm_model or None,
                    self.settings.llm_mode,
                    run["id"],
                ),
            )
        stop = threading.Event()

        def maintain_lease():
            while not stop.wait(min(5, self.settings.lease_seconds / 3)):
                self.store.heartbeat(self.owner, job["id"], self.settings.lease_seconds)

        keeper = threading.Thread(target=maintain_lease, daemon=True)
        keeper.start()
        try:
            state = run["evidence"].get("indexer_retrieval", {}).get("status")
            if not run["replay"] and state in {"pending", "collecting"}:
                run = self.finalize_evidence(job, run, state, anon)
                if run is None:
                    return
            evidence = execute_tool(
                self.store,
                ToolRequest(name="incident_evidence", run_id=run["id"], limit=self.settings.cap),
                anon,
                incident_id=cid,
            )
            context = []
            entities = run["evidence"].get("entities", [])
            if entities:
                context.append(
                    execute_tool(
                        self.store,
                        ToolRequest(name="related_alerts", run_id=run["id"], entity=entities[0]),
                        anon,
                        incident_id=cid,
                    ).model_dump()
                )
            context.append(
                execute_tool(
                    self.store,
                    ToolRequest(name="previous_investigations", run_id=run["id"]),
                    anon,
                    incident_id=cid,
                ).model_dump()
            )
            verdict = analyze(
                {**run["evidence"], "alerts": evidence.items},
                anon,
                cid,
                self.llm,
                self.settings.confidence,
                context,
            )
            if self.store.complete_job(job, verdict, anon.rev, settings=self.settings):
                log.info(
                    "case.created",
                    extra={
                        "case_id": cid,
                        "details": {"verdict": verdict["verdict"], "mode": self.settings.llm_mode},
                    },
                )
                if not run["replay"] and not self.settings.demo:
                    self.notify(cid, verdict)
        except Exception as exc:
            retryable = isinstance(exc, (httpx.TimeoutException, httpx.NetworkError)) or (
                isinstance(exc, httpx.HTTPStatusError)
                and (exc.response.status_code == 429 or exc.response.status_code >= 500)
            )
            error_code = (
                "ProviderHTTP" + str(exc.response.status_code)
                if isinstance(exc, httpx.HTTPStatusError)
                else type(exc).__name__
            )
            self.store.fail_job(job, error_code, retryable)
            log.exception("analysis.failed", extra={"case_id": cid})
        finally:
            stop.set()
            keeper.join(timeout=2)
            self.llm.run_id = None

    def finalize_evidence(self, job, run, state, anon):
        settings = self.settings
        if state == "collecting" or not settings.wazuh_retrieval_enabled or settings.demo:
            stats = {
                "status": "interrupted" if state == "collecting" else "disabled",
                "queries": None if state == "collecting" else 0,
                "retries": None if state == "collecting" else 0,
                "retrieved": 0,
                "duration_ms": None if state == "collecting" else 0,
            }
            return self.store.finish_indexer_snapshot(job, run, [], {}, stats)
        inputs = self.store.begin_indexer_snapshot(job, run, settings.wazuh_source)
        if inputs is None:
            return None
        candidates, primary = inputs
        rows, provenance, stats = retrieve(
            settings,
            candidates,
            primary,
            run["cutoff"],
            max(0, settings.cap - len(run["evidence"]["alerts"])),
            transport=self.indexer_transport,
            reserved_ids=run["evidence"]["raw_ids"],
        )
        if rows:
            probe = Anon(settings.hosts, secrets=anon.secrets)
            trial = probe.obj(run["evidence"]["alerts"] + rows)
            if probe.leaks(json.dumps(trial, ensure_ascii=False)):
                rows, provenance = [], {}
                stats.update(status="failed", error="privacy_guard")
        return self.store.finish_indexer_snapshot(job, run, rows, provenance, stats)

    def notify(self, cid, verdict):
        if self.store.managed is not None:
            # The simulation proposal is already recorded by the transactional local outbox.
            return
        if self.settings.shuffle_hook and self.settings.telegram_notify_chats:
            from .notifications import proposal_event

            case = self.store.get(cid)
            if case and not case["synthetic"] and case["status"] == "pending":
                event = proposal_event(self.store, self.settings, case)
                with self.store.connect() as db:
                    db.execute(
                        "INSERT OR IGNORE INTO notification_outbox(id,case_id,payload) VALUES(?,?,?)",
                        (event["event_id"], cid, json.dumps(event)),
                    )
            return
        if self.settings.tg_token and self.settings.tg_chat:
            try:
                httpx.post(
                    "https://api.telegram.org/bot" + self.settings.tg_token + "/sendMessage",
                    timeout=10,
                    json={
                        "chat_id": self.settings.tg_chat,
                        "text": f"AgentSOC case {cid}: {verdict['verdict']}",
                    },
                ).raise_for_status()
                log.info("telegram.sent", extra={"case_id": cid})
            except Exception:
                log.warning("telegram.failed", extra={"case_id": cid})
