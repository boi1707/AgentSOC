import json
import sqlite3
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

from .adapters.wazuh import normalize
from .managed_response import LOCAL_ONLY_AVAILABLE
from .managed_response import MODE as MANAGED_MODE
from .migrations import migrate
from .pfsense_broker import LIVE_MODE
from .virustotal import public_ips, sha256_values
from .wazuh_retrieval import PROMPT_VERSION as INDEXER_PROMPT_VERSION

SCHEMA = """
CREATE TABLE IF NOT EXISTS inbox(id TEXT PRIMARY KEY, received REAL NOT NULL, alert TEXT NOT NULL,
                                case_id TEXT);
CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY, created REAL NOT NULL, status TEXT NOT NULL,
    incident TEXT NOT NULL, verdict TEXT NOT NULL DEFAULT '{}', restore TEXT NOT NULL DEFAULT '{}');
CREATE TABLE IF NOT EXISTS ledger(id INTEGER PRIMARY KEY, ts REAL NOT NULL, case_id TEXT NOT NULL,
    agent TEXT NOT NULL, mode TEXT NOT NULL, prompt TEXT NOT NULL, response TEXT, evidence TEXT NOT NULL,
    usage TEXT NOT NULL, duration_ms REAL NOT NULL, error TEXT);
CREATE TABLE IF NOT EXISTS actions(id INTEGER PRIMARY KEY, ts REAL NOT NULL, case_id TEXT NOT NULL,
    action TEXT NOT NULL, ip TEXT, mode TEXT NOT NULL, result TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS inbox_pending ON inbox(case_id, received);
"""


class Store:
    def __init__(self, path, *, host_ips=None):
        self.path = path
        self.managed = None
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.executescript(SCHEMA)
            migrate(db, host_ips=host_ips)
        # Raw evidence and restoration maps are local-only data.
        Path(path).chmod(0o600)

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=15)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    def ingest(self, alert, received=None, *, host_ips=None, synthetic=False, source="wazuh"):
        normalized = normalize(alert, host_ips)
        received_at = time.time() if received is None else received
        normalized["received_at"] = received_at
        internal_id = alert["id"] if source == "wazuh" else source + ":" + alert["id"]
        normalized["source"] = source
        normalized["evidence"]["id"] = internal_id
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute(
                "SELECT 1 FROM inbox WHERE source=? AND external_id=?", (source, alert["id"])
            ).fetchone():
                return False
            # Preserve legacy IDs when possible, but never drop a different source's event on a PK collision.
            while db.execute("SELECT 1 FROM inbox WHERE id=?", (internal_id,)).fetchone():
                internal_id = uuid.uuid4().hex
            normalized["evidence"]["id"] = internal_id
            cur = db.execute(
                "INSERT OR IGNORE INTO inbox(id,received,alert,source,external_id,normalized,severity,event_type,synthetic,correlation_status,provenance) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (
                    internal_id,
                    received_at,
                    json.dumps(alert),
                    source,
                    alert["id"],
                    json.dumps(normalized),
                    normalized["severity"],
                    normalized["event_type"],
                    int(synthetic),
                    normalized["correlation_status"],
                    "synthetic" if synthetic else "received",
                ),
            )
            if cur.rowcount == 1:
                self.audit("ingestion:" + source, "alert.received", internal_id, "accepted", db=db)
            return cur.rowcount == 1

    def pending_alerts(self):
        with self.connect() as db:
            return db.execute(
                "SELECT * FROM inbox WHERE case_id IS NULL AND correlation_status='pending' ORDER BY received,rowid"
            ).fetchall()

    def enqueue(self, incident, *, db=None, settings=None):
        if db is None:
            with self.connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                return self.enqueue(incident, db=connection, settings=settings)
        cid = uuid.uuid4().hex
        db.execute(
            "INSERT INTO cases(id,created,status,incident) VALUES(?,?,?,?)",
            (cid, time.time(), "queued", json.dumps(incident)),
        )
        db.executemany(
            "UPDATE inbox SET case_id=?,correlation_status='correlated' WHERE id=? AND case_id IS NULL",
            [(cid, aid) for aid in incident["raw_ids"]],
        )
        db.executemany(
            "INSERT OR IGNORE INTO incident_alerts VALUES(?,?,?)",
            [(cid, aid, "shared entity within received-time window") for aid in incident["raw_ids"]],
        )
        synthetic = db.execute("SELECT max(synthetic) FROM inbox WHERE case_id=?", (cid,)).fetchone()[0] or 0
        unknown = db.execute(
            "SELECT count(*) FROM inbox WHERE case_id=? AND provenance='legacy_unknown'", (cid,)
        ).fetchone()[0]
        db.execute(
            "UPDATE cases SET synthetic=?,provenance=? WHERE id=?",
            (synthetic, "synthetic" if synthetic else "legacy_unknown" if unknown else "received", cid),
        )
        self.new_run(cid, incident, db=db, settings=settings)
        return cid

    def get(self, cid):
        with self.connect() as db:
            row = db.execute("SELECT * FROM cases WHERE id=?", (cid,)).fetchone()
        return self.decode(row) if row else None

    @staticmethod
    def decode(row):
        data = dict(row)
        for key in ("incident", "verdict", "restore"):
            data[key] = json.loads(data[key])
        return data

    def cases(self):
        with self.connect() as db:
            return [self.decode(r) for r in db.execute("SELECT * FROM cases ORDER BY created DESC LIMIT 100")]

    def finish(self, cid, verdict, restore):
        with self.connect() as db:
            db.execute(
                "UPDATE cases SET status='pending',verdict=?,restore=? WHERE id=? AND status='queued'",
                (json.dumps(verdict), json.dumps(restore), cid),
            )

    def claim(
        self,
        cid,
        *,
        actor="legacy-reviewer",
        mode="dry-run",
        action="approve",
        ip=None,
        expected_run=None,
        settings=None,
        authenticated=False,
        channel=None,
    ):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            managed = mode == MANAGED_MODE and action == "approve"
            now = self.managed.clock() if managed and self.managed else time.time()
            if settings is not None:
                from .approvals import validate

                row = db.execute("SELECT * FROM cases WHERE id=?", (cid,)).fetchone()
                if not row:
                    return False
                case = self.decode(row)
                run = db.execute("SELECT * FROM runs WHERE id=?", (case["latest_run_id"],)).fetchone()
                ip = validate(case, dict(run) if run else None, expected_run, action, settings, now=now)
            if managed:
                from fastapi import HTTPException

                if (
                    not self.managed
                    or not self.managed.accepting
                    or not authenticated
                    or settings is None
                    or not self.managed.authorized(db, actor)
                ):
                    raise HTTPException(403, "Managed response requires an enabled named approver")
                try:
                    self.managed.validate_evidence(db, case, run, ip)
                except (ValueError, KeyError, TypeError, IndexError, AttributeError):
                    raise HTTPException(400, "Case is not eligible under managed response policy") from None
            status = "pending_execution" if managed else "executing"
            changed = db.execute(
                "UPDATE cases SET status=? WHERE id=? AND status='pending' AND workflow_status!='closed'",
                (status, cid),
            ).rowcount
            if not changed:
                return False
            case = self.decode(db.execute("SELECT * FROM cases WHERE id=?", (cid,)).fetchone())
            requester = db.execute(
                "SELECT requested_by FROM runs WHERE id=?", (case["latest_run_id"],)
            ).fetchone()
            intent = db.execute(
                "INSERT INTO actions(ts,case_id,action,ip,mode,result,actor,requested_by,evidence,run_id,lease_until,approved_by,rejected_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    now,
                    cid,
                    action,
                    ip,
                    mode,
                    status,
                    actor,
                    requester[0] if requester else None,
                    json.dumps(case["verdict"].get("evidence_ids", [])),
                    case["latest_run_id"],
                    None if managed else now + 60,
                    actor if action == "approve" else None,
                    actor if action == "reject" else None,
                ),
            )
            if channel:
                db.execute("INSERT INTO response_decision_channels VALUES(?,?)", (intent.lastrowid, channel))
            if managed:
                self.managed.queue(db, case, run, intent.lastrowid, ip, actor, now)
            self.audit(actor, "response." + action, cid, "claimed", db=db)
            return True

    def record_action(self, cid, action, ip, mode, status, actor="legacy-reviewer"):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("UPDATE cases SET status=? WHERE id=?", (status, cid))
            changed = db.execute(
                "UPDATE actions SET result=?,ip=?,mode=?,actor=?,completed_at=? WHERE case_id=? AND result='executing'",
                (status, ip, mode, actor, time.time(), cid),
            ).rowcount
            if not changed:
                db.execute(
                    "INSERT INTO actions(ts,case_id,action,ip,mode,result,actor,completed_at) VALUES(?,?,?,?,?,?,?,?)",
                    (time.time(), cid, action, ip, mode, status, actor, time.time()),
                )
            if action in {"approve", "reject"}:
                completed = db.execute(
                    "SELECT * FROM actions WHERE case_id=? AND action=? AND result=? ORDER BY id DESC LIMIT 1",
                    (cid, action, status),
                ).fetchone()
                self.queue_response(db, completed)
            db.execute("UPDATE thehive_sync SET available=0 WHERE case_id=?", (cid,))
            self.audit(actor, "response." + action, cid, status, db=db)

    @staticmethod
    def queue_response(db, action):
        from .automatic_response import authorization

        case = db.execute("SELECT synthetic FROM cases WHERE id=?", (action["case_id"],)).fetchone()
        if not case or case["synthetic"]:
            return
        event_id = uuid.uuid4().hex
        simulated = action["mode"] == MANAGED_MODE
        event = {
            "schema_version": 1,
            "event_id": event_id,
            "event": "response.completed",
            "case_id": action["case_id"],
            "action_id": action["id"],
            "decision": action["action"],
            "ip": action["ip"],
            "status": action["result"],
            "mode": action["mode"],
            "blocked": action["result"] == "blocked" and action["mode"] == "ssh",
            "verification_status": action["verification_status"],
            "completed_at": action["completed_at"],
        }
        if action["mode"] == LIVE_MODE:
            from integrations.shuffle.lifecycle import stamp

            stamp(db, event)
        if simulated:
            event.update(simulated=True, traffic_verified=False)
        elif action["mode"] == LIVE_MODE:
            event.update(traffic_verified=False)
        if automatic := authorization(action):
            event.update(automatic, decision="approve", traffic_verified=False)
        db.execute(
            """INSERT OR IGNORE INTO shuffle_outbox(id,action_id,case_id,payload,status,available)
               VALUES(?,?,?,?,?,?)""",
            (
                event_id,
                action["id"],
                action["case_id"],
                json.dumps(event),
                "local_only" if simulated else "pending",
                LOCAL_ONLY_AVAILABLE if simulated else 0,
            ),
        )

    def recover(self, *, stale_only=False):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            recovering = db.execute(
                "SELECT id FROM actions WHERE result='executing' AND mode NOT IN ('managed-simulation','pfsense')"
                + (" AND (lease_until IS NULL OR lease_until<?)" if stale_only else ""),
                (time.time(),) if stale_only else (),
            ).fetchall()
            if stale_only:
                db.execute(
                    "UPDATE cases SET status='action_unknown' WHERE status='executing' AND NOT EXISTS(SELECT 1 FROM managed_block_leases l WHERE l.case_id=cases.id AND l.run_id=cases.latest_run_id) AND (id IN (SELECT case_id FROM actions WHERE result='executing' AND (lease_until IS NULL OR lease_until<?)) OR NOT EXISTS(SELECT 1 FROM actions a WHERE a.case_id=cases.id AND a.result='executing'))",
                    (time.time(),),
                )
                db.execute(
                    "UPDATE actions SET result='action_unknown' WHERE result='executing' AND mode NOT IN ('managed-simulation','pfsense') AND (lease_until IS NULL OR lease_until<?)",
                    (time.time(),),
                )
            else:
                db.execute(
                    "UPDATE cases SET status='action_unknown' WHERE status='executing' AND NOT EXISTS(SELECT 1 FROM managed_block_leases l WHERE l.case_id=cases.id AND l.run_id=cases.latest_run_id)"
                )
                db.execute(
                    "UPDATE actions SET result='action_unknown' WHERE result='executing' AND mode NOT IN ('managed-simulation','pfsense')"
                )
            for row in recovering:
                action = db.execute("SELECT * FROM actions WHERE id=?", (row["id"],)).fetchone()
                if action["result"] == "action_unknown":
                    if action["action"] == "reject":
                        db.execute("UPDATE cases SET status='rejected' WHERE id=?", (action["case_id"],))
                        db.execute(
                            "UPDATE actions SET result='rejected',completed_at=? WHERE id=?",
                            (time.time(), action["id"]),
                        )
                        action = db.execute("SELECT * FROM actions WHERE id=?", (row["id"],)).fetchone()
                    self.queue_response(db, action)
                    db.execute("UPDATE thehive_sync SET available=0 WHERE case_id=?", (action["case_id"],))

    def metrics(self):
        with self.connect() as db:
            alerts, last = db.execute("SELECT count(*),max(received) FROM inbox").fetchone()
            cases = db.execute("SELECT count(*) FROM cases").fetchone()[0]
            calls, blocked, errors, call_ms = db.execute(
                "SELECT count(*),coalesce(sum(error='Blocked'),0),"
                "coalesce(sum(error IS NOT NULL AND error!='Blocked'),0),"
                "avg(CASE WHEN error IS NULL OR error!='Blocked' THEN duration_ms END) FROM ledger WHERE agent IN ('net','host','judge')"
            ).fetchone()
            analysis_ms = db.execute(
                "SELECT avg(duration) FROM (SELECT sum(duration_ms) AS duration FROM ledger GROUP BY case_id)"
            ).fetchone()[0]
            pending = db.execute("SELECT count(*) FROM inbox WHERE case_id IS NULL").fetchone()[0]
        return {
            "alerts_received": alerts,
            "incidents": cases,
            "unprocessed_alerts": pending,
            "last_alert_at": last,
            "llm_calls": calls - blocked,
            "blocked_egress": blocked,
            "llm_errors": errors,
            "average_call_ms": call_ms,
            "average_analysis_ms": analysis_ms,
        }

    def audit(self, actor, action, target, result, *, db=None):
        if db is None:
            with self.connect() as connection:
                return self.audit(actor, action, target, result, db=connection)
        db.execute(
            "INSERT INTO audit(ts,actor,action,target,result) VALUES(?,?,?,?,?)",
            (time.time(), actor, action, target, result),
        )

    def new_run(self, cid, snapshot=None, *, parent=None, actor="worker", db=None, settings=None):
        if db is None:
            with self.connect() as connection:
                connection.execute("BEGIN IMMEDIATE")
                return self.new_run(
                    cid, snapshot, parent=parent, actor=actor, db=connection, settings=settings
                )
        case = db.execute("SELECT * FROM cases WHERE id=?", (cid,)).fetchone()
        if not case:
            raise KeyError(cid)
        if parent is None and case["status"] == "executing":
            raise ValueError("Response is executing")
        if parent is not None:
            original = db.execute("SELECT * FROM runs WHERE id=? AND case_id=?", (parent, cid)).fetchone()
            if not original:
                raise ValueError("Replay parent is not an investigation of this incident")
            snapshot, cutoff = json.loads(original["evidence"]), original["cutoff"]
            if snapshot.get("indexer_retrieval", {}).get("status") in {"pending", "collecting"}:
                raise ValueError("Replay parent evidence is still being finalized")
        else:
            snapshot = snapshot or json.loads(case["incident"])
            cutoff = time.time()
            if (
                settings
                and settings.wazuh_retrieval_enabled
                and not settings.demo
                and not case["synthetic"]
                and case["provenance"] == "received"
            ):
                snapshot = {**snapshot, "indexer_retrieval": {"status": "pending"}}
        rid = uuid.uuid4().hex
        now = time.time()
        db.execute(
            "INSERT INTO runs(id,case_id,created,status,evidence,cutoff,prompt_version,provider,model,mode,replay,parent_run_id,requested_by) VALUES(?,?,?,'queued',?,?,?,?,?,?,?,?,?)",
            (
                rid,
                cid,
                now,
                json.dumps(snapshot),
                cutoff,
                INDEXER_PROMPT_VERSION if "indexer_retrieval" in snapshot else "net-host-judge-v3",
                None if not settings else "mock" if settings.llm_mode == "mock" else "openai-compatible",
                settings.llm_model if settings and settings.llm_mode == "live" else None,
                settings.llm_mode if settings else "unconfigured",
                int(parent is not None),
                parent,
                actor,
            ),
        )
        db.execute(
            "INSERT INTO jobs(id,kind,run_id,case_id,status,available,created) VALUES(?,'investigate',?,?,'queued',?,?)",
            (uuid.uuid4().hex, rid, cid, now, now),
        )
        db.executemany(
            "INSERT INTO steps(id,run_id,role,status,attempt) VALUES(?,?,?,'queued',0)",
            [(uuid.uuid4().hex, rid, role) for role in ("net", "host", "judge")],
        )
        if parent is None:
            db.execute(
                "UPDATE cases SET latest_run_id=?,workflow_status='investigating' WHERE id=?", (rid, cid)
            )
        self.audit(
            actor, "investigation.queued" if not parent else "investigation.replay", rid, "queued", db=db
        )
        return rid

    @staticmethod
    def _owns_indexer_job(db, job):
        return db.execute(
            "SELECT 1 FROM jobs WHERE id=? AND run_id=? AND owner=? AND attempts=? AND status='running' AND lease_until>?",
            (job["id"], job["run_id"], job["owner"], job["attempts"], time.time()),
        ).fetchone()

    def begin_indexer_snapshot(self, job, run, source):
        """Reserve the one external collection attempt before sending any queries."""
        snapshot = run["evidence"]
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if not self._owns_indexer_job(db, job):
                return None
            reserved = db.execute(
                "UPDATE runs SET evidence=? WHERE id=? AND json_extract(evidence,'$.indexer_retrieval.status')='pending'",
                (json.dumps({**snapshot, "indexer_retrieval": {"status": "collecting"}}), run["id"]),
            )
            if not reserved.rowcount:
                return None
            linked = db.execute(
                "SELECT id,source,external_id FROM inbox WHERE case_id=?", (job["case_id"],)
            ).fetchall()
            ranked = {row["id"]: n for n, row in enumerate(snapshot["alerts"]) if row["kind"] == "host"}
            anchors = sorted(
                (row["id"] for row in linked if row["source"] == source and row["id"] in ranked),
                key=ranked.__getitem__,
            )
            records = dict(
                db.execute(
                    "SELECT id,alert FROM inbox WHERE id IN (SELECT value FROM json_each(?)) AND case_id=?",
                    (json.dumps(anchors), job["case_id"]),
                )
            )
        return [json.loads(records[aid]) for aid in anchors if aid in records], {
            (row["source"], row["external_id"]) for row in linked
        }

    def finish_indexer_snapshot(self, job, run, rows, provenance, stats):
        snapshot = run["evidence"]
        reserved_ids = set(snapshot["raw_ids"]) | {row["id"] for row in snapshot["alerts"]}
        rows = [row for row in rows if row["id"] not in reserved_ids]
        stats = {
            **stats,
            "accepted": len(rows),
            "rejected": stats["retrieved"] - len(rows),
            "correlation_reasons": sorted({row["correlation_reason"] for row in rows}),
        }
        if not rows and stats["status"] == "matched":
            stats["status"] = "no_match"
        frozen = {
            **snapshot,
            # The previous worker only reads alerts. Keep contextual rows behind
            # an additive key so a rollback cannot analyze them as primary.
            "indexer_context": rows,
            "indexer_provenance": {row["id"]: provenance[row["id"]] for row in rows},
            "indexer_retrieval": stats,
        }
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            if not self._owns_indexer_job(db, job):
                return None
            saved = db.execute(
                "UPDATE runs SET evidence=? WHERE id=? AND json_extract(evidence,'$.indexer_retrieval.status') IN ('pending','collecting')",
                (json.dumps(frozen), run["id"]),
            )
            if not saved.rowcount:
                return None
            self.audit("worker", "evidence.indexer_retrieval", run["id"], json.dumps(stats), db=db)
        return {**run, "evidence": frozen}

    def get_run(self, rid):
        with self.connect() as db:
            row = db.execute("SELECT * FROM runs WHERE id=?", (rid,)).fetchone()
        if not row:
            return None
        result = dict(row)
        result["evidence"] = json.loads(result["evidence"])
        result["verdict"] = json.loads(result["verdict"]) if result["verdict"] else None
        result["parameters"] = json.loads(result["parameters"]) if result["parameters"] else None
        return result

    def claim_job(self, owner, *, now=None, lease=120):
        now = time.time() if now is None else now
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "UPDATE jobs SET status='queued',owner=NULL WHERE status='running' AND lease_until<? AND attempts<max_attempts",
                (now,),
            )
            expired = db.execute(
                "SELECT * FROM jobs WHERE status='running' AND lease_until<? AND attempts>=max_attempts",
                (now,),
            ).fetchall()
            for job in expired:
                self._fail_run(db, job, "LeaseExpired")
            job = db.execute(
                "SELECT * FROM jobs WHERE status='queued' AND available<=? ORDER BY available,id LIMIT 1",
                (now,),
            ).fetchone()
            if not job:
                return None
            db.execute(
                "UPDATE jobs SET status='running',owner=?,lease_until=?,attempts=attempts+1 WHERE id=?",
                (owner, now + lease, job["id"]),
            )
            db.execute("UPDATE runs SET status='running' WHERE id=?", (job["run_id"],))
            return dict(db.execute("SELECT * FROM jobs WHERE id=?", (job["id"],)).fetchone())

    def heartbeat(self, owner, job=None, lease=120):
        now = time.time()
        with self.connect() as db:
            db.execute(
                "INSERT INTO workers VALUES(?,?,?) ON CONFLICT(id) DO UPDATE SET last_seen=excluded.last_seen,current_job=excluded.current_job",
                (owner, now, job),
            )
            if job:
                db.execute(
                    "UPDATE jobs SET lease_until=? WHERE id=? AND owner=? AND status='running'",
                    (now + lease, job, owner),
                )

    @staticmethod
    def queue_integrations(db, cid):
        row = db.execute("SELECT incident,synthetic FROM cases WHERE id=?", (cid,)).fetchone()
        if not row or row["synthetic"]:
            return
        db.execute("INSERT OR IGNORE INTO thehive_sync(case_id) VALUES(?)", (cid,))
        for ip in public_ips(json.loads(row["incident"]).get("ips", [])):
            db.execute("INSERT OR IGNORE INTO vt_jobs(case_id,ip) VALUES(?,?)", (cid, ip))
        for value in sha256_values(json.loads(row["incident"]).get("alerts", [])):
            db.execute("INSERT OR IGNORE INTO vt_hash_jobs(case_id,sha256) VALUES(?,?)", (cid, value))

    def complete_job(self, job, verdict, restore, *, settings=None):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            current = db.execute(
                "SELECT * FROM jobs WHERE id=? AND owner=? AND status='running'", (job["id"], job["owner"])
            ).fetchone()
            if not current:
                return False
            run = db.execute("SELECT replay FROM runs WHERE id=?", (job["run_id"],)).fetchone()
            db.execute(
                "UPDATE runs SET status='completed',finished=?,verdict=?,error=NULL WHERE id=?",
                (time.time(), json.dumps(verdict), job["run_id"]),
            )
            db.execute(
                "UPDATE jobs SET status='completed',lease_until=NULL,error=NULL WHERE id=?", (job["id"],)
            )
            if not run["replay"]:
                Store.queue_integrations(db, job["case_id"])
                db.execute(
                    """UPDATE cases SET status='pending',
                       workflow_status=CASE WHEN workflow_status='closed' THEN 'closed' ELSE 'review' END,
                       verdict=?,restore=? WHERE id=?""",
                    (json.dumps(verdict), json.dumps(restore), job["case_id"]),
                )
                case = self.decode(db.execute("SELECT * FROM cases WHERE id=?", (job["case_id"],)).fetchone())
                from .automatic_response import consider

                current_run = dict(db.execute("SELECT * FROM runs WHERE id=?", (job["run_id"],)).fetchone())
                now = time.time()
                automatic = (current["lease_until"] or 0) > now and consider(
                    self, db, settings, case, current_run, now
                )
                if (
                    settings
                    and settings.shuffle_hook
                    and settings.telegram_notify_chats
                    and not settings.demo
                    and not case["synthetic"]
                    and not automatic
                ):
                    from .notifications import proposal_event

                    event = proposal_event(self, settings, case, run=current_run, db=db)
                    db.execute(
                        """INSERT OR IGNORE INTO notification_outbox(id,case_id,payload,status,available)
                           VALUES(?,?,?,?,?)""",
                        (
                            event["event_id"],
                            case["id"],
                            json.dumps(event),
                            "local_only" if event["proposal"]["mode"] == MANAGED_MODE else "pending",
                            LOCAL_ONLY_AVAILABLE if event["proposal"]["mode"] == MANAGED_MODE else 0,
                        ),
                    )
            self.audit(job["owner"], "investigation.completed", job["run_id"], "completed", db=db)
            return True

    def fail_job(self, job, error, retryable):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            current = db.execute(
                "SELECT * FROM jobs WHERE id=? AND owner=? AND status='running'", (job["id"], job["owner"])
            ).fetchone()
            if not current:
                return
            if retryable and current["attempts"] < current["max_attempts"]:
                db.execute(
                    "UPDATE jobs SET status='queued',available=?,error=?,owner=NULL,lease_until=NULL WHERE id=?",
                    (time.time() + min(60, 2 ** current["attempts"]), error, job["id"]),
                )
                db.execute("UPDATE runs SET status='queued',error=? WHERE id=?", (error, job["run_id"]))
            else:
                self._fail_run(db, current, error)

    def _fail_run(self, db, job, error):
        db.execute("UPDATE steps SET status='skipped' WHERE run_id=? AND status='queued'", (job["run_id"],))
        db.execute(
            "UPDATE jobs SET status='dead_letter',error=?,lease_until=NULL WHERE id=?", (error, job["id"])
        )
        db.execute(
            "UPDATE runs SET status='failed',error=?,finished=? WHERE id=?",
            (error, time.time(), job["run_id"]),
        )
        run = db.execute("SELECT replay,mode,evidence FROM runs WHERE id=?", (job["run_id"],)).fetchone()
        if not run["replay"]:
            snapshot = json.loads(run["evidence"])
            if snapshot.get("indexer_retrieval", {}).get("status") in {"pending", "collecting"}:
                stats = {
                    "status": "interrupted",
                    "queries": None,
                    "retries": None,
                    "retrieved": 0,
                    "accepted": 0,
                    "rejected": 0,
                    "duration_ms": None,
                    "correlation_reasons": [],
                }
                snapshot["indexer_retrieval"] = stats
                db.execute("UPDATE runs SET evidence=? WHERE id=?", (json.dumps(snapshot), job["run_id"]))
                self.audit("worker", "evidence.indexer_retrieval", job["run_id"], json.dumps(stats), db=db)
            Store.queue_integrations(db, job["case_id"])
            verdict = {
                "verdict": "review",
                "confidence": 0,
                "block_ip": None,
                "evidence_ids": [],
                "grounded": 0,
                "mode": run["mode"],
                "reason": "Analysis unavailable: " + error,
                "review_reason": error,
            }
            db.execute(
                "UPDATE cases SET status='pending',workflow_status='review',verdict=? WHERE id=?",
                (json.dumps(verdict), job["case_id"]),
            )
