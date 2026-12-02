"""Server-only response policy. Decisions never come from a conversation or an API caller."""

import hashlib
import json
import re
import time
from datetime import datetime
from uuid import uuid4

from fastapi import HTTPException

from .adapters.wazuh import normalize
from .pfsense_broker import LIVE_MODE
from .response_adapters import PFSENSE_LAB_TARGET, BlockPlan, DryRunAdapter

ACTOR = "service:automatic-response"
POLICY = "lab-containment-v1"
ACTION = "automatic_containment"
DESTINATION = "172.22.50.10"
FRESH_SECONDS = 300


def validate_settings(settings):
    mode = settings.auto_response_mode
    if settings.admin_username == ACTOR:
        raise ValueError("Automatic response identity is reserved")
    if mode not in {"disabled", "dry-run", LIVE_MODE}:
        raise ValueError("Invalid AUTO_RESPONSE_MODE")
    if mode == "disabled":
        return
    if (
        mode != settings.response_mode
        or settings.demo
        or settings.llm_mode != "live"
        or (mode == LIVE_MODE) != settings.pfsense_live_enabled
        or not 1 <= len(settings.auto_response_rule_ids) <= 32
        or any(not re.fullmatch(r"[0-9]{1,12}", rule) for rule in settings.auto_response_rule_ids)
        or len(set(settings.auto_response_rule_ids)) != len(settings.auto_response_rule_ids)
        or not 5 <= settings.auto_response_ttl <= min(300, settings.pfsense_block_ttl)
        or not 0.95 <= settings.auto_response_confidence <= 1
    ):
        raise ValueError("Invalid automatic response policy configuration")


def policy_fingerprint(settings):
    values = (
        POLICY,
        settings.auto_response_mode,
        sorted(settings.auto_response_rule_ids),
        settings.auto_response_ttl,
        max(settings.auto_response_confidence, settings.confidence),
        max(12, settings.hi_level),
        settings.protected,
        settings.gateway,
        settings.wazuh_source,
        settings.pfsense_allowed_networks,
    )
    return hashlib.sha256(json.dumps(values).encode()).hexdigest()


def evidence(db, settings, case, run, now):
    from .copilot_actions import live_policy_evidence

    if db.execute("SELECT 1 FROM users WHERE username=?", (ACTOR,)).fetchone():
        return "service_identity_conflict", None, []
    if (
        case["latest_run_id"] != run["id"]
        or case["workflow_status"] == "closed"
        or run["requested_by"] != "worker"
        or not run["finished"]
        or not now - min(FRESH_SECONDS, settings.proposal_ttl) <= run["finished"] <= now
    ):
        return "stale_investigation", None, []
    verdict = case["verdict"]
    if verdict.get("verdict") != "attack":
        return "attack_verdict_required", None, []
    confidence = verdict.get("confidence")
    if type(confidence) not in (int, float) or not (
        max(settings.confidence, settings.auto_response_confidence) <= confidence <= 1
    ):
        return "confidence_below_policy", None, []
    try:
        target, ids = live_policy_evidence(db, case, run, settings, "standard")
        if target != str(PFSENSE_LAB_TARGET.network_address):
            return "outside_lab_scope", None, []
        cutoff = run["cutoff"]
        cited = set(ids)
        timestamps = set()
        for row in db.execute(
            """SELECT i.id,i.alert,i.received FROM inbox i JOIN incident_alerts l ON l.alert_id=i.id
               WHERE l.case_id=? AND i.source=? AND i.provenance='received' AND i.synthetic=0""",
            (case["id"], settings.wazuh_source),
        ):
            if row["id"] not in cited:
                continue
            alert = normalize(json.loads(row["alert"]), settings.host_ips)
            original = alert["evidence"]
            if original["kind"] != "net":
                continue
            source_time = alert["source_timestamp"]
            if (
                original.get("decoder") == "pf"
                or original.get("src_ip") != target
                or original.get("dst_ip") != DESTINATION
                or original.get("rule") not in settings.auto_response_rule_ids
                or original["level"] < max(settings.hi_level, 12)
                or not now - FRESH_SECONDS <= row["received"] <= cutoff
                or not source_time
                or not now - FRESH_SECONDS <= datetime.fromisoformat(source_time).timestamp() <= cutoff
            ):
                return "network_evidence_outside_policy", None, []
            timestamps.add(source_time)
        if len(timestamps) >= 2:
            return "matched_policy", target, ids
        return "distinct_network_observations_required", None, []
    except (HTTPException, ValueError, KeyError, TypeError, AttributeError):
        return "untrusted_or_ineligible_evidence", None, []


def _audit_event(store, db, case_id, reason):
    store.audit(ACTOR, "response.automatic_policy", case_id, reason, db=db)


def consider(store, db, settings, case, run, now):
    """Evaluate and record once, under the investigation completion transaction."""
    if not settings or settings.auto_response_mode == "disabled" or case["synthetic"] or run["replay"]:
        return False
    validate_settings(settings)
    if (
        case["status"] != "pending"
        or db.execute(
            "SELECT 1 FROM automatic_responses WHERE run_id=? OR (case_id=? AND action_id IS NOT NULL)",
            (run["id"], case["id"]),
        ).fetchone()
    ):
        return False
    reason, target, ids = evidence(db, settings, case, run, now)
    mode = settings.auto_response_mode
    managed = store.managed
    live = mode == LIVE_MODE
    if (
        target
        and live
        and (
            not managed
            or managed.mode != LIVE_MODE
            or managed.transport is None
            or not managed.accepting
            or not managed.broker_ready(db)
        )
    ):
        reason, target = "broker_not_ready", None
    fingerprint = policy_fingerprint(settings)
    if not target:
        db.execute(
            "INSERT INTO automatic_responses(run_id,case_id,policy_hash,reason) VALUES(?,?,?,?)",
            (run["id"], case["id"], fingerprint, reason),
        )
        _audit_event(store, db, case["id"], reason)
        return False
    lease_id = uuid4().hex
    ttl = settings.auto_response_ttl
    result = (
        "pending_execution"
        if live
        else DryRunAdapter().block(BlockPlan(lease_id, target, now + ttl, settings.protected))
    )
    action_id = db.execute(
        """INSERT INTO actions(ts,case_id,action,ip,mode,result,actor,requested_by,evidence,run_id,completed_at)
           VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
        (
            now,
            case["id"],
            ACTION,
            target,
            mode,
            result,
            ACTOR,
            run["requested_by"],
            json.dumps(ids),
            run["id"],
            None if live else now,
        ),
    ).lastrowid
    db.execute(
        """INSERT INTO automatic_responses(run_id,case_id,policy_hash,reason,action_id,lease_id,firewall_identity,firewall_ruleset)
           VALUES(?,?,?,?,?,?,?,?)""",
        (
            run["id"],
            case["id"],
            fingerprint,
            reason,
            action_id,
            lease_id if live else None,
            managed.identity if live else None,
            managed.ruleset if live else None,
        ),
    )
    db.execute("UPDATE cases SET status=? WHERE id=?", (result, case["id"]))
    db.execute("UPDATE thehive_sync SET available=0 WHERE case_id=?", (case["id"],))
    if live:
        managed.queue(
            db,
            case,
            run,
            action_id,
            target,
            ACTOR,
            now,
            intent={"id": lease_id, "ttl": ttl, "expires": now + ttl},
            lease_id=lease_id,
        )
        managed.lifecycle_event(
            db,
            {"id": lease_id, "case_id": case["id"], "action_id": action_id, "source_ip": target},
            "response.queued",
            result,
            now,
        )
    else:
        store.queue_response(db, db.execute("SELECT * FROM actions WHERE id=?", (action_id,)).fetchone())
    _audit_event(store, db, case["id"], result)
    return True


def receipt(db, lease):
    return db.execute(
        """SELECT p.*,a.evidence,a.actor,a.action FROM automatic_responses p JOIN actions a
           ON a.id=p.action_id AND a.case_id=p.case_id AND a.run_id=p.run_id
           WHERE p.action_id=? AND p.lease_id=? AND p.run_id=? AND p.case_id=?
             AND a.mode=? AND a.ip=? AND a.approved_by IS NULL AND a.rejected_by IS NULL""",
        (lease["action_id"], lease["id"], lease["run_id"], lease["case_id"], LIVE_MODE, lease["source_ip"]),
    ).fetchone()


def bound(row, managed):
    return (
        row
        and row["actor"] == ACTOR
        and row["action"] == ACTION
        and row["firewall_identity"] == managed.identity
        and row["firewall_ruleset"] == managed.ruleset
    )


def still_eligible(db, managed, lease, case, run):
    settings = managed.settings
    row = receipt(db, lease)
    if (
        not bound(row, managed)
        or settings.auto_response_mode != LIVE_MODE
        or row["policy_hash"] != policy_fingerprint(settings)
        or lease["block_ttl_seconds"] != settings.auto_response_ttl
    ):
        return False
    _, target, ids = evidence(db, settings, case, dict(run), managed.clock())
    return target == lease["source_ip"] and ids == json.loads(row["evidence"])


def authorization(action):
    """Keep schema-v1 approve/reject disposition while explicitly naming the policy actor."""
    return (
        {"authorization": "policy", "actor": ACTOR, "policy_id": POLICY}
        if action["action"] == ACTION and action["actor"] == ACTOR
        else {}
    )


def status(store, settings, case, db=None):
    if db is None:
        with store.connect() as db:
            return status(store, settings, case, db)
    row = db.execute(
        """SELECT p.reason,p.action_id,a.result,a.mode,a.verification_status,a.ip,l.expires_at
           FROM automatic_responses p LEFT JOIN actions a ON a.id=p.action_id
           LEFT JOIN managed_block_leases l ON l.action_id=p.action_id WHERE p.run_id=?""",
        (case["latest_run_id"],),
    ).fetchone()
    if not row:
        return (
            None
            if settings.auto_response_mode == "disabled"
            else {
                "eligible": False,
                "reason": "not_evaluated",
                "handled": False,
            }
        )
    return {
        "eligible": row["action_id"] is not None and case["status"] != "pending",
        "handled": row["action_id"] is not None and case["status"] != "pending",
        "reason": "activation_returned_to_review"
        if row["action_id"] is not None and case["status"] == "pending"
        else row["reason"],
        "status": row["result"],
        "mode": row["mode"],
        "verification_status": row["verification_status"],
        "expires_at": row["expires_at"],
        "expired": row["expires_at"] is not None and row["expires_at"] <= time.time(),
        "target": row["ip"],
        "traffic_verified": False,
    }
