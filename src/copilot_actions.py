"""Explicit human confirmation through the existing managed response worker."""

import hashlib
import ipaddress
import json
import math
import re
import time
from uuid import uuid4

from fastapi import HTTPException

from . import approvals, auth, response
from .adapters.wazuh import normalize
from .copilot import owned, redact
from .pfsense_broker import LIVE_MODE
from .response_adapters import BlockPlan, DryRunAdapter, PfSenseAdapter


def fingerprint(row):
    fields = (
        "id",
        "thread_id",
        "case_id",
        "run_id",
        "target",
        "evidence",
        "judge",
        "policy",
        "justification",
        "created",
        "expires",
        "ttl",
        "mode",
        "firewall_identity",
        "firewall_ruleset",
    )
    return hashlib.sha256(json.dumps({key: row[key] for key in fields}, sort_keys=True).encode()).hexdigest()[
        :16
    ]


def preview(row, db=None):
    value = dict(row)
    value["preview_fingerprint"] = fingerprint(row)
    value["evidence_ids"] = json.loads(value.pop("evidence"))
    value["original_judge_verdict"] = value.pop("judge")
    value["approval_policy"] = value.pop("policy")
    value.pop("firewall_ruleset", None)
    if value["status"] == "prepared" and value["expires"] <= time.time():
        value["status"] = "expired"
    value.update(
        mode=value.get("mode", "dry-run"),
        blocked=False,
        traffic_verified=False,
        verification_status=(
            "runtime_verified"
            if value.get("mode") == LIVE_MODE
            and value["status"] in {"runtime_block_verified", "runtime_unblock_verified"}
            else "not_verified"
        ),
        action="block_ip",
        decision_source="human",
        evidence_gaps=["The stored investigation did not establish an attack"]
        if value["approval_policy"] == "manual_analyst"
        else [],
    )
    value["destination_scope"] = "172.22.50.10" if value["mode"] == LIVE_MODE else None
    if db is not None and value.get("action_id"):
        value.update(action_details(db, value["action_id"], value["status"]))
    return value


def action_details(db, action_id, status):
    action = db.execute(
        """SELECT a.ts,a.approved_by,a.rejected_by,d.channel AS approval_channel
           FROM actions a LEFT JOIN response_decision_channels d ON d.action_id=a.id WHERE a.id=?""",
        (action_id,),
    ).fetchone()
    lease = db.execute("SELECT * FROM managed_block_leases WHERE action_id=?", (action_id,)).fetchone()
    value = {
        "approved_at": action["ts"] if action and action["approved_by"] else None,
        "approved_by": action["approved_by"] if action else None,
        "rejected_by": action["rejected_by"] if action else None,
        "approval_channel": action["approval_channel"] if action else None,
    }
    if lease:
        expiration = lease["expires_at"]
        if expiration is not None and lease["block_requested_at"] is not None and lease["block_ttl_seconds"]:
            expiration = min(expiration, lease["block_requested_at"] + lease["block_ttl_seconds"])
        value["lease"] = {
            **{
                key: lease[key]
                for key in (
                    "id",
                    "created_at",
                    "activated_at",
                    "desired_state",
                    "observed_state",
                    "last_verified_at",
                    "last_error",
                )
            },
            "expires_at": expiration,
            # The broker protocol does not record actual admission time.
            "admitted_at": None,
            "runtime_verified_at": lease["activated_at"],
            "removal_verified_at": (
                lease["last_verified_at"]
                if status == "runtime_unblock_verified" and lease["observed_state"] == "absent"
                else None
            ),
        }
        value["traffic_observations"] = [
            {**dict(item), "payload": json.loads(item["payload"]), "verification_source": "operator_reported"}
            for item in db.execute(
                "SELECT * FROM operator_traffic_observations WHERE action_id=? ORDER BY recorded_at,id",
                (action_id,),
            )
        ]
    return value


def authorized(db, owner):
    user = db.execute("SELECT role FROM users WHERE username=? AND disabled=0", (owner,)).fetchone()
    if not user or auth.ROLES.get(user["role"], -1) < auth.ROLES["approver"]:
        raise HTTPException(403, "Approver or administrator required")


def confirmation_preview(store, owner, tid, iid, *, db=None):
    if db is None:
        with store.connect() as connection:
            return confirmation_preview(store, owner, tid, iid, db=connection)
    authorized(db, owner)
    thread = owned(db, owner, tid, active=True)
    if not re.fullmatch(r"[a-f0-9]{32}", iid):
        raise HTTPException(422, "Use the Response Intent ID from the preview with /select")
    row = db.execute(
        """SELECT a.*,c.latest_run_id,c.status AS case_status,c.workflow_status
           FROM assistant_action_intents a JOIN cases c ON c.id=a.case_id
           JOIN assistant_threads t ON t.id=a.thread_id
           WHERE a.id=? AND t.owner=?""",
        (iid, owner),
    ).fetchone()
    if not row:
        # Incidents and runs are already visible to authenticated console operators.
        # Lease existence is checked only within this operator's existing response scope.
        other = db.execute(
            """SELECT 'Incident ID' FROM cases WHERE id=?
               UNION ALL SELECT 'Investigation Run ID or Proposal ID' FROM runs WHERE id=?
               UNION ALL SELECT 'Lease ID' FROM managed_block_leases l WHERE l.id=? AND l.approved_by=?
               LIMIT 1""",
            (iid, iid, iid, owner),
        ).fetchone()
        if other:
            raise HTTPException(422, f"{other[0]} supplied. Use the Response Intent ID with /select")
        raise HTTPException(404, "Response intent unavailable or access denied")
    if row["thread_id"] != tid:
        raise HTTPException(
            409, "Response intent belongs to another conversation. Link or switch to it first"
        )
    if row["status"] != "prepared":
        raise HTTPException(409, "Response intent is no longer awaiting confirmation")
    if row["expires"] <= time.time():
        raise HTTPException(409, "Response intent has expired")
    if (
        (thread["incident_id"] and thread["incident_id"] != row["case_id"])
        or row["run_id"] != row["latest_run_id"]
        or row["case_status"] != "pending"
        or row["workflow_status"] == "closed"
    ):
        raise HTTPException(409, "Response intent is stale. Review the current investigation")
    return preview(
        {
            key: row[key]
            for key in row.keys()
            if key
            not in {
                "latest_run_id",
                "case_status",
                "workflow_status",
            }
        }
    )


def context(db, store, settings, cid, now, *, require_ready=True):
    if settings.response_mode == LIVE_MODE:
        if (
            not store.managed
            or store.managed.mode != LIVE_MODE
            or not store.managed.accepting
            or (require_ready and not store.managed.broker_ready(db))
        ):
            raise HTTPException(409, "Verified pfSense broker worker is unavailable")
    elif (
        settings.response_mode != "dry-run"
        or settings.pfsense_live_enabled
        or (store.managed and store.managed.accepting)
    ):
        raise HTTPException(409, "Copilot confirmations require standard dry-run mode")
    row = db.execute("SELECT * FROM cases WHERE id=?", (cid,)).fetchone()
    if not row:
        raise HTTPException(404, "Incident not found")
    case = store.decode(row)
    run = db.execute("SELECT * FROM runs WHERE id=? AND case_id=?", (case["latest_run_id"], cid)).fetchone()
    if not run or not run["finished"]:
        raise HTTPException(409, "A completed current investigation is required")
    run = dict(run)
    approvals.validate(case, run, run["id"], "reject", settings, now=now)
    return case, run


def policy_evidence(db, case, run, settings, policy):
    if policy == "standard":
        ip = approvals.validate(case, run, run["id"], "approve", settings)
        return ip, sorted(set(case["verdict"]["evidence_ids"]))
    if (
        case["verdict"].get("verdict") != "review"
        or case["synthetic"]
        or settings.demo
        or case["provenance"] != "received"
        or json.loads(run["verdict"]) != case["verdict"]
    ):
        raise HTTPException(409, "Manual containment requires a current review with received evidence")
    snapshot = json.loads(run["evidence"])["alerts"]
    originals = {
        row["id"]: json.loads(row["normalized"])["evidence"]
        for row in db.execute(
            """SELECT i.id,i.normalized FROM inbox i JOIN incident_alerts l ON l.alert_id=i.id
               WHERE l.case_id=? AND i.source=? AND i.synthetic=0 AND i.provenance='received'""",
            (case["id"], settings.wazuh_source),
        )
    }
    network = [alert for alert in snapshot if alert.get("kind") == "net"]
    sources = {alert.get("src_ip") for alert in network}
    if len(sources) != 1:
        raise HTTPException(409, "Manual containment requires one unambiguous current network source")
    source = next(iter(sources))
    try:
        ip = str(PfSenseAdapter(settings).validate_target(source))
    except ValueError:
        raise HTTPException(
            409, "Manual containment source is protected, invalid or outside the lab scope"
        ) from None
    evidence = []
    for alert in network:
        original = originals.get(alert.get("id"), {})
        destination = alert.get("dst_ip")
        try:
            valid_destination = bool(destination and str(ipaddress.ip_address(destination)) != ip)
        except ValueError:
            valid_destination = False
        if (
            not valid_destination
            or original.get("kind") != "net"
            or original.get("src_ip") != ip
            or original.get("dst_ip") != destination
        ):
            raise HTTPException(409, "Current network direction must match the original received evidence")
        evidence.append(alert["id"])
    return ip, sorted(set(evidence))


def live_policy_evidence(db, case, run, settings, policy):
    if (
        case["synthetic"]
        or settings.demo
        or case["provenance"] != "received"
        or run["case_id"] != case["id"]
        or run["status"] != "completed"
        or run["replay"]
        or not run["finished"]
        or run["mode"] != "live"
        or case["verdict"].get("mode") != "live"
        or json.loads(run["verdict"]) != case["verdict"]
    ):
        raise HTTPException(409, "Actual containment requires a current trusted live investigation")
    if policy == "standard":
        try:
            confidence = case["verdict"]["confidence"]
            if isinstance(confidence, bool) or not math.isfinite(confidence) or not 0 <= confidence <= 1:
                raise ValueError("Invalid stored confidence")
            target = response.candidate(case, settings)
            PfSenseAdapter(settings).validate_target(target)
        except (ValueError, KeyError, TypeError):
            raise HTTPException(409, "Live response target does not meet standard policy") from None
        evidence = sorted(set(case["verdict"]["evidence_ids"]))
    else:
        target, evidence = policy_evidence(db, case, run, settings, policy)
    snapshot = json.loads(run["evidence"])["alerts"]
    observed = {
        row["id"]: normalize(json.loads(row["alert"]), settings.host_ips)["evidence"]
        for row in db.execute(
            """SELECT i.id,i.alert FROM incident_alerts l JOIN inbox i ON i.id=l.alert_id
               WHERE l.case_id=? AND i.source=? AND i.provenance='received' AND i.synthetic=0""",
            (case["id"], settings.wazuh_source),
        )
    }
    sources = [
        row
        for row in snapshot
        if row.get("kind") == "net" and row["id"] in evidence and row.get("src_ip") == target
    ]
    if (
        not sources
        or not set(evidence).issubset(observed)
        or any(
            row.get("dst_ip") != "172.22.50.10"
            or observed[row["id"]].get("kind") != "net"
            or observed[row["id"]].get("src_ip") != target
            or observed[row["id"]].get("dst_ip") != row["dst_ip"]
            for row in sources
        )
    ):
        raise HTTPException(
            409, "Live response requires original received traffic in the authorized direction"
        )
    return target, evidence


def require_unambiguous_source(run, target):
    snapshot = json.loads(run["evidence"])
    sources = {row.get("src_ip") for row in snapshot.get("alerts", []) if row.get("kind") == "net"}
    if sources != {target}:
        raise HTTPException(409, "Containment requires one unambiguous current network source")


def prepare(
    store,
    settings,
    owner,
    tid,
    *,
    cid=None,
    policy="standard",
    justification="",
    ttl=None,
    expected_run=None,
    db=None,
):
    if db is None:
        with store.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            return prepare(
                store,
                settings,
                owner,
                tid,
                cid=cid,
                policy=policy,
                justification=justification,
                ttl=ttl,
                expected_run=expected_run,
                db=connection,
            )
    if ttl is None:
        ttl = settings.pfsense_block_ttl if settings.response_mode == LIVE_MODE else 86400
    if policy not in {"standard", "manual_analyst"} or not 1 <= ttl <= 86400:
        raise HTTPException(422, "Invalid approval policy or duration")
    if policy == "manual_analyst" and len(justification.strip()) < 8:
        raise HTTPException(422, "A human-written justification is required")
    justification = redact(justification.strip(), settings)[:1000]
    now = time.time()
    authorized(db, owner)
    thread = owned(db, owner, tid, active=True)
    cid = cid or thread["incident_id"]
    if not cid:
        raise HTTPException(422, "Select an incident before preparing a response")
    case, run = context(db, store, settings, cid, now)
    if expected_run is not None and run["id"] != expected_run:
        raise HTTPException(409, "Investigation changed. Analyze the incident again")
    mode = settings.response_mode
    firewall = store.managed.identity if mode == LIVE_MODE else None
    ruleset = store.managed.ruleset if mode == LIVE_MODE else None
    if mode == LIVE_MODE and not 1 < ttl <= settings.pfsense_block_ttl:
        raise HTTPException(422, "Invalid live containment duration")
    validate = live_policy_evidence if mode == LIVE_MODE else policy_evidence
    ip, evidence = validate(db, case, run, settings, policy)
    db.execute("UPDATE assistant_threads SET incident_id=? WHERE id=?", (cid, tid))
    existing = db.execute(
        "SELECT * FROM assistant_action_intents WHERE thread_id=? AND run_id=?", (tid, run["id"])
    ).fetchone()
    if existing:
        if (
            existing["policy"] != policy
            or existing["ttl"] != ttl
            or existing["justification"] != justification
            or existing["mode"] != mode
            or existing["firewall_identity"] != firewall
            or existing["firewall_ruleset"] != ruleset
        ):
            raise HTTPException(409, "An intent already exists for this run in the conversation")
        return preview(existing)
    iid = uuid4().hex
    expires = min(now + 900, run["finished"] + settings.proposal_ttl)
    db.execute(
        """INSERT INTO assistant_action_intents
           (id,thread_id,case_id,run_id,target,evidence,judge,policy,justification,created,expires,ttl,status,mode,firewall_identity,firewall_ruleset)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            iid,
            tid,
            cid,
            run["id"],
            ip,
            json.dumps(evidence),
            case["verdict"]["verdict"],
            policy,
            justification,
            now,
            expires,
            ttl,
            "prepared",
            mode,
            firewall,
            ruleset,
        ),
    )
    store.audit(owner, "copilot.prepared", iid, policy, db=db)
    return preview(db.execute("SELECT * FROM assistant_action_intents WHERE id=?", (iid,)).fetchone(), db)


def confirm(store, settings, owner, tid, iid, decision, *, expected_mode=None, telegram_binding=None):
    if decision not in {"approve", "reject"}:
        raise HTTPException(422, "Explicit approval or rejection required")
    try:
        return _confirm(store, settings, owner, tid, iid, decision, expected_mode, telegram_binding)
    except HTTPException as exc:
        store.audit(owner, "copilot.confirmation_denied", iid, str(exc.status_code))
        raise


def _confirm(store, settings, owner, tid, iid, decision, expected_mode, telegram_binding):
    now = time.time()
    with store.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        authorized(db, owner)
        thread = owned(db, owner, tid, active=True)
        row = db.execute(
            "SELECT * FROM assistant_action_intents WHERE id=? AND thread_id=?", (iid, tid)
        ).fetchone()
        if not row:
            raise HTTPException(404, "Response intent not found")
        if expected_mode is not None and (
            row["mode"] != expected_mode or settings.response_mode != expected_mode
        ):
            raise HTTPException(409, "Response execution mode changed")
        if telegram_binding:
            from .telegram_response import bound_fingerprint

            digest = bound_fingerprint(db, owner, tid, iid, expected_mode, telegram_binding)
            if digest != fingerprint(row):
                raise HTTPException(409, "Response preview changed; prepare and review again")
        if thread["incident_id"] and thread["incident_id"] != row["case_id"]:
            raise HTTPException(409, "Conversation investigation changed")
        if row["status"] != "prepared":
            return preview(row, db)
        if row["expires"] <= now:
            raise HTTPException(409, "Response intent has expired")
        if row["mode"] != settings.response_mode or (
            row["mode"] == LIVE_MODE
            and (
                not store.managed
                or row["firewall_identity"] != store.managed.identity
                or row["firewall_ruleset"] != store.managed.ruleset
            )
        ):
            raise HTTPException(409, "Response intent execution mode or firewall identity changed")
        case, run = context(db, store, settings, row["case_id"], now, require_ready=decision == "approve")
        if run["id"] != row["run_id"] or case["verdict"].get("verdict") != row["judge"]:
            raise HTTPException(409, "Response intent is stale")
        live = row["mode"] == LIVE_MODE
        validate = live_policy_evidence if live else policy_evidence
        ip, evidence = validate(db, case, run, settings, row["policy"])
        if telegram_binding:
            require_unambiguous_source(run, ip)
        if ip != row["target"] or evidence != json.loads(row["evidence"]):
            raise HTTPException(409, "Response intent evidence changed")
        if live and row["ttl"] > settings.pfsense_block_ttl:
            raise HTTPException(409, "Live containment duration limit changed")
        queued = live and decision == "approve"
        result = "rejected"
        if decision == "approve":
            result = (
                "pending_execution"
                if queued
                else DryRunAdapter().block(BlockPlan(iid, ip, now + row["ttl"], settings.protected))
            )
        # The pure dry-run adapter has no external side effects. The result, audit and outbox commit together.
        db.execute("UPDATE cases SET status=? WHERE id=?", (result, case["id"]))
        action_id = db.execute(
            """INSERT INTO actions(ts,case_id,action,ip,mode,result,actor,requested_by,evidence,run_id,
               completed_at,approved_by,rejected_by) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                now,
                case["id"],
                decision,
                ip if decision == "approve" else None,
                row["mode"],
                result,
                owner,
                run["requested_by"],
                row["evidence"],
                run["id"],
                None if queued else now,
                owner if decision == "approve" else None,
                owner if decision == "reject" else None,
            ),
        ).lastrowid
        db.execute(
            "INSERT INTO response_decision_channels VALUES(?,?)",
            (action_id, "telegram" if telegram_binding else "web"),
        )
        db.execute(
            "UPDATE assistant_action_intents SET status=?,action_id=? WHERE id=?", (result, action_id, iid)
        )
        if queued:
            lease_id = store.managed.queue(db, case, run, action_id, ip, owner, now, intent=row)
            store.managed.lifecycle_event(
                db,
                {"id": lease_id, "case_id": case["id"], "action_id": action_id, "source_ip": ip},
                "response.queued",
                result,
                now,
            )
        else:
            store.queue_response(db, db.execute("SELECT * FROM actions WHERE id=?", (action_id,)).fetchone())
        db.execute("UPDATE thehive_sync SET available=0 WHERE case_id=?", (case["id"],))
        store.audit(owner, "response." + decision, case["id"], result, db=db)
        store.audit(owner, "copilot.confirmed", iid, row["policy"], db=db)
        return preview(db.execute("SELECT * FROM assistant_action_intents WHERE id=?", (iid,)).fetchone(), db)
