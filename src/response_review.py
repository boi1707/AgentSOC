"""Read response records within the same scope as incident and Copilot views."""

import time

from . import approvals, automatic_response, copilot_actions
from .managed_response import MODE as SIMULATION_MODE
from .pfsense_broker import LIVE_MODE

SCOPED_RECORDS = """
WITH records AS (
    SELECT 'intent' AS kind,i.id AS intent_id,i.thread_id,i.case_id,i.run_id,
           l.proposal_id,i.action_id,l.id AS lease_id,i.target,i.mode,i.policy AS approval_policy,
           d.channel AS approval_channel,i.created,i.expires,i.ttl,
           coalesce(a.result,i.status) AS raw_status,
           t.archived=0 AND i.run_id IS c.latest_run_id AND
             (i.status!='prepared' OR
               ((t.incident_id IS NULL OR t.incident_id=i.case_id)
                 AND c.status='pending' AND c.workflow_status!='closed')) AS current,
           l.desired_state,l.observed_state,
           CASE WHEN l.block_requested_at IS NOT NULL AND l.block_ttl_seconds IS NOT NULL
                THEN min(l.expires_at,l.block_requested_at+l.block_ttl_seconds)
                ELSE l.expires_at END AS lease_expiration
    FROM assistant_action_intents i
    JOIN assistant_threads t ON t.id=i.thread_id
    JOIN cases c ON c.id=i.case_id
    LEFT JOIN actions a ON a.id=i.action_id
    LEFT JOIN managed_block_leases l ON l.action_id=i.action_id
    LEFT JOIN response_decision_channels d ON d.action_id=i.action_id
    WHERE t.owner=:owner AND (:cid IS NULL OR i.case_id=:cid)
      AND (:telegram_user IS NULL OR EXISTS (
          SELECT 1 FROM telegram_conversation_access g WHERE g.thread_id=t.id AND g.owner=t.owner
            AND g.user_id=:telegram_user AND g.chat_id=:telegram_chat
      ))

    UNION ALL
    SELECT 'action',NULL,NULL,a.case_id,a.run_id,coalesce(l.proposal_id,a.run_id),
           a.id,l.id,coalesce(a.ip,l.source_ip),a.mode,
           CASE WHEN a.actor=:automatic THEN 'automatic' ELSE 'standard' END,d.channel,a.ts,
           coalesce(r.finished,r.created)+:ttl,l.block_ttl_seconds,a.result,
           a.run_id IS NOT NULL AND a.run_id IS c.latest_run_id,l.desired_state,l.observed_state,
           CASE WHEN l.block_requested_at IS NOT NULL AND l.block_ttl_seconds IS NOT NULL
                THEN min(l.expires_at,l.block_requested_at+l.block_ttl_seconds)
                ELSE l.expires_at END
    FROM actions a JOIN cases c ON c.id=a.case_id
    LEFT JOIN runs r ON r.id=a.run_id
    LEFT JOIN managed_block_leases l ON l.action_id=a.id
    LEFT JOIN response_decision_channels d ON d.action_id=a.id
    WHERE (:cid IS NULL OR a.case_id=:cid)
      AND NOT EXISTS (SELECT 1 FROM assistant_action_intents i WHERE i.action_id=a.id)

    UNION ALL
    SELECT 'proposal',NULL,NULL,c.id,c.latest_run_id,coalesce(c.latest_run_id,c.id),
           NULL,NULL,NULL,:mode,'standard',NULL,coalesce(r.finished,r.created,c.created),
           coalesce(r.finished,r.created,c.created)+:ttl,NULL,'awaiting_approval',1,NULL,NULL,NULL
    FROM cases c LEFT JOIN runs r ON r.id=c.latest_run_id
    WHERE c.status='pending' AND c.workflow_status!='closed'
      AND (:cid IS NOT NULL AND c.id=:cid OR :cid IS NULL AND c.workflow_status='review')
      AND NOT EXISTS (
          SELECT 1 FROM assistant_action_intents i JOIN assistant_threads t ON t.id=i.thread_id
          WHERE i.run_id IS c.latest_run_id AND t.owner=:owner AND t.archived=0
            AND (t.incident_id IS NULL OR t.incident_id=c.id)
            AND i.status='prepared' AND i.expires>:now
            AND (:telegram_user IS NULL OR EXISTS (
                SELECT 1 FROM telegram_conversation_access g WHERE g.thread_id=t.id AND g.owner=t.owner
                  AND g.user_id=:telegram_user AND g.chat_id=:telegram_chat
            ))
      )
), statuses AS (
    SELECT *, CASE
        WHEN raw_status IN ('prepared','awaiting_approval') AND expires<=:now THEN 'expired'
        WHEN raw_status='prepared' AND NOT current THEN 'stale'
        ELSE raw_status
    END AS status
    FROM records
), review AS (
    SELECT *, CASE
        WHEN status IN ('pending_execution','executing') THEN 'queued'
        WHEN status='runtime_block_verified' AND lease_expiration<=:now THEN 'expiring'
        WHEN status='runtime_block_verified' AND desired_state='present' AND observed_state='present' AND lease_expiration>:now THEN 'active'
        WHEN status='unblock_pending' THEN 'expiring'
        WHEN status='runtime_unblock_verified' THEN 'removed'
        WHEN status IN ('dry_run','blocked','approved') THEN 'approved'
        WHEN status IN ('block_failed','unblock_failed','unblock_retained','action_unknown','reconciliation_required',
                        'failed','runtime_block_verified') THEN 'failed'
        ELSE status
    END AS phase
    FROM statuses
)
"""

SEARCH = """
    (instr(lower(case_id),:query)>0 OR instr(lower(run_id),:query)>0 OR instr(lower(proposal_id),:query)>0
     OR instr(lower(intent_id),:query)>0 OR instr(CAST(action_id AS TEXT),:query)>0
     OR instr(lower(lease_id),:query)>0 OR instr(lower(target),:query)>0
     OR EXISTS (
         SELECT 1 FROM incident_alerts x JOIN inbox a ON a.id=x.alert_id
         WHERE x.case_id=review.case_id AND (
             instr(lower(json_extract(a.normalized,'$.evidence.src_ip')),:query)>0
             OR instr(lower(json_extract(a.normalized,'$.evidence.dst_ip')),:query)>0
             OR instr(lower(json_extract(a.normalized,'$.evidence.rule')),:query)>0
         )
     ))
"""


def listing(
    repo, settings, owner, *, cid=None, limit=25, offset=0, filters=None, telegram_chat=None, db=None
):
    if db is None:
        with repo.connect() as connection:
            connection.execute("BEGIN")
            return listing(
                repo,
                settings,
                owner,
                cid=cid,
                limit=limit,
                offset=offset,
                filters=filters,
                telegram_chat=telegram_chat,
                db=connection,
            )
    user_id, chat_id = telegram_chat or (None, None)
    params = {
        "owner": owner,
        "telegram_user": user_id,
        "telegram_chat": chat_id,
        "cid": cid,
        "ttl": settings.proposal_ttl,
        "mode": (
            SIMULATION_MODE
            if repo.managed and repo.managed.mode == SIMULATION_MODE and repo.managed.accepting
            else settings.response_mode
        ),
        "automatic": automatic_response.ACTOR,
        "now": time.time(),
        "limit": limit,
        "offset": offset,
        **(filters or {}),
    }
    clauses = ["1=1"]
    if params.get("query"):
        params["query"] = params["query"].strip().lower()
        if params["query"]:
            clauses.append(SEARCH)
    for key, expression in {
        "phase": "phase=:phase",
        "mode_group": "mode=CASE :mode_group WHEN 'live' THEN 'pfsense' ELSE 'dry-run' END",
        "channel": "approval_channel=:channel",
        "policy": "approval_policy=:policy",
        "since": "created>=:since",
        "until": "created<:until",
    }.items():
        if params.get(key) is not None:
            clauses.append(expression)
    query = SCOPED_RECORDS + "SELECT {fields} FROM review WHERE " + " AND ".join(clauses)
    total = db.execute(query.format(fields="count(*)"), params).fetchone()[0]
    order = ("current DESC," if cid else "") + "created DESC,case_id,kind,intent_id,action_id DESC"
    rows = db.execute(
        query.format(fields="*") + " ORDER BY " + order + " LIMIT :limit OFFSET :offset",
        params,
    ).fetchall()
    items = [project(db, repo, settings, row) for row in rows]
    return {"items": items, "total": total, "limit": limit, "offset": offset}


def project(db, repo, settings, row):
    item = dict(row)
    for internal in ("raw_status", "observed_state", "desired_state", "lease_expiration"):
        del item[internal]
    item["current"] = bool(item["current"])
    item["destination_scope"] = "172.22.50.10" if item["mode"] == LIVE_MODE else None
    item["traffic_verified"] = False
    if item["action_id"]:
        item.update(copilot_actions.action_details(db, item["action_id"], item["status"]))
    if item["kind"] == "proposal":
        case = repo.decode(db.execute("SELECT * FROM cases WHERE id=?", (item["case_id"],)).fetchone())
        run = db.execute("SELECT * FROM runs WHERE id=?", (item["run_id"],)).fetchone()
        proposal = approvals.proposal(repo, settings, case, run=dict(run) if run else None, db=db)
        item["target"] = proposal["source_ip"]
        item["failure_reason"] = proposal["ineligibility_reason"]
    elif item["status"] == "stale":
        item["failure_reason"] = "The conversation or investigation changed."
    if item.get("lease"):
        item["failure_reason"] = item["lease"]["last_error"]
    return item
