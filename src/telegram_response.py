"""Telegram capability boundary; human previews grant no infrastructure authority."""

import time

from fastapi import HTTPException

from . import copilot_actions


def mode(settings, payload):
    expected = payload.expected_response_mode or "dry-run"
    if payload.chat_id != payload.user_id:
        raise HTTPException(403, "Response controls require a private chat")
    if payload.dry_run_required and expected != "dry-run":
        raise HTTPException(409, "Conflicting response mode constraints")
    if expected != settings.response_mode:
        raise HTTPException(409, "Telegram preview execution mode changed")
    if expected == "pfsense" and not settings.telegram_live_response_enabled:
        raise HTTPException(403, "Telegram live response is disabled")
    return expected


def linked(db, owner, payload, tid):
    key = (owner, payload.user_id, payload.chat_id, tid)
    if not db.execute(
        "SELECT 1 FROM assistant_channel_links WHERE owner=? AND user_id=? AND chat_id=? AND thread_id=?", key
    ).fetchone():
        raise HTTPException(409, "Telegram conversation selection changed. Link or switch to it first")
    return key


def validate_preview(db, repo, settings, owner, action, expected, *, context=None, evidence=None):
    current = copilot_actions.confirmation_preview(repo, owner, action["thread_id"], action["id"], db=db)
    if current["mode"] != expected or current["preview_fingerprint"] != action["preview_fingerprint"]:
        raise HTTPException(409, "Response preview changed")
    # Backend uses the worker-published readiness record and the same policy validators as approval.
    case, run = context or copilot_actions.context(db, repo, settings, action["case_id"], time.time())
    live = expected == "pfsense"
    if live and (
        current["firewall_identity"] != repo.managed.identity
        or not 1 < current["ttl"] <= settings.pfsense_block_ttl
        or not db.execute(
            "SELECT 1 FROM assistant_action_intents WHERE id=? AND firewall_ruleset=?",
            (action["id"], repo.managed.ruleset),
        ).fetchone()
    ):
        raise HTTPException(409, "Response intent duration, firewall identity or ruleset changed")
    validate = copilot_actions.live_policy_evidence if live else copilot_actions.policy_evidence
    target, references = evidence or validate(db, case, run, settings, current["approval_policy"])
    copilot_actions.require_unambiguous_source(run, target)
    if target != current["target"] or references != current["evidence_ids"]:
        raise HTTPException(409, "Response intent evidence changed")
    return current


def grant(repo, settings, payload, owner, action, *, select=False, db=None):
    if db is None:
        with repo.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            return grant(repo, settings, payload, owner, action, select=select, db=connection)
    expected = mode(settings, payload)
    key = linked(db, owner, payload, action["thread_id"])
    validate_preview(db, repo, settings, owner, action, expected)
    db.execute(
        "INSERT OR REPLACE INTO telegram_response_previews VALUES(?,?,?,?,?,?,?)",
        (*key, action["id"], expected, action["preview_fingerprint"]),
    )
    if select:
        db.execute("INSERT OR REPLACE INTO assistant_channel_intents VALUES(?,?,?,?,?)", (*key, action["id"]))


def prepared(repo, settings, payload, owner, tid, *, page=1):
    expected = mode(settings, payload)
    size = 8
    with repo.connect() as db:
        copilot_actions.authorized(db, owner)
        linked(db, owner, payload, tid)
        copilot_actions.owned(db, owner, tid, active=True)
        rows = db.execute(
            """SELECT a.id,a.case_id,a.target,a.policy,a.expires,a.mode
               FROM assistant_action_intents a JOIN cases c ON c.id=a.case_id
               JOIN assistant_threads t ON t.id=a.thread_id
               WHERE t.owner=? AND a.thread_id=? AND a.mode=? AND a.status='prepared' AND a.expires>?
                 AND (t.incident_id IS NULL OR t.incident_id=a.case_id)
                 AND a.run_id=c.latest_run_id AND c.status='pending' AND c.workflow_status!='closed'
               ORDER BY a.created DESC,a.id LIMIT ? OFFSET ?""",
            (owner, tid, expected, time.time(), size + 1, (page - 1) * size),
        ).fetchall()
    return {
        "prepared_intents": [dict(row) for row in rows[:size]],
        "prepared_page": page,
        "prepared_more": len(rows) > size,
    }


def bound_fingerprint(db, owner, tid, iid, expected, binding):
    payload, button_digest = binding
    key = linked(db, owner, payload, tid)
    row = db.execute(
        """SELECT fingerprint FROM telegram_response_previews
           WHERE owner=? AND user_id=? AND chat_id=? AND thread_id=? AND intent_id=? AND mode=?""",
        (*key, iid, expected),
    ).fetchone()
    if not row or (expected == "pfsense" and payload.callback_data and button_digest != row[0]):
        raise HTTPException(
            409, "Review the current response preview in this private conversation first with /select"
        )
    return row[0]


def confirm(repo, settings, payload, owner, tid, iid, decision, button_digest=None):
    expected = mode(settings, payload)
    return copilot_actions.confirm(
        repo,
        settings,
        owner,
        tid,
        iid,
        decision,
        expected_mode=expected,
        telegram_binding=(payload, button_digest),
    )
