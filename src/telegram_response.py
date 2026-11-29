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


def grant(repo, settings, payload, owner, action):
    expected = mode(settings, payload)
    with repo.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        current = copilot_actions.confirmation_preview(repo, owner, action["thread_id"], action["id"], db=db)
        if current["mode"] != expected or current["preview_fingerprint"] != action["preview_fingerprint"]:
            raise HTTPException(409, "Response preview changed")
        # This only checks worker-published readiness; no backend broker credentials or network call.
        copilot_actions.context(db, repo, settings, action["case_id"], time.time())
        db.execute(
            "INSERT OR REPLACE INTO telegram_response_previews VALUES(?,?,?,?,?,?,?)",
            (
                owner,
                payload.user_id,
                payload.chat_id,
                action["thread_id"],
                action["id"],
                expected,
                action["preview_fingerprint"],
            ),
        )


def confirm(repo, settings, payload, owner, tid, iid, decision, button_digest=None):
    expected = mode(settings, payload)
    digest = None
    if expected == "pfsense":
        with repo.connect() as db:
            row = db.execute(
                """SELECT fingerprint FROM telegram_response_previews
                   WHERE owner=? AND user_id=? AND chat_id=? AND thread_id=? AND intent_id=? AND mode=?""",
                (owner, payload.user_id, payload.chat_id, tid, iid, expected),
            ).fetchone()
        if not row or (payload.callback_data and button_digest != row[0]):
            raise HTTPException(409, "Review the current live preview in this private conversation first")
        digest = row[0]
    return copilot_actions.confirm(
        repo, settings, owner, tid, iid, decision, expected_mode=expected, expected_fingerprint=digest
    )
