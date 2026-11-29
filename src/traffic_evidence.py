"""Append-only, authenticated operator observations; never automated verification."""

import json
import math
import time

from fastapi import HTTPException

from . import copilot_actions
from .copilot import owned, redact


def record(store, settings, owner, tid, iid, payload):
    now = time.time()
    with store.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        copilot_actions.authorized(db, owner)
        owned(db, owner, tid, active=True)
        row = db.execute(
            """SELECT l.* FROM managed_block_leases l JOIN assistant_action_intents i ON i.action_id=l.action_id
               WHERE i.id=? AND i.thread_id=? AND i.mode='pfsense'""",
            (iid, tid),
        ).fetchone()
        if not row or payload["target"] != row["source_ip"] or payload["destination"] != "172.22.50.10":
            raise HTTPException(409, "Observation must match the authorized action and lease direction")
        if payload["lease_id"] != row["id"]:
            raise HTTPException(409, "Observation lease does not match")
        observed = 0
        for field in ("baseline", "interruption", "recovery"):
            value, at = payload[field], payload[field + "_at"]
            if (value is None) != (at is None):
                raise HTTPException(422, "Each observation requires a result and timestamp")
            if at is None:
                continue
            observed += 1
            if not math.isfinite(at) or not now - 86400 <= at <= now:
                raise HTTPException(422, "Observation is future-dated or older than 24 hours")
            if field == "baseline" and (not row["activated_at"] or at >= row["activated_at"]):
                raise HTTPException(409, "Baseline must precede recorded runtime activation")
            if field == "interruption" and not (
                row["activated_at"] and row["activated_at"] <= at < row["expires_at"]
            ):
                raise HTTPException(409, "Interruption observation must fall within this active lease")
            if field == "recovery" and not (
                row["desired_state"] == row["observed_state"] == "absent"
                and row["last_verified_at"]
                and at >= row["last_verified_at"]
            ):
                raise HTTPException(409, "Recovery observation requires verified removal of this lease")
        if not observed:
            raise HTTPException(422, "Record at least one observation")
        payload = {**payload, "provenance": redact(payload["provenance"], settings)}
        canonical = json.dumps(payload, sort_keys=True)
        previous = db.execute(
            "SELECT * FROM operator_traffic_observations WHERE id=?", (payload["id"],)
        ).fetchone()
        if previous:
            if (
                previous["operator"] != owner
                or previous["lease_id"] != row["id"]
                or previous["payload"] != canonical
            ):
                raise HTTPException(409, "Observation ID reused with different evidence")
            return {
                "id": previous["id"],
                "operator": owner,
                "recorded_at": previous["recorded_at"],
                "verification_source": "operator_reported",
                "automated_traffic_verified": False,
            }
        db.execute(
            "INSERT INTO operator_traffic_observations VALUES(?,?,?,?,?,?)",
            (payload["id"], row["action_id"], row["id"], owner, now, canonical),
        )
        store.audit(owner, "response.operator_traffic_observation", row["id"], payload["id"], db=db)
        return {
            "id": payload["id"],
            "operator": owner,
            "recorded_at": now,
            "verification_source": "operator_reported",
            "automated_traffic_verified": False,
        }
