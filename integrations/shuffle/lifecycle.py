"""Transactional producer ordering, independent of transport or event arrival time."""

import json


def stamp(db, event):
    action = event["action_id"]
    row = db.execute(
        """INSERT INTO response_event_sequences(action_id,sequence) VALUES(?,1)
           ON CONFLICT(action_id) DO UPDATE SET sequence=sequence+1 RETURNING sequence""",
        (action,),
    ).fetchone()
    lease = db.execute("SELECT id FROM managed_block_leases WHERE action_id=?", (action,)).fetchone()
    event.update(lifecycle_sequence=row[0], lifecycle_scope=f"action:{action}")
    if lease:
        event["lease_id"] = lease["id"]
    intent = db.execute(
        "SELECT policy,ttl FROM assistant_action_intents WHERE action_id=?", (action,)
    ).fetchone()
    actor = db.execute("SELECT approved_by FROM actions WHERE id=?", (action,)).fetchone()
    if intent:
        event.update(approval_policy=intent["policy"], duration_seconds=intent["ttl"])
    if actor:
        event["approved_by"] = actor[0]


def position(event):
    """Legacy events have a partial phase order, never an invented producer sequence."""
    if event.get("mode") != "pfsense" or not event.get("action_id"):
        return None
    sequence = event.get("lifecycle_sequence")
    phase = {
        "response.queued": 1,
        "response.completed": 2,
        "response.expired": 3,
        "response.unblock.completed": 4,
    }.get(event["event"], 0)
    if event.get("status") in {"block_failed", "unblock_failed", "action_unknown", "reconciliation_required"}:
        phase = 0
    return f"{event['case_id']}:action:{event['action_id']}", sequence, phase


def historical(event, current):
    old, new = position(event), position(current)
    if not old or not new or old[0] != new[0]:
        return False
    if old[1] is not None and new[1] is not None:
        return old[1] < new[1]
    # Failures/reconciliation have no safe legacy ordering. Always surface them.
    high_water = max(new[2], current.get("_legacy_max_phase", 0))
    return bool(old[2] and high_water and old[2] < high_water)


def advance(db, event):
    pos = position(event)
    if not pos:
        return
    prior = db.execute("SELECT payload FROM lifecycle_current WHERE scope=?", (pos[0],)).fetchone()
    current = json.loads(prior[0]) if prior else {}
    if not prior or not historical(event, current):
        value = {**event, "_legacy_max_phase": max(pos[2], current.get("_legacy_max_phase", 0))}
        db.execute("INSERT OR REPLACE INTO lifecycle_current VALUES(?,?)", (pos[0], json.dumps(value)))
