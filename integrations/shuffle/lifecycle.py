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
    if event.get("status") in {
        "block_failed",
        "unblock_failed",
        "unblock_retained",
        "action_unknown",
        "reconciliation_required",
    }:
        phase = 0
    return f"{event['case_id']}:action:{event['action_id']}", sequence, phase


def historical(event, current):
    old, new = position(event), position(current)
    if not old or not new or old[0] != new[0]:
        return False
    sequence = current.get("_producer_sequence", new[1])
    if sequence is not None:
        # A legacy observation cannot be placed before or after this producer record.
        return old[1] is not None and old[1] < sequence
    if current.get("_legacy_warning"):
        return False
    return bool(old[2] and old[2] < current.get("_legacy_max_phase", new[2]))


def delivery_context(event, current):
    pos = position(event)
    sequence = current.get("_producer_sequence", current.get("lifecycle_sequence"))
    warning = current.get("_legacy_warning")
    return {
        "historical": historical(event, current),
        "ordering_uncertain": bool((pos and pos[1] is None and sequence is not None) or warning),
        "current_status": current["status"],
        "producer_sequence": sequence,
        "legacy_warning_status": warning["status"] if warning else None,
    }


def _warning_key(event):
    # Conservative selection among unordered warnings, not a claim of causal recency.
    rank = {
        "reconciliation_required": 5,
        "unblock_retained": 4,
        "action_unknown": 3,
        "unblock_failed": 2,
        "block_failed": 1,
    }
    return rank.get(event["status"], 0), event["event_id"]


def _current(metadata):
    value = dict(metadata.get("producer") or metadata.get("legacy_warning") or metadata["legacy"])
    producer = metadata.get("producer")
    value.update(
        _producer_sequence=producer["lifecycle_sequence"] if producer else None,
        _legacy_max_phase=metadata.get("legacy_max_phase", 0),
        _legacy_warning=metadata.get("legacy_warning"),
        _ordering_uncertain=bool(metadata.get("legacy_warning")),
    )
    return value


def restore_current(db):
    # Older gateway versions may overwrite lifecycle_current during rollback. It is a projection,
    # never the source of producer authority. No original event or recipient receipt is rewritten.
    for row in db.execute("SELECT scope,payload FROM lifecycle_ordering").fetchall():
        db.execute(
            "INSERT OR REPLACE INTO lifecycle_current VALUES(?,?)",
            (row[0], json.dumps(_current(json.loads(row[1])))),
        )


def advance(db, event):
    pos = position(event)
    if not pos:
        return
    prior = db.execute("SELECT payload FROM lifecycle_ordering WHERE scope=?", (pos[0],)).fetchone()
    metadata = json.loads(prior[0]) if prior else {}
    if pos[1] is not None:
        producer = metadata.get("producer")
        if not producer or pos[1] > producer["lifecycle_sequence"]:
            metadata["producer"] = event
        elif pos[1] == producer["lifecycle_sequence"] and _warning_key(event) > _warning_key(producer):
            # Equal sequence cannot clear a diagnostic. A higher valid sequence is needed.
            metadata["producer"] = event
    else:
        metadata["legacy_max_phase"] = max(pos[2], metadata.get("legacy_max_phase", 0))
        if pos[2]:
            previous = metadata.get("legacy")
            if not previous or (pos[2], event["event_id"]) > (position(previous)[2], previous["event_id"]):
                metadata["legacy"] = event
        else:
            previous = metadata.get("legacy_warning")
            if not previous or _warning_key(event) > _warning_key(previous):
                metadata["legacy_warning"] = event
    db.execute("INSERT OR REPLACE INTO lifecycle_ordering VALUES(?,?)", (pos[0], json.dumps(metadata)))
    db.execute(
        "INSERT OR REPLACE INTO lifecycle_current VALUES(?,?)", (pos[0], json.dumps(_current(metadata)))
    )
