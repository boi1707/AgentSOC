"""Mixed producer versions, durable authority and actual per-recipient notification bodies."""

import hashlib
import json
import sqlite3
from itertools import permutations
from urllib.error import HTTPError

import pytest

from integrations.notification_gateway import notify_gateway as gateway
from tests.test_lifecycle_ordering import event
from tests.test_notification_gateway import CONFIG, live
from tests.test_notification_gateway import db_path as db_path

SCOPE = "case-fixture:action:7"


def legacy(name, kind="response.unblock.completed", status="runtime_unblock_verified", **extra):
    return live(kind, status, event_id=name, language="en", **extra)


def reproduction():
    return [
        legacy("legacy-removal-first"),
        event(1, "response.reconciliation_required", "reconciliation_required", language="en"),
        legacy("legacy-expiry", "response.expired", "unblock_pending"),
        legacy("legacy-removal-distinct"),
    ]


def projection(path):
    with gateway.database(path) as db:
        current = json.loads(
            db.execute("SELECT payload FROM lifecycle_current WHERE scope=?", (SCOPE,)).fetchone()[0]
        )
        metadata = json.loads(
            db.execute("SELECT payload FROM lifecycle_ordering WHERE scope=?", (SCOPE,)).fetchone()[0]
        )
    return current, metadata


def drain(path, monkeypatch):
    sent = []
    monkeypatch.setattr(gateway, "telegram_send", lambda cfg, body: sent.append(body.copy()) or len(sent))
    while gateway.dispatch_one(path, CONFIG):
        pass
    return sent


@pytest.mark.parametrize("restart", [False, True])
@pytest.mark.parametrize(
    "language,uncertain,diagnostic",
    [
        ("en", "ORDERING UNCERTAIN", "Reconciliation required"),
        ("vi", "CHƯA RÕ THỨ TỰ", "Cần đối soát trạng thái"),
    ],
)
def test_exact_vps_reproduction_and_restart_after_every_event(
    db_path, monkeypatch, restart, language, uncertain, diagnostic
):
    events = [{**payload, "language": language} for payload in reproduction()]
    for index, payload in enumerate(events):
        assert gateway.ingest(db_path, CONFIG, payload)["queued"] == 2
        assert gateway.ingest(db_path, CONFIG, payload)["duplicate"]
        if restart:
            gateway.init_db(db_path)
        current, metadata = projection(db_path)
        if index:
            assert current["status"] == "reconciliation_required"
            assert current["lifecycle_sequence"] == current["_producer_sequence"] == 1
            assert metadata["producer"]["event_id"] == events[1]["event_id"]
    sent = drain(db_path, monkeypatch)
    assert len(sent) == 8
    for chat in CONFIG["chats"]:
        bodies = [item["text"] for item in sent if item["chat_id"] == chat]
        assert len(bodies) == 4
        for text in bodies:
            assert diagnostic in text
            if "Sequence: legacy" in text:
                assert uncertain in text
                assert "Current state:" not in text
                if language == "en":
                    assert "Event runtime membership observation:" in text
                    assert "Firewall runtime membership:" not in text
    with gateway.database(db_path) as db:
        assert db.execute("SELECT count(*) FROM events").fetchone()[0] == 4
        assert db.execute("SELECT count(*) FROM deliveries WHERE status='delivered'").fetchone()[0] == 8
        for row in db.execute("SELECT event_id,payload,digest FROM events"):
            assert hashlib.sha256(row["payload"].encode()).hexdigest() == row["digest"]


def test_reconstruction_is_independent_of_receipt_timestamps_and_enumeration(tmp_path):
    for index, ordering in enumerate(permutations(reproduction())):
        path = tmp_path / f"ordering-{index}.sqlite3"
        gateway.init_db(path)
        for payload in ordering:
            gateway.ingest(path, CONFIG, payload)
        with gateway.database(path) as db:
            # Dates do not establish legacy causal order or replace producer authority.
            db.execute("UPDATE events SET received=-received")
        gateway.init_db(path)
        current, metadata = projection(path)
        assert current["status"] == "reconciliation_required"
        assert metadata["producer"]["lifecycle_sequence"] == 1


def test_delayed_legacy_removal_cannot_clear_reconciliation_without_expiry(db_path, monkeypatch):
    events = reproduction()
    for payload in (events[0], events[1], events[3]):
        gateway.ingest(db_path, CONFIG, payload)
        gateway.init_db(db_path)
    current, metadata = projection(db_path)
    assert current["status"] == "reconciliation_required"
    assert metadata["producer"]["lifecycle_sequence"] == 1
    sent = drain(db_path, monkeypatch)
    assert len(sent) == 6
    for item in sent:
        assert "Reconciliation required" in item["text"]
        if "Sequence: legacy" in item["text"]:
            assert item["text"].startswith("ORDERING UNCERTAIN")


def test_newer_valid_sequence_resolves_producer_reconciliation(db_path, monkeypatch):
    for payload in reproduction():
        gateway.ingest(db_path, CONFIG, payload)
    resolved = event(2, "response.unblock.completed", "runtime_unblock_verified", language="en")
    gateway.ingest(db_path, CONFIG, resolved)
    gateway.ingest(db_path, CONFIG, reproduction()[1])
    gateway.init_db(db_path)
    current, metadata = projection(db_path)
    assert current["status"] == "runtime_unblock_verified" and current["_producer_sequence"] == 2
    assert metadata["producer"]["event_id"] == resolved["event_id"]
    sent = drain(db_path, monkeypatch)
    for item in sent:
        text = item["text"]
        if "ordered:2" in text:
            assert text.startswith("AgentSOC — Runtime removal verified")
        elif "ordered:1" in text:
            assert text.startswith("HISTORICAL EVENT") and "Current state: Runtime removal verified" in text
        else:
            assert (
                text.startswith("ORDERING UNCERTAIN")
                and "Latest sequenced state: Runtime removal verified" in text
            )


@pytest.mark.parametrize(
    "kind,status",
    [
        ("response.completed", "block_failed"),
        ("response.completed", "action_unknown"),
        ("response.unblock.completed", "unblock_failed"),
        ("response.unblock.completed", "unblock_retained"),
        ("response.reconciliation_required", "reconciliation_required"),
    ],
)
def test_legacy_failure_after_sequenced_removal_is_not_hidden(db_path, monkeypatch, kind, status):
    removal = event(7, "response.unblock.completed", "runtime_unblock_verified", language="en")
    gateway.ingest(db_path, CONFIG, removal)
    failure = legacy("rollback-warning", kind, status)
    gateway.ingest(db_path, CONFIG, failure)
    gateway.ingest(db_path, CONFIG, legacy("rollback-success"))
    gateway.init_db(db_path)
    current, metadata = projection(db_path)
    assert current["status"] == "runtime_unblock_verified"
    assert current["_ordering_uncertain"] is True
    assert current["_legacy_warning"]["status"] == status
    assert metadata["producer"]["lifecycle_sequence"] == 7
    sent = drain(db_path, monkeypatch)
    assert len(sent) == 6
    for item in sent:
        assert item["text"].startswith("ORDERING UNCERTAIN")
        assert "Unsequenced warning — operator review required:" in item["text"]
        if "rollback-warning" in item["text"]:
            assert status in item["text"]


def test_legacy_events_cannot_erase_high_water_or_promote_an_older_sequence(db_path, monkeypatch):
    gateway.ingest(
        db_path,
        CONFIG,
        event(10, "response.reconciliation_required", "reconciliation_required", language="en"),
    )
    for payload in [
        legacy("old-success"),
        legacy("old-failure", "response.unblock.completed", "unblock_failed"),
        event(9, "response.unblock.completed", "runtime_unblock_verified", language="en"),
    ]:
        gateway.ingest(db_path, CONFIG, payload)
        gateway.init_db(db_path)
        current, metadata = projection(db_path)
        assert metadata["producer"]["lifecycle_sequence"] == current["_producer_sequence"] == 10
        assert current["status"] == "reconciliation_required"
    for body in drain(db_path, monkeypatch):
        assert "Reconciliation required" in body["text"]


def test_retry_reformats_previously_rendered_body_for_each_recipient(db_path, monkeypatch):
    first = reproduction()[0]
    gateway.ingest(db_path, CONFIG, first)
    calls = []

    def partial(cfg, body):
        calls.append(body.copy())
        if body["chat_id"] == CONFIG["chats"][0]:
            raise HTTPError("fixture", 429, "rate limited", {}, None)
        return 19

    monkeypatch.setattr(gateway, "telegram_send", partial)
    gateway.dispatch_one(db_path, CONFIG)
    gateway.dispatch_one(db_path, CONFIG)
    assert all(body["text"].startswith("AgentSOC — Runtime removal verified") for body in calls)
    for payload in reproduction()[1:]:
        gateway.ingest(db_path, CONFIG, payload)
    gateway.init_db(db_path)
    with gateway.database(db_path) as db:
        receipt = dict(
            db.execute("SELECT chat_id,status FROM deliveries WHERE event_id=?", (first["event_id"],))
        )
        assert receipt == {CONFIG["chats"][0]: "pending", CONFIG["chats"][1]: "delivered"}
        db.execute("UPDATE deliveries SET available=0")
    sent = []

    def rate_limited_retry(cfg, body):
        sent.append(body.copy())
        if first["event_id"] in body["text"]:
            raise HTTPError("fixture", 429, "rate limited again", {}, None)
        return 20

    monkeypatch.setattr(gateway, "telegram_send", rate_limited_retry)
    while gateway.dispatch_one(db_path, CONFIG):
        pass
    retried = [b for b in sent if first["event_id"] in b["text"]]
    assert len(retried) == 1 and retried[0]["chat_id"] == CONFIG["chats"][0]
    assert retried[0]["text"].startswith("ORDERING UNCERTAIN")
    assert "Latest sequenced state: Reconciliation required" in retried[0]["text"]
    # Retry a body that was already formatted as uncertain. A later producer state must refresh it again.
    with gateway.database(db_path) as db:
        assert dict(
            db.execute("SELECT chat_id,status FROM deliveries WHERE event_id=?", (first["event_id"],))
        ) == {
            CONFIG["chats"][0]: "pending",
            CONFIG["chats"][1]: "delivered",
        }
        db.execute("UPDATE deliveries SET available=0")
    gateway.ingest(
        db_path, CONFIG, event(2, "response.unblock.completed", "runtime_unblock_verified", language="en")
    )
    sent = drain(db_path, monkeypatch)
    refreshed = next(b for b in sent if first["event_id"] in b["text"])
    assert "Latest sequenced state: Runtime removal verified" in refreshed["text"]
    assert "Latest sequenced state: Reconciliation required" not in refreshed["text"]


def test_pr23_ledger_upgrade_rollback_and_reupgrade_preserve_audit_and_receipts(tmp_path, monkeypatch):
    path = tmp_path / "pr23.sqlite3"
    original = reproduction()[0]
    canonical = json.dumps(
        {**original, "notification_recipients": CONFIG["chats"]}, sort_keys=True, separators=(",", ":")
    )
    digest = hashlib.sha256(canonical.encode()).hexdigest()
    with sqlite3.connect(path) as db:
        db.execute(
            "CREATE TABLE events(event_id TEXT PRIMARY KEY,digest TEXT,kind TEXT,payload TEXT,received REAL,review_state TEXT)"
        )
        db.execute(
            "CREATE TABLE deliveries(event_id TEXT,chat_id TEXT,body TEXT,status TEXT,created REAL,available REAL,attempts INTEGER,message_id TEXT,error_code TEXT,PRIMARY KEY(event_id,chat_id))"
        )
        db.execute(
            "INSERT INTO events VALUES(?,?,'result',?,1,'none')", (original["event_id"], digest, canonical)
        )
        for chat in CONFIG["chats"]:
            db.execute(
                "INSERT INTO deliveries VALUES(?,?,?,'delivered',1,0,1,'23',NULL)",
                (original["event_id"], chat, json.dumps({"chat_id": chat, "text": "PR23 delivered body"})),
            )
        old_events = db.execute("SELECT * FROM events").fetchall()
        old_deliveries = db.execute("SELECT * FROM deliveries").fetchall()
    gateway.init_db(path)
    assert projection(path)[0]["status"] == "runtime_unblock_verified"
    gateway.ingest(path, CONFIG, reproduction()[1])
    # An older gateway ignores lifecycle_ordering and overwrites its current projection.
    # Add rollback-era unsequenced events as that gateway would, without updating new metadata.
    with gateway.database(path) as db:
        for payload in reproduction()[2:]:
            canonical_new = json.dumps(
                {**payload, "notification_recipients": CONFIG["chats"]}, sort_keys=True, separators=(",", ":")
            )
            db.execute(
                "INSERT INTO events VALUES(?,?,'result',?,0,'none')",
                (payload["event_id"], hashlib.sha256(canonical_new.encode()).hexdigest(), canonical_new),
            )
            for item in gateway.format_event({**payload, "notification_recipients": CONFIG["chats"]}):
                db.execute(
                    "INSERT INTO deliveries(event_id,chat_id,body,status,created,available) VALUES(?,?,?,'pending',0,0)",
                    (payload["event_id"], item["chat_id"], json.dumps(item["body"])),
                )
        db.execute("UPDATE lifecycle_current SET payload=?", (json.dumps(reproduction()[-1]),))
        assert (
            json.loads(db.execute("SELECT payload FROM lifecycle_ordering").fetchone()[0])["producer"][
                "lifecycle_sequence"
            ]
            == 1
        )
    gateway.init_db(path)
    current, metadata = projection(path)
    assert current["status"] == "reconciliation_required" and metadata["producer"]["lifecycle_sequence"] == 1
    sent = drain(path, monkeypatch)
    assert all("Reconciliation required" in body["text"] for body in sent)
    with gateway.database(path) as db:
        assert [
            tuple(row) for row in db.execute("SELECT * FROM events WHERE event_id=?", (original["event_id"],))
        ] == old_events
        cols = "event_id,chat_id,body,status,created,available,attempts,message_id,error_code"
        assert [
            tuple(row)
            for row in db.execute(
                f"SELECT {cols} FROM deliveries WHERE event_id=? ORDER BY chat_id", (original["event_id"],)
            )
        ] == old_deliveries
    # Also recover a pre-fix PR24 ledger that has already lost current producer authority.
    with gateway.database(path) as db:
        db.execute("DELETE FROM lifecycle_ordering")
        db.execute("UPDATE lifecycle_current SET payload=?", (json.dumps(reproduction()[-1]),))
    gateway.init_db(path)
    assert projection(path)[0]["status"] == "reconciliation_required"
