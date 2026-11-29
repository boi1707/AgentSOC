"""Producer sequence survives Shuffle reordering and durable recipient scheduling."""

import json
from concurrent.futures import ThreadPoolExecutor
from urllib.error import HTTPError

import pytest

from integrations.notification_gateway import notify_gateway as gateway
from tests.test_notification_gateway import CONFIG, live
from tests.test_notification_gateway import db_path as db_path


def event(sequence, kind, status, **extra):
    return live(
        kind,
        status,
        event_id=f"ordered:{sequence}",
        lifecycle_scope="action:7",
        lifecycle_sequence=sequence,
        **extra,
    )


SEQUENCE = [
    event(1, "response.queued", "pending_execution"),
    event(2, "response.completed", "runtime_block_verified"),
    event(3, "response.expired", "unblock_pending"),
    event(4, "response.unblock.completed", "runtime_unblock_verified"),
]


@pytest.mark.parametrize("order", [(0, 1, 2, 3), (0, 1, 3, 2), (3, 2, 0, 1)])
def test_delayed_messages_preserve_history_without_current_state_regression(db_path, monkeypatch, order):
    sent = []
    monkeypatch.setattr(gateway, "telegram_send", lambda cfg, body: sent.append(body) or len(sent))
    for index in order:
        gateway.ingest(db_path, CONFIG, SEQUENCE[index])
        assert gateway.ingest(db_path, CONFIG, SEQUENCE[index])["duplicate"]
        while gateway.dispatch_one(db_path, CONFIG):
            pass
        gateway.init_db(db_path)  # Restart retains high water mark and independent delivery receipts.
    with gateway.database(db_path) as db:
        current = json.loads(db.execute("SELECT payload FROM lifecycle_current").fetchone()[0])
        assert current["status"] == "runtime_unblock_verified"
        assert db.execute("SELECT count(*) FROM events").fetchone()[0] == 4
        assert db.execute("SELECT count(*) FROM deliveries WHERE status='delivered'").fetchone()[0] == 8
    for chat in CONFIG["chats"]:
        bodies = [body["text"] for body in sent if body["chat_id"] == chat]
        final_index = next(i for i, text in enumerate(bodies) if "ordered:4" in text)
        for text in bodies[final_index + 1 :]:
            assert "SỰ KIỆN LỊCH SỬ" in text
            assert "Trạng thái hiện tại: Đã tự động gỡ chặn" in text


def test_parallel_claims_serialize_per_action_recipient_and_restart(db_path):
    for payload in SEQUENCE:
        gateway.ingest(db_path, CONFIG, payload)
    with ThreadPoolExecutor(4) as pool:
        claims = list(pool.map(lambda _: gateway.claim_delivery(db_path), range(4)))
    claimed = [c for c in claims if c]
    assert len(claimed) == 2
    assert {c["chat_id"] for c in claimed} == set(CONFIG["chats"])
    assert gateway.claim_delivery(db_path) is None
    gateway.init_db(db_path)
    with gateway.database(db_path) as db:
        assert db.execute("SELECT count(*) FROM deliveries WHERE status='unknown'").fetchone()[0] == 2
    item = gateway.claim_delivery(db_path)
    assert item and "SỰ KIỆN LỊCH SỬ" in json.loads(item["body"])["text"]


def test_partial_delivery_retry_and_late_reconciliation(db_path, monkeypatch):
    gateway.ingest(db_path, CONFIG, SEQUENCE[3])
    calls = []

    def send(cfg, body):
        calls.append(body["chat_id"])
        if body["chat_id"] == CONFIG["chats"][0]:
            raise HTTPError("fixture", 429, "rate limit", {}, None)
        return 4

    monkeypatch.setattr(gateway, "telegram_send", send)
    assert gateway.dispatch_one(db_path, CONFIG)
    assert gateway.dispatch_one(db_path, CONFIG)
    gateway.ingest(db_path, CONFIG, SEQUENCE[2])
    # A later failure is not suppressed by a previously successful removal.
    failure = event(5, "response.reconciliation_required", "reconciliation_required")
    gateway.ingest(db_path, CONFIG, failure)
    with gateway.database(db_path) as db:
        current = json.loads(db.execute("SELECT payload FROM lifecycle_current").fetchone()[0])
        assert current["status"] == "reconciliation_required"
        receipts = dict(db.execute("SELECT chat_id,status FROM deliveries WHERE event_id='ordered:4'"))
        assert receipts == {CONFIG["chats"][0]: "pending", CONFIG["chats"][1]: "delivered"}
        db.execute("UPDATE deliveries SET available=0")
    monkeypatch.setattr(gateway, "telegram_send", lambda cfg, body: 5)
    while gateway.dispatch_one(db_path, CONFIG):
        pass
    with gateway.database(db_path) as db:
        bodies = [
            json.loads(r[0])["text"]
            for r in db.execute("SELECT body FROM deliveries WHERE event_id='ordered:5'")
        ]
    assert all("SỰ KIỆN LỊCH SỬ" not in text and "Cần đối soát" in text for text in bodies)


def test_legacy_partial_order_does_not_hide_new_failures(db_path):
    final = live("response.unblock.completed", "runtime_unblock_verified")
    earlier = live("response.expired", "unblock_pending")
    gateway.ingest(db_path, CONFIG, final)
    gateway.init_db(db_path)
    gateway.ingest(db_path, CONFIG, earlier)
    for _ in range(2):
        row = gateway.claim_delivery(db_path)
        gateway.finish_delivery(db_path, row, "delivered", message_id=1)
    row = gateway.claim_delivery(db_path)
    assert "SỰ KIỆN LỊCH SỬ" in json.loads(row["body"])["text"]
    failure = live("response.reconciliation_required", "reconciliation_required")
    gateway.ingest(db_path, CONFIG, failure)
    gateway.ingest(db_path, CONFIG, live("response.queued", "pending_execution"))
    with gateway.database(db_path) as db:
        assert (
            json.loads(db.execute("SELECT payload FROM lifecycle_current").fetchone()[0])["status"]
            == "reconciliation_required"
        )


@pytest.mark.parametrize("value", [0, -1, True, 1.5, "4"])
def test_invalid_producer_sequence_is_rejected(db_path, value):
    with pytest.raises(gateway.BadEvent):
        gateway.ingest(db_path, CONFIG, {**SEQUENCE[3], "lifecycle_sequence": value})
