"""Offline contract tests for the standalone notification gateway."""

import http.client
import io
import json
import threading
from http.server import ThreadingHTTPServer
from urllib.error import HTTPError

import pytest

from integrations.notification_gateway import notify_gateway as gateway
from integrations.shuffle.agentsoc_bridge import callback_request, query_reply
from src.managed_response import ManagedResponse
from src.storage import Store

CHATS = ["111", "222"]
RUN = "a" * 32
CONFIG = {"chats": CHATS, "digest_seconds": 60, "digest_cooldown_seconds": 120, "ingress_key": "a" * 48}


@pytest.fixture
def db_path(tmp_path):
    path = tmp_path / "queue.sqlite3"
    gateway.init_db(path)
    return path


def proposal(event_id, priority=8, *, eligible=True):
    return {
        "event": "proposal.created",
        "event_id": event_id,
        "case_id": "case-fixture",
        "priority": priority,
        "verdict": "attack" if eligible else "review",
        "notification_recipients": ["333"],
        "proposal": {
            "id": RUN,
            "run_id": RUN,
            "eligible": eligible,
            "mode": "dry-run",
            "source_ip": "192.0.2.10",
            "expires": 2_000_000_000,
            "evidence_ids": ["evidence-fixture"],
        },
    }


def live(kind="response.completed", status="runtime_block_verified", decision="approve", **extra):
    return {
        "schema_version": 1,
        "event": kind,
        "event_id": f"evt:{kind}:{status}",
        "case_id": "case-fixture",
        "action_id": 7,
        "mode": "pfsense",
        "ip": "192.0.2.10" if decision == "approve" else None,
        "status": status,
        "decision": decision,
        "blocked": False,
        "traffic_verified": False,
        "verification_status": "runtime_verified"
        if status in {"runtime_block_verified", "runtime_unblock_verified"}
        else "not_verified",
        **extra,
    }


def deliveries(path):
    with gateway.database(path) as db:
        return [dict(row) for row in db.execute("SELECT * FROM deliveries ORDER BY chat_id")]


@pytest.mark.parametrize(
    "kind,status,decision",
    [
        ("response.queued", "pending_execution", "approve"),
        ("response.completed", "runtime_block_verified", "approve"),
        ("response.completed", "block_failed", "approve"),
        ("response.completed", "action_unknown", "approve"),
        ("response.completed", "rejected", "reject"),
        ("response.expired", "unblock_pending", "approve"),
        ("response.unblock.completed", "runtime_unblock_verified", "approve"),
        ("response.unblock.completed", "unblock_retained", "approve"),
        ("response.unblock.completed", "unblock_failed", "approve"),
        ("response.reconciliation_required", "reconciliation_required", "approve"),
    ],
)
def test_pr18_lifecycle_is_queued_for_the_configured_recipients(db_path, kind, status, decision):
    envelope = live(kind, status, decision, notification_recipients=["333"])
    receipt = gateway.ingest(db_path, CONFIG, envelope)
    assert receipt == {"success": True, "accepted": True, "kind": "result", "queued": 2}
    assert gateway.ingest(db_path, CONFIG, envelope)["duplicate"] is True
    outbox = deliveries(db_path)
    assert [row["chat_id"] for row in outbox] == CHATS
    assert all(row["status"] == "pending" and row["message_id"] is None for row in outbox)
    for row in outbox:
        body = json.loads(row["body"])
        assert "reply_markup" not in body and "parse_mode" not in body
        assert status in body["text"] and "Blocked: False" not in body["text"]
        assert "Xác minh lưu lượng độc lập: Chưa ghi nhận" in body["text"]


def test_accepts_unmodified_pr18_outbox_payloads(db_path, settings):
    store = Store(settings.db)
    managed = ManagedResponse(
        store, settings, None, proof={"identity": "fixture", "ruleset_sha256": "a" * 64}
    )
    target = "192.0.2.10"
    lease = {"id": "a" * 32, "case_id": "case-fixture", "source_ip": target}
    with store.connect() as db:
        db.execute(
            "INSERT INTO cases(id,created,status,incident) VALUES(?,?,'pending','{}')", (lease["case_id"], 1)
        )
        lease["action_id"] = db.execute(
            """INSERT INTO actions(ts,case_id,action,ip,mode,result,verification_status,completed_at)
               VALUES(1,?,'approve',?,'pfsense','runtime_block_verified','runtime_verified',2)""",
            (lease["case_id"], target),
        ).lastrowid
        managed.completed_event(db, lease)
        for name, status, verification in (
            ("response.queued", "pending_execution", "not_verified"),
            ("response.expired", "unblock_pending", "not_verified"),
            ("response.unblock.completed", "runtime_unblock_verified", "runtime_verified"),
            ("response.reconciliation_required", "reconciliation_required", "not_verified"),
        ):
            managed.lifecycle_event(db, lease, name, status, 2, verification)
        payloads = db.execute(
            "SELECT payload FROM notification_outbox UNION ALL SELECT payload FROM shuffle_outbox"
        )
        assert (
            sum(gateway.ingest(db_path, CONFIG, json.loads(row["payload"]))["queued"] for row in payloads)
            == 10
        )


@pytest.mark.parametrize(
    "status,decision",
    [
        ("dry_run", "approve"),
        ("rejected", "reject"),
        ("action_unknown", "approve"),
        ("block_failed", "approve"),
    ],
)
def test_legacy_dry_run_receipt_without_new_fields(db_path, status, decision):
    event = {
        "event": "response.completed",
        "event_id": "legacy",
        "case_id": "case-fixture",
        "status": status,
        "decision": decision,
        "mode": "dry-run",
        "blocked": False,
    }
    assert gateway.ingest(db_path, CONFIG, event)["queued"] == 2
    assert all("Decision: " + decision in json.loads(row["body"])["text"] for row in deliveries(db_path))


def test_config_requires_private_bind_and_exactly_two_positive_chat_ids(tmp_path, monkeypatch):
    notify = tmp_path / "notify.json"
    bridge = tmp_path / "bridge.json"
    monkeypatch.setattr(gateway, "CONFIG_PATH", notify)
    monkeypatch.setattr(gateway, "BRIDGE_PATH", bridge)
    settings = {
        "ingress_key": CONFIG["ingress_key"],
        "bind_host": "10.8.0.1",
        "port": 8788,
    }
    notify.write_text(json.dumps(settings), encoding="utf-8")
    token = "123:offline-fixture"
    bridge.write_text(
        json.dumps({"token": token, "users": {chat: "fixture" for chat in CHATS}}), encoding="utf-8"
    )
    assert gateway.read_config()["chats"] == CHATS
    notify.write_text(json.dumps({**settings, "bind_host": "0.0.0.0"}), encoding="utf-8")
    with pytest.raises(RuntimeError, match="private WireGuard"):
        gateway.read_config()
    notify.write_text(json.dumps(settings), encoding="utf-8")
    for ids in (["111"], ["111", "-222"], ["111", "222", "333"]):
        bridge.write_text(
            json.dumps({"token": token, "users": {chat: "fixture" for chat in ids}}), encoding="utf-8"
        )
        with pytest.raises(RuntimeError, match="two private-chat"):
            gateway.read_config()


@pytest.mark.parametrize("mode", ["pfsense", "dry-run"])
def test_autonomous_policy_metadata_is_rendered_without_approval_controls(db_path, mode):
    event = live(
        status="runtime_block_verified" if mode == "pfsense" else "dry_run",
        mode=mode,
        **gateway.POLICY_AUTH,
        **({"verification_status": "not_verified"} if mode == "dry-run" else {}),
    )
    assert gateway.ingest(db_path, CONFIG, event)["queued"] == 2
    for row in deliveries(db_path):
        body = json.loads(row["body"])
        assert "Automatic response" in body["text"] and "Decision: approve" not in body["text"]
        assert "reply_markup" not in body


@pytest.mark.parametrize(
    "overrides",
    [
        {"event": []},
        {"event": "response.fake"},
        {"event_id": "digest:collision"},
        {"schema_version": True},
        {"decision": []},
        {"decision": "reject"},
        {"status": {}},
        {"status": "unblock_retained"},
        {"action_id": True},
        {"ip": 123},
        {"ip": None},
        {"completed_at": float("inf")},
        {"verification_status": []},
        {"verification_status": "not_verified"},
        {"blocked": 0},
        {"blocked": True},
        {"traffic_verified": True},
        {"traffic_verified": "false"},
        {"traffic_verified": None},
        {"simulated": True},
        {"mode": "ssh"},
        {"authorization": "policy"},
        {"policy_id": "unknown"},
        {"notification_recipients": {}},
        {"notification_recipients": [123]},
    ],
)
def test_rejects_malformed_and_unverified_execution_claims(db_path, overrides):
    with pytest.raises(gateway.BadEvent):
        gateway.ingest(db_path, CONFIG, {**live(), **overrides})
    assert deliveries(db_path) == []


def test_proposal_level_collision_digest_and_poller_callback_contract(db_path):
    assert gateway.ingest(db_path, CONFIG, proposal("under-eight", 7))["accepted"] is False
    for value in (True, "8", 8.5):
        with pytest.raises(gateway.BadEvent):
            gateway.ingest(db_path, CONFIG, proposal("bad-priority", value))
    event = proposal("actionable", 8)
    assert gateway.ingest(db_path, CONFIG, event)["queued"] == 2
    assert gateway.ingest(db_path, CONFIG, {**event, "notification_recipients": ["444"]})["duplicate"]
    with pytest.raises(gateway.BadEvent, match="collision"):
        gateway.ingest(db_path, CONFIG, {**event, "priority": 7})
    with pytest.raises(gateway.BadEvent, match="collision"):
        gateway.ingest(db_path, CONFIG, {**event, "case_id": "changed"})
    button_data = json.loads(deliveries(db_path)[0]["body"])["reply_markup"]["inline_keyboard"][0][0]
    signed = callback_request(
        {
            "update_id": 1,
            "callback_query": {
                "id": "fixture-callback",
                "from": {"id": 111},
                "message": {"chat": {"id": 111}},
                "data": button_data["callback_data"],
            },
        },
        "fixture-signing-secret",
    )
    assert json.loads(signed["body"])["callback_data"] == "as:a:" + RUN
    assert query_reply({"chat_id": "111", "copilot_text": "fixture"}) == {"chat_id": "111", "text": "fixture"}
    review = proposal("review", 8, eligible=False)
    review["proposal"]["automation"] = {"eligible": False, "handled": False, "reason": "broker_not_ready"}
    assert gateway.ingest(db_path, CONFIG, review)["queued"] == 0
    with gateway.database(db_path) as db:
        db.execute("UPDATE events SET received=received-200 WHERE review_state='pending'")
    assert gateway.queue_digest(db_path, CONFIG) == 1 and gateway.queue_digest(db_path, CONFIG) == 0
    for row in deliveries(db_path):
        if row["event_id"].startswith("digest:"):
            assert "reply_markup" not in json.loads(row["body"])


@pytest.mark.parametrize(
    "code,state", [(429, "pending"), (403, "failed"), (408, "unknown"), (503, "unknown")]
)
def test_independent_delivery_retry_and_unknown_outcomes(db_path, monkeypatch, code, state):
    gateway.ingest(db_path, CONFIG, live())
    outcomes = []

    def send(_, body):
        outcomes.append(body["chat_id"])
        if len(outcomes) == 1:
            raise HTTPError("https://example.invalid", code, "fixture", {}, None)
        return 20

    monkeypatch.setattr(gateway, "telegram_send", send)
    assert gateway.dispatch_one(db_path, CONFIG)
    assert gateway.dispatch_one(db_path, CONFIG)
    assert not gateway.dispatch_one(db_path, CONFIG)
    left, right = deliveries(db_path)
    assert left["status"] == state and right["status"] == "delivered"
    assert right["message_id"] == "20"
    if code == 429:
        with gateway.database(db_path) as db:
            db.execute("UPDATE deliveries SET available=0 WHERE status='pending'")
        assert gateway.dispatch_one(db_path, CONFIG)
        assert outcomes == ["111", "222", "111"]
    else:
        assert outcomes == CHATS


def test_restart_and_malformed_telegram_acknowledgement_are_unknown(db_path, monkeypatch):
    gateway.ingest(db_path, CONFIG, live())
    assert gateway.claim_delivery(db_path)["chat_id"] == "111"
    gateway.init_db(db_path)
    monkeypatch.setattr(
        gateway.TELEGRAM_OPENER,
        "open",
        lambda *_, **__: io.BytesIO(b'{"ok":true,"result":{"message_id":true}}'),
    )
    assert gateway.dispatch_one(db_path, {**CONFIG, "token": "fake-test-token"})
    assert not gateway.dispatch_one(db_path, CONFIG)
    assert {row["status"] for row in deliveries(db_path)} == {"unknown"}


def test_a_removed_recipient_cannot_receive_queued_notifications(db_path, monkeypatch):
    gateway.ingest(db_path, CONFIG, live())
    sent = []

    def send(_, body):
        sent.append(body["chat_id"])
        return 20

    monkeypatch.setattr(gateway, "telegram_send", send)
    new_config = {**CONFIG, "chats": ["222", "333"]}
    assert gateway.dispatch_one(db_path, new_config)
    assert gateway.dispatch_one(db_path, new_config)
    assert sent == ["222"]
    assert deliveries(db_path)[0]["error_code"] == "recipient_not_allowed"


def test_http_private_ingress_requires_key_and_acceptance_does_not_confirm_delivery(db_path):
    with ThreadingHTTPServer(("127.0.0.1", 0), gateway.Handler) as server:
        server.cfg, server.db_path = CONFIG, db_path
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        conn = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
        try:
            payload = json.dumps(live())
            conn.request("POST", "/notify", payload, {"Content-Type": "application/json"})
            denied = conn.getresponse()
            assert denied.status == 401
            denied.read()
            headers = {"Content-Type": "application/json", "X-AgentSOC-Notify-Key": CONFIG["ingress_key"]}
            for invalid in ('{"event":"one","event":"two"}', '{"priority":NaN}'):
                conn.request("POST", "/notify", invalid, headers)
                response = conn.getresponse()
                assert response.status == 422
                response.read()
            conn.request("POST", "/notify", payload, headers)
            accepted = conn.getresponse()
            assert accepted.status == 200 and json.load(accepted)["queued"] == 2
            conn.request("GET", "/health")
            assert json.load(conn.getresponse()) == {"status": "ok", "queue": {"pending": 2}}
        finally:
            conn.close()
            server.shutdown()
            thread.join()
