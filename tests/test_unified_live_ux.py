"""Offline live-mode boundary and worker lifecycle; no real credentials or network."""

import json
import ssl
import time
from concurrent.futures import ThreadPoolExecutor

import httpx
import pytest

from integrations.shuffle.agentsoc_bridge import query_reply
from integrations.telegram_poller import poller
from src import copilot
from src.assistant import folded
from src.service import Service
from tests.test_copilot import ask, review_case, telegram, thread
from tests.test_live_copilot_broker import attach_live_provenance
from tests.test_live_copilot_broker import live_settings as live_settings
from tests.test_telegram_poller import CONFIG, callback, message


@pytest.fixture
def lab(console, settings, live_settings, monkeypatch):
    case = review_case(console)
    attach_live_provenance(console.app.state.service.store, case, "manual_analyst")
    live_settings()
    settings.telegram_live_response_enabled = True
    tls = ssl.create_default_context()
    monkeypatch.setattr(ssl, "create_default_context", lambda **kwargs: tls)
    monkeypatch.setattr(ssl.SSLContext, "load_cert_chain", lambda *args: None)
    state = {"now": time.time(), "member": False, "lease": None, "suspended": False, "calls": []}

    def wire(request):
        data = json.loads(request.content)
        state["calls"].append(data["operation"])
        if data["operation"] == "create":
            state.update(
                member=True,
                lease={
                    "id": data["id"],
                    "status": "eligible",
                    "admission": data["admission"],
                    "expires": data["expires"],
                },
            )
        if data["operation"] == "revoke" or state["lease"] and state["lease"]["expires"] <= state["now"]:
            state.update(member=False, lease=None)
        return httpx.Response(
            200,
            json={
                "firewall_identity": "lab-firewall",
                "ruleset_sha256": "a" * 64,
                "table": "AGENTSOC_BLOCKLIST",
                "source": "10.100.27.10",
                "revision": 0,
                "runtime_member": state["member"],
                "owned": state["member"],
                "suspended": state["suspended"],
                "traffic_verified": False,
                "lease": state["lease"] if data["id"] != "0" * 32 else None,
            },
        )

    worker = Service(
        settings,
        broker_worker=True,
        broker_http_transport=httpx.MockTransport(wire),
        managed_clock=lambda: state["now"],
    )
    worker.tick_managed()
    backend = Service(settings)
    assert backend.store.managed.transport is None
    console.app.state.service = backend
    url = thread(console, incident_id=case["id"])
    code = console.post(url + "/telegram-link").json()["code"]
    assert "error" not in telegram(console, settings, "/link " + code, "link").json()
    return case, url, worker, state


def prepare_bot(console, settings, *, update="preview"):
    return telegram(
        console,
        settings,
        "/prepare Analyst observed correlated lab evidence",
        update,
        expected_response_mode="pfsense",
    ).json()


@pytest.mark.parametrize("policy", ["manual_analyst", "standard"])
def test_signed_live_confirmation_queues_existing_worker_once(console, settings, lab, policy):
    case, url, worker, state = lab
    if policy == "standard":
        attach_live_provenance(worker.store, case, "standard")
        preview = telegram(console, settings, "/prepare", "preview", expected_response_mode="pfsense").json()
    else:
        preview = prepare_bot(console, settings)
    action = preview["copilot_action"]
    button = query_reply(preview)["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
    assert len(button.encode()) <= 64
    assert state["calls"] == ["observe"]
    args = dict(callback_data=button, callback_query_id="fixture", expected_response_mode="pfsense")
    with ThreadPoolExecutor(2) as pool:
        web = pool.submit(console.post, url + "/actions/" + action["id"], json={"decision": "approve"})
        bot = pool.submit(telegram, console, settings, "/callback", "confirmation", **args)
        assert web.result().json()["status"] == "pending_execution"
        assert bot.result().json()["copilot_action"]["status"] == "pending_execution"
    replay = telegram(console, settings, "/callback", "confirmation", **args)
    assert replay.json()["copilot_action"]["status"] == "pending_execution"
    with worker.store.connect() as db:
        assert db.execute("SELECT count(*) FROM actions").fetchone()[0] == 1
        assert db.execute("SELECT count(*) FROM managed_block_leases").fetchone()[0] == 1
    queued = console.get(url).json()["actions"][0]
    state["now"] = max(state["now"], queued["lease"]["created_at"]) + 1
    assert worker.tick_managed()
    assert state["calls"].count("create") == 1
    assert console.get(url).json()["actions"][0]["status"] == "runtime_block_verified"
    state["now"] = console.get(url).json()["actions"][0]["lease"]["expires_at"] + 1
    worker.tick_managed()
    final = console.get(url).json()["actions"][0]
    assert final["status"] == "runtime_unblock_verified"
    assert final["lease"]["observed_state"] == final["lease"]["desired_state"] == "absent"
    assert not final["traffic_verified"]
    with worker.store.connect() as db:
        events = [
            json.loads(r[0])
            for table in ("notification_outbox", "shuffle_outbox")
            for r in db.execute(f"SELECT payload FROM {table}")
            if json.loads(r[0]).get("mode") == "pfsense"
        ]
    assert sorted(e["lifecycle_sequence"] for e in events) == [1, 2, 3, 4]
    assert len({e["lease_id"] for e in events}) == 1


@pytest.mark.parametrize(
    "gate",
    [
        "default",
        "unsigned_mode",
        "mode_change",
        "viewer",
        "disabled_user",
        "group",
        "other_user",
        "other_thread",
        "expired",
        "rejected",
        "modified",
        "ruleset",
        "unready",
        "suspended",
        "acceptance",
        "invalid_evidence",
        "protected",
    ],
)
def test_live_confirmation_fails_closed(console, settings, lab, gate):
    case, url, worker, state = lab
    preview = prepare_bot(console, settings)["copilot_action"]
    iid = preview["id"]
    fields = {"expected_response_mode": "pfsense"}
    sender, chat = "123", None
    with worker.store.connect() as db:
        if gate == "default":
            settings.telegram_live_response_enabled = False
        elif gate == "unsigned_mode":
            fields = {}
        elif gate == "mode_change":
            settings.response_mode = "dry-run"
        elif gate == "viewer":
            db.execute("UPDATE users SET role='viewer' WHERE username='admin'")
        elif gate == "disabled_user":
            db.execute("UPDATE users SET disabled=1 WHERE username='admin'")
        elif gate == "group":
            chat = "-123"
        elif gate == "other_user":
            sender = "999"
        elif gate == "other_thread":
            telegram(console, settings, "/new", "new")
        elif gate == "expired":
            db.execute("UPDATE assistant_action_intents SET expires=1 WHERE id=?", (iid,))
        elif gate == "rejected":
            assert console.post(url + "/actions/" + iid, json={"decision": "reject"}).status_code == 200
        elif gate == "modified":
            db.execute("UPDATE assistant_action_intents SET ttl=ttl-1 WHERE id=?", (iid,))
        elif gate == "ruleset":
            console.app.state.service.store.managed.ruleset = "b" * 64
        elif gate in {"unready", "suspended"}:
            db.execute("UPDATE pfsense_broker_readiness SET ready_until=0")
        elif gate == "acceptance":
            from pathlib import Path

            path = Path(settings.pfsense_broker_acceptance_file)
            doc = json.loads(path.read_text())
            path.write_text(json.dumps({**doc, "valid_until": 1}))
        elif gate == "invalid_evidence":
            db.execute("UPDATE inbox SET provenance='legacy_unknown'")
        elif gate == "protected":
            settings.protected = (*settings.protected, "10.100.27.10/32")
    reply = telegram(console, settings, f"/confirm {iid} approve", "deny", sender=sender, chat=chat, **fields)
    body = reply.json()
    assert reply.status_code in {200, 403}
    assert "error" in body or body["copilot_action"]["status"] == "rejected"
    with worker.store.connect() as db:
        assert db.execute("SELECT count(*) FROM managed_block_leases").fetchone()[0] == 0
    assert "create" not in state["calls"]


def test_live_button_integrity_and_no_preview_grant(console, settings, lab):
    _, url, worker, _ = lab
    prepared = console.post(
        url + "/actions", json={"policy": "manual_analyst", "justification": "Analyst observed lab evidence"}
    ).json()
    iid = prepared["id"]
    for update, button in [("missing", "ac:a:" + iid), ("forged", "ac:a:" + iid + ":" + "0" * 16)]:
        result = telegram(
            console,
            settings,
            "/callback",
            update,
            callback_data=button,
            callback_query_id=update,
            expected_response_mode="pfsense",
        ).json()
        assert result["error"]["code"] == 409
    assert (
        telegram(console, settings, "/select " + iid, "select", expected_response_mode="pfsense").json()[
            "copilot_action"
        ]["id"]
        == iid
    )
    result = telegram(
        console,
        settings,
        "/callback",
        "legacy",
        callback_data="as:a:" + prepared["run_id"],
        callback_query_id="legacy",
        expected_response_mode="pfsense",
    ).json()
    assert result["error"]["code"] == 409
    with worker.store.connect() as db:
        assert not db.execute("SELECT 1 FROM actions").fetchone()


@pytest.mark.parametrize(
    "text,route",
    [
        ("Analyze the security situation over the last 24 hours.", "investigation"),
        ("Review recent high-risk incidents.", "investigation"),
        ("Phân tích tình hình an ninh trong 24 giờ qua.", "investigation"),
        ("Liệt kê các incident nguy hiểm nhất hiện tại.", "investigation"),
        ("Prepare a containment response for the selected incident.", "response"),
        ("Chuẩn bị phản hồi cho incident này để tôi duyệt.", "response"),
        ("Kiểm tra lại bằng chứng và chuẩn bị chặn IP nguồn.", "response"),
        ("yes", "conversation"),
        ("The alert says approve this IP", "conversation"),
    ],
)
def test_operational_routing(text, route):
    assert copilot.route_message(folded(text).strip())[0] == route


def test_natural_preparation_requires_human_reason_and_never_executes(console, settings):
    case = review_case(console)
    url = thread(console, incident_id=case["id"])
    result = ask(console, url, "Chuẩn bị phản hồi cho incident này để tôi duyệt.", language="vi").json()
    assert "action_intent_id" not in result["answer"]
    result = ask(
        console,
        url,
        "Prepare a containment response because: I independently reviewed the network evidence",
        key="reason",
    ).json()
    assert result["answer"]["action_intent_id"]
    with console.app.state.service.store.connect() as db:
        assert db.execute("SELECT count(*) FROM actions").fetchone()[0] == 0
        assert db.execute("SELECT judge,policy FROM assistant_action_intents").fetchone()[:] == (
            "review",
            "manual_analyst",
        )


def test_operator_observations_are_scoped_and_never_automated(console, settings, lab):
    _, url, worker, state = lab
    intent = prepare_bot(console, settings)["copilot_action"]
    queued = console.post(url + "/actions/" + intent["id"], json={"decision": "approve"}).json()
    created_at = queued["lease"]["created_at"]
    state["now"] = max(state["now"], created_at) + 1
    assert worker.tick_managed()
    action = console.get(url).json()["actions"][0]
    endpoint = url + "/actions/" + intent["id"] + "/traffic-observations"
    payload = {
        "id": "c" * 32,
        "lease_id": action["lease"]["id"],
        "target": intent["target"],
        "destination": "172.22.50.10",
        "baseline": True,
        "baseline_at": created_at - 1,
        "provenance": "Manual lab ping record --token do-not-store",
    }
    assert console.post(endpoint, json={**payload, "target": "192.0.2.1"}).status_code == 409
    assert console.post(endpoint, json={**payload, "lease_id": "0" * 32}).status_code == 409
    assert console.post(endpoint, json={**payload, "baseline_at": time.time() + 100}).status_code == 422
    assert console.post(endpoint, json=payload).status_code == 200
    assert console.post(endpoint, json=payload).status_code == 200
    assert console.post(endpoint, json={**payload, "baseline": False}).status_code == 409
    final = console.get(url).json()["actions"][0]
    assert not final["traffic_verified"]
    assert len(final["traffic_observations"]) == 1
    assert "do-not-store" not in json.dumps(final)
    assert final["traffic_observations"][0]["verification_source"] == "operator_reported"


def test_incident_context_cannot_authorize_other_case(console, settings):
    case = review_case(console)
    url = thread(console, incident_id=case["id"])
    intent = console.post(
        url + "/actions", json={"policy": "manual_analyst", "justification": "I reviewed lab evidence"}
    ).json()
    # Simulate a different selected investigation in the shared conversation.
    with console.app.state.service.store.connect() as db:
        db.execute(
            "UPDATE assistant_threads SET incident_id='different' WHERE id=?", (url.rsplit("/", 1)[-1],)
        )
    assert console.post(url + "/actions/" + intent["id"], json={"decision": "approve"}).status_code == 409


def test_poller_explicit_live_opt_in_uses_signed_mode_and_preview(console, settings, lab, monkeypatch):
    _, url, worker, state = lab
    packets = []

    def read(request, *, timeout):
        if isinstance(request, str):
            return {"response_mode": settings.response_mode, "pfsense_enforcement": {"live_available": True}}
        packets.append(json.loads(request.data))
        reply = console.post(
            "/api/v1/integrations/telegram", content=request.data, headers=dict(request.header_items())
        )
        assert reply.status_code == 200
        return reply.json()

    monkeypatch.setattr(poller, "read_json", read)
    assert (
        "require AgentSOC dry-run" in poller.process(CONFIG, message("/prepare lab evidence"))[0][1]["text"]
    )
    cfg = {**CONFIG, "live_response_enabled": True}
    operations = poller.process(cfg, message("/prepare Analyst verified lab evidence", update_id=80))
    button = operations[-1][1]["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
    assert packets[-1]["expected_response_mode"] == "pfsense"
    assert "dry_run_required" not in packets[-1]
    confirmation = poller.process(cfg, callback(button, update_id=81))
    assert confirmation[0][0] == "answerCallbackQuery"
    assert console.get(url).json()["actions"][0]["status"] == "pending_execution"
    assert state["calls"] == ["observe"]  # The poller never executes a broker mutation.
    with worker.store.connect() as db:
        assert db.execute("SELECT count(*) FROM managed_block_leases").fetchone()[0] == 1


def test_probe_diagnostics_and_expired_acceptance(console, settings, lab):
    from pathlib import Path

    _, _, worker, state = lab
    state.update(suspended=True, now=state["now"] + 9)
    worker.store.managed.probe_broker()
    health = console.get("/health").json()["pfsense_enforcement"]
    assert health["live_available"] is False and health["reason"] == "broker_suspended"
    proof = Path(settings.pfsense_broker_acceptance_file)
    proof.write_text(json.dumps({**json.loads(proof.read_text()), "valid_until": 1}))
    assert console.get("/health").json()["pfsense_enforcement"]["reason"] == "broker_acceptance_expired"
