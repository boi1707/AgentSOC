"""Offline coverage of the external poller and the real signed backend ingress."""

import json
from urllib.error import URLError

import pytest

from integrations.shuffle.agentsoc_bridge import callback_request
from integrations.telegram_poller import poller
from tests.test_assistant_control import telegram_settings
from tests.test_copilot import review_case, thread
from tests.test_upgrade import incident

CONFIG = {
    "agent_url": "http://10.8.0.1:8000",
    "users": {"123": "admin", "456": "other"},
    "callback_secret": "s" * 40,
    "language": "vi",
}
DRY_RUN = {"response_mode": "dry-run", "pfsense_enforcement": {"live_available": False}}
INTENT = "a" * 32


def message(text, update_id=1, *, uid=123, chat_id=123, chat_type="private"):
    return {
        "update_id": update_id,
        "message": {
            "text": text,
            "chat": {"id": chat_id, "type": chat_type},
            "from": {"id": uid},
        },
    }


def callback(data, update_id=2):
    return {
        "update_id": update_id,
        "callback_query": {
            "id": "fixture-callback",
            "data": data,
            "from": {"id": 123},
            "message": {"chat": {"id": 123, "type": "private"}, "from": {"id": 999, "is_bot": True}},
        },
    }


@pytest.fixture
def signed_transport(console, settings, monkeypatch):
    telegram_settings(settings)
    sent = []

    def read(request, *, timeout):
        if isinstance(request, str):
            assert request == CONFIG["agent_url"] + "/health"
            return DRY_RUN
        request_json = json.loads(request.data)
        sent.append(request_json)
        response = console.post(
            "/api/v1/integrations/telegram", content=request.data, headers=dict(request.header_items())
        )
        assert response.status_code == 200, response.text
        return response.json()

    monkeypatch.setattr(poller, "read_json", read)
    return sent


@pytest.mark.parametrize(
    "command",
    [
        "/history",
        "/new",
        "/link code",
        "/use thread",
        "/clear",
        "/analyze case",
        "/evidence case",
        "/prepare reason",
        "/proposals",
        "/select intent",
        "/confirm intent approve",
        "/dangerous",
        "/ask what happened?",
        "Mã thử nghiệm là AUDIT-MEMORY.",
    ],
)
def test_command_passthrough_preserves_backend_authority_and_exact_text(command, monkeypatch):
    sent = []
    monkeypatch.setattr(poller, "dry_run_available", lambda cfg: True)

    def agent(cfg, update, *, require_dry_run):
        sent.append((update["message"]["text"], require_dry_run))
        return {
            "chat_id": "123",
            "update_id": "1",
            "callback_query_id": None,
            "copilot_text": "fixture reply",
        }

    monkeypatch.setattr(poller, "agent", agent)
    assert poller.process(CONFIG, message(command)) == [
        ("sendMessage", {"chat_id": "123", "text": "fixture reply"}),
    ]
    assert sent == [(command, command.split()[0] in poller.RESPONSE_COMMANDS)]


def test_groups_and_unknown_senders_never_reach_backend(monkeypatch):
    monkeypatch.setattr(poller, "agent", lambda *a, **kw: pytest.fail("Unauthorized update reached backend"))
    assert poller.process(CONFIG, message("/history", chat_id=-100, chat_type="group")) == []
    assert poller.process(CONFIG, message("/history", uid=999, chat_id=999)) == []
    assert poller.process(CONFIG, callback("unknown", 3))[0][0] == "answerCallbackQuery"


@pytest.mark.parametrize("data", ["as:a:", "as:i:", "ac:a:", "ac:i:"])
def test_both_callback_families_use_guard_and_original_sender(data, monkeypatch):
    monkeypatch.setattr(poller, "dry_run_available", lambda cfg: True)
    captured = []

    def agent(cfg, update, *, require_dry_run):
        assert require_dry_run is True
        captured.append(
            json.loads(callback_request(update, cfg["callback_secret"], dry_run_required=True)["body"])
        )
        return {
            "chat_id": "123",
            "update_id": "2",
            "callback_query_id": "fixture-callback",
            "error": {"code": 404, "message": "Intent unavailable"},
        }

    monkeypatch.setattr(poller, "agent", agent)
    operations = poller.process(CONFIG, callback(data + INTENT))
    assert [method for method, _ in operations] == ["answerCallbackQuery", "sendMessage"]
    assert operations[-1][1]["text"] == "Intent unavailable"
    assert captured[0]["user_id"] == "123" and captured[0]["callback_data"] == data + INTENT
    assert captured[0]["dry_run_required"] is True


def test_backend_guard_closes_mode_change_after_health_probe(console, settings, signed_transport):
    settings.response_mode = "pfsense"  # Mock health keeps reporting dry-run to model a rollout race.
    for update in (
        message("/confirm " + INTENT + " approve"),
        callback("ac:a:" + INTENT),
        message("/approve case " + INTENT, 3),
    ):
        operations = poller.process(CONFIG, update)
        assert "require dry-run" in operations[-1][1]["text"]
    assert all(body["dry_run_required"] is True for body in signed_transport)
    with console.app.state.service.store.connect() as db:
        assert not db.execute("SELECT 1 FROM actions").fetchall()


def test_hmac_authenticates_the_dry_run_marker(console, signed_transport):
    request = callback_request(callback("ac:a:" + INTENT), CONFIG["callback_secret"], dry_run_required=True)
    modified = request["body"].replace('"dry_run_required":true', '"dry_run_required":false')
    assert modified != request["body"]
    response = console.post("/api/v1/integrations/telegram", content=modified, headers=request["headers"])
    assert response.status_code == 401 and not signed_transport


@pytest.mark.parametrize(
    "health",
    [
        {"response_mode": "pfsense", "pfsense_enforcement": {"live_available": True}},
        {"response_mode": "dry-run"},
        {"response_mode": "dry-run", "pfsense_enforcement": {"live_available": "false"}},
    ],
)
def test_poller_does_not_forward_unsafe_or_unknown_health(health, monkeypatch):
    monkeypatch.setattr(poller, "read_json", lambda *a, **kw: health)
    monkeypatch.setattr(poller, "agent", lambda *a, **kw: pytest.fail("Response action reached backend"))
    assert "require AgentSOC dry-run" in poller.process(CONFIG, callback("ac:a:" + INTENT))[0][1]["text"]


def test_web_link_and_shared_history_with_real_copilot_api(console, settings, signed_transport):
    case = review_case(console)
    url = thread(console, incident_id=case["id"], title="Shared Web and Telegram thread")
    code = console.post(url + "/telegram-link").json()["code"]
    linked = poller.process(CONFIG, message("/link " + code))
    assert url.rsplit("/", 1)[1] in linked[-1][1]["text"]
    request = "Explain this incident from Telegram."
    poller.process(CONFIG, message(request, 2))
    assert console.get(url).json()["messages"][0]["question"] == request
    history = poller.process(CONFIG, message("/history", 3))
    assert "Shared Web and Telegram thread" in history[-1][1]["text"]
    assert all("dry_run_required" not in body for body in signed_transport)


def test_copilot_prepare_select_confirmation_and_duplicate_callback(console, settings, signed_transport):
    case = review_case(console)
    url = thread(console, incident_id=case["id"])
    code = console.post(url + "/telegram-link").json()["code"]
    poller.process(CONFIG, message("/link " + code))
    preview = poller.process(CONFIG, message("/prepare Reviewed original lab network traffic.", 4))[-1][1]
    buttons = preview["reply_markup"]["inline_keyboard"][0]
    approve, reject = [button["callback_data"] for button in buttons]
    assert approve.startswith("ac:a:") and reject == approve.replace("ac:a:", "ac:i:")
    intent_id = approve.split(":")[-1]
    poller.process(CONFIG, message("/select " + intent_id, 5))
    selected = poller.process(CONFIG, message("Approve", 6))[-1][1]
    assert selected["reply_markup"]["inline_keyboard"][0] == [buttons[0]]
    with console.app.state.service.store.connect() as db:
        assert not db.execute("SELECT 1 FROM actions").fetchall()
    sent = poller.process(CONFIG, callback(approve, 7))
    assert poller.process(CONFIG, callback(approve, 7)) == sent
    assert [method for method, _ in sent] == ["answerCallbackQuery", "sendMessage"]
    assert "dry_run" in sent[-1][1]["text"]
    controls = [
        button["callback_data"] for row in sent[-1][1]["reply_markup"]["inline_keyboard"] for button in row
    ]
    assert all(data.startswith("tw:") for data in controls)
    with console.app.state.service.store.connect() as db:
        assert db.execute("SELECT count(*) FROM actions").fetchone()[0] == 1


def test_legacy_button_remains_a_dry_run_and_replies_with_receipt(console, signed_transport):
    case = incident(console)
    operations = poller.process(CONFIG, callback("as:a:" + case["latest_run_id"]))
    assert [method for method, _ in operations] == ["answerCallbackQuery", "sendMessage"]
    assert "Decision request recorded" in operations[-1][1]["text"]
    assert signed_transport[0]["dry_run_required"] is True
    with console.app.state.service.store.connect() as db:
        assert db.execute("SELECT result,mode FROM actions").fetchone()[:] == ("dry_run", "dry-run")


def test_plain_conversation_and_autonomous_status_have_no_controls():
    exact = {"chat_id": "123", "update_id": "1", "callback_query_id": None}
    result = {
        **exact,
        "response_kind": "conversation",
        "summary": "SOC-MEMORY-2911-X7",
        "notice": "",
        "analysis": [],
        "facts": [],
    }
    assert poller.response_operations("123", 1, None, result, "", False) == [
        ("sendMessage", {"chat_id": "123", "text": "SOC-MEMORY-2911-X7"})
    ]
    case = {
        "incident_id": "case",
        "status": "runtime_block_verified",
        "priority": "high",
        "proposal": {
            "id": INTENT,
            "run_id": INTENT,
            "source_ip": "192.0.2.1",
            "eligible": True,
            "mode": "dry-run",
            "automation": {"handled": True, "status": "runtime_block_verified", "reason": "matched_policy"},
        },
    }
    send = poller.response_operations("123", 1, None, {**result, "facts": [case]}, "/pending", False)
    assert len(send) == 1 and "reply_markup" not in send[0][1]
    with pytest.raises(ValueError, match="identity"):
        poller.response_operations("123", 1, None, {**result, "chat_id": "456"}, "", False)


def test_poll_offset_prevents_retry_after_ambiguous_telegram_reply(tmp_path, monkeypatch):
    path = tmp_path / "next_offset"
    calls, processed = [], []
    batch = [message("/history", 5), message("/history", 5)]

    def telegram(cfg, method, payload, **kwargs):
        calls.append(method)
        if method == "getUpdates":
            return batch
        assert poller.read_offset(path) == 6
        raise URLError("Ambiguous Telegram send")

    def process(cfg, update):
        processed.append(update["update_id"])
        return [("sendMessage", {"chat_id": "123", "text": "receipt"})]

    monkeypatch.setattr(poller, "telegram", telegram)
    monkeypatch.setattr(poller, "process", process)
    assert poller.poll_once(CONFIG, poller.read_offset(path), path) == 6
    assert poller.poll_once(CONFIG, poller.read_offset(path), path) == 6
    assert processed == [5] and calls.count("sendMessage") == 1


def test_poll_transport_failure_does_not_consume_update(tmp_path, monkeypatch):
    path = tmp_path / "next_offset"
    poller.save_offset(path, 5)
    monkeypatch.setattr(poller, "telegram", lambda *a, **kw: [message("/history", 5)])

    def unavailable(*_):
        raise URLError("Backend temporarily unavailable")

    monkeypatch.setattr(poller, "process", unavailable)
    with pytest.raises(URLError):
        poller.poll_once(CONFIG, 5, path)
    assert poller.read_offset(path) == 5
