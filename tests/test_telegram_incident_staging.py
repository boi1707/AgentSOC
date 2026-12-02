"""Staging Telegram journey over signed ingress, SQLite and a fake firewall broker."""

import json
import time

import pytest

from integrations.telegram_poller import poller
from src import assistant, auth, copilot
from tests.test_copilot import telegram, thread
from tests.test_live_copilot_broker import attach_live_provenance
from tests.test_live_copilot_broker import live_settings as live_settings
from tests.test_response_workspace import LIVE, incident_responses, prepare
from tests.test_telegram_poller import CONFIG, callback, message
from tests.test_unified_live_ux import lab as lab


@pytest.fixture
def bot(console, settings, lab, monkeypatch):
    """Exercise the real poller and signing code with fixture updates and no Telegram credentials."""
    config = {**CONFIG, "language": "en", "live_response_enabled": True}
    results = []
    monkeypatch.setattr(assistant, "interpret", lambda *a, **kw: pytest.fail("Workflow consulted a model"))
    monkeypatch.setattr(
        copilot,
        "converse",
        lambda question, *a: copilot.clarification(question.language, kind="conversation"),
    )

    def read(request, *, timeout):
        if isinstance(request, str):
            assert request == config["agent_url"] + "/health"
            return console.get("/health").json()
        response = console.post(
            "/api/v1/integrations/telegram", content=request.data, headers=dict(request.header_items())
        )
        assert response.status_code == 200, response.text
        results.append(response.json())
        return results[-1]

    monkeypatch.setattr(poller, "read_json", read)
    sequence = 100

    def deliver(text=None, *, data=None, reply=None, uid=123):
        nonlocal sequence
        sequence += 1
        update = callback(data, sequence) if data else message(text, sequence, uid=uid, chat_id=uid)
        if data:
            update["callback_query"]["from"]["id"] = uid
            update["callback_query"]["message"]["chat"]["id"] = uid
        if reply:
            update["message"]["reply_to_message"] = {"from": {"id": 999, "is_bot": True}, "text": reply}
        operations = poller.process(config, update)
        return [body for operation, body in operations if operation == "sendMessage"], results[-1]

    return deliver


def controls(view):
    return {
        control["text"]: control["callback_data"]
        for row in view.get("reply_markup", {}).get("inline_keyboard", [])
        for control in row
    }


def assert_no_actions(worker):
    with worker.store.connect() as db:
        assert db.execute("SELECT count(*) FROM actions").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM managed_block_leases").fetchone()[0] == 0


def test_staging_analyze_web_intent_approve_refresh_and_auto_remove(console, lab, bot):
    case, url, worker, state = lab
    iid = prepare(console, url)["id"]
    (reply,), result = bot("/analyze " + case["id"])
    assert result["copilot_action"]["id"] == iid
    work = result["incident_workflow"]
    assert work["run_id"] == case["latest_run_id"]
    assert work["source_ips"] == ["10.100.27.10"]
    assert work["destination_ips"] == ["172.22.50.10"]
    assert work["verdict"] == "review" and work["confidence"] is not None
    assert work["policies"]["manual_analyst"]["eligible"]
    assert not work["policies"]["standard"]["eligible"]
    for detail in (
        "Response Intent ID",
        iid,
        "Firewall identity",
        "TTL",
        "Approval deadline",
        "Wazuh rules 100010",
        "Target IP 10.100.27.10",
        "172.22.50.10",
        "Current evidence n1",
    ):
        assert detail in reply["text"]
    buttons = controls(reply)
    assert {
        "Analyze",
        "View evidence",
        "Approve",
        "Reject",
        "Refresh status",
        "View response lifecycle",
    } <= buttons.keys()
    assert all(len(data.encode()) <= 64 for data in buttons.values())
    (evidence,), _ = bot(data=buttons["View evidence"])
    assert "n1 · Wazuh rule 100010" in evidence["text"]
    assert_no_actions(worker)

    (receipt,), result = bot(data=buttons["Approve"])
    action = result["copilot_action"]
    lease_id = action["lease"]["id"]
    assert lease_id != iid and action["approval_channel"] == "telegram"
    assert action["status"] == "pending_execution"
    assert lease_id in receipt["text"] and str(action["action_id"]) in receipt["text"]
    refreshed, _ = bot(data=buttons["Approve"])
    assert lease_id in refreshed[0]["text"]
    assert console.post(url + "/actions/" + iid, json={"decision": "approve"}).json() == action
    (web_record,) = incident_responses(console, case["id"])
    assert web_record["intent_id"] == iid and web_record["lease_id"] == lease_id
    results = console.get("/api/v1/responses", params={"q": lease_id, "channel": "telegram"}).json()
    assert results["total"] == 1 and results["items"][0]["action_id"] == action["action_id"]

    state["now"] = max(state["now"], action["lease"]["created_at"]) + 1
    assert worker.tick_managed()
    (status,), status_result = bot(data=controls(receipt)["Refresh status"])
    assert status_result["incident_workflow"]["responses"][0]["status"] == "runtime_block_verified"
    assert "IP added to the pfSense runtime table" in status["text"]
    expires = status_result["incident_workflow"]["responses"][0]["lease"]["expires_at"]
    state["now"] = expires + 1
    assert worker.tick_managed()
    (lifecycle,), result = bot(data=controls(receipt)["View response lifecycle"])
    item = result["incident_workflow"]["responses"][0]
    assert item["lease"]["id"] == lease_id and item["lease"]["removal_verified_at"]
    assert "Removal verified" in lifecycle["text"] and lease_id in lifecycle["text"]
    assert state["calls"].count("create") == 1


@pytest.mark.parametrize("policy", ["standard", "manual_analyst"])
def test_staging_telegram_only_policy_and_manual_reply(console, lab, bot, policy):
    case, _, worker, _ = lab
    if policy == "standard":
        attach_live_provenance(worker.store, case, policy)
    bot("/new")
    (analysis,), result = bot("Phân tích sự cố mới nhất.")
    assert result["incident_workflow"]["incident_id"] == case["id"]
    assert "Prepare response" in controls(analysis)
    # A contextual message also opens the same policy menu.
    (menu,), _ = bot("Prepare temporary containment" if policy == "standard" else "Chuẩn bị phản ứng")
    buttons = controls(menu)
    assert_no_actions(worker)
    if policy == "standard":
        assert "Manual analyst policy" not in buttons
        (preview,), result = bot(data=buttons["Standard approval"])
    else:
        assert "Standard approval" not in buttons
        (prompt,), asked = bot(data=buttons["Manual analyst policy"])
        assert prompt["reply_markup"]["force_reply"] is True
        assert asked["manual_prompt"] in prompt["text"]
        assert_no_actions(worker)
        # A separate standalone message never supplies the requested justification.
        bot("This message was not sent as a reply.")
        with worker.store.connect() as db:
            assert db.execute("SELECT count(*) FROM assistant_action_intents").fetchone()[0] == 0
        (invalid,), _ = bot("short", reply=prompt["text"])
        assert "8–1,000 characters" in invalid["text"]
        (preview,), result = bot(
            "Correlated lab evidence supports temporary containment.", reply=prompt["text"]
        )
        assert "Correlated lab evidence supports temporary containment" in preview["text"]
    assert result["copilot_action"]["approval_policy"] == policy
    assert {"Approve", "Reject"} <= controls(preview).keys()
    assert_no_actions(worker)
    (receipt,), result = bot(data=controls(preview)["Approve"])
    assert result["copilot_action"]["status"] == "pending_execution"
    assert result["copilot_action"]["lease"]["id"] in receipt["text"]
    (record,) = incident_responses(console, case["id"])
    assert record["intent_id"] == result["copilot_action"]["id"]
    assert record["approval_channel"] == "telegram"


def test_staging_multiple_linked_intents_require_explicit_selection(console, settings, lab, bot):
    case, first, worker, _ = lab
    one = prepare(console, first)["id"]
    second = thread(console, incident_id=case["id"], title="Second linked investigation")
    two = prepare(console, second)["id"]
    third = thread(console, incident_id=case["id"], title="Unlinked private investigation")
    hidden = prepare(console, third)["id"]
    code = console.post(second + "/telegram-link").json()["code"]
    bot("/link " + code)
    (menu,), result = bot("Review this incident")
    assert set(choice["id"] for choice in result["incident_workflow"]["choices"]) == {one, two}
    assert "Approve" not in controls(menu) and "Reject" not in controls(menu)
    assert hidden not in json.dumps(result)
    assert_no_actions(worker)
    selected = next(choice for choice in result["incident_workflow"]["choices"] if choice["id"] == one)
    _, denied = bot(data=selected["callback"][:-1] + ("0" if selected["callback"][-1] != "0" else "1"))
    assert denied["error"]["code"] == 409
    (preview,), result = bot(data=selected["callback"])
    assert result["copilot_action"]["id"] == one
    assert not telegram(console, settings, "/prepared", "advanced-prepared", **LIVE).json().get("error")
    assert_no_actions(worker)
    _, result = bot(data=controls(preview)["Reject"])
    assert result["copilot_action"]["status"] == "rejected"


@pytest.mark.parametrize("condition", ["expired", "stale", "ambiguous", "missing", "disabled"])
def test_staging_changed_evidence_or_capability_suppresses_approval(console, settings, lab, bot, condition):
    case, url, worker, _ = lab
    iid = prepare(console, url)["id"]
    (initial,), _ = bot("/analyze " + case["id"])
    approve = controls(initial)["Approve"]
    with worker.store.connect() as db:
        if condition == "expired":
            db.execute("UPDATE assistant_action_intents SET expires=? WHERE id=?", (time.time() - 2, iid))
        elif condition == "stale":
            db.execute("UPDATE cases SET latest_run_id=NULL WHERE id=?", (case["id"],))
        elif condition in {"ambiguous", "missing"}:
            rid = case["latest_run_id"]
            snapshot = json.loads(db.execute("SELECT evidence FROM runs WHERE id=?", (rid,)).fetchone()[0])
            if condition == "ambiguous":
                snapshot["alerts"].append({**snapshot["alerts"][0], "src_ip": "10.100.27.11"})
            else:
                snapshot["alerts"] = []
            db.execute("UPDATE runs SET evidence=? WHERE id=?", (json.dumps(snapshot), rid))
        else:
            settings.telegram_live_response_enabled = False
    (now,), result = bot("/analyze " + case["id"])
    assert "Approve" not in controls(now) and "Reject" not in controls(now)
    assert "copilot_action" not in result
    if condition in {"ambiguous", "missing"}:
        assert "Prepare response" not in controls(now)
        assert not result["incident_workflow"]["policies"]["manual_analyst"]["eligible"]
    _, result = bot(data=approve)
    assert "error" in result
    assert_no_actions(worker)


def test_staging_manual_reply_is_bound_to_the_prompt_and_conversation(lab, bot):
    case, _, worker, _ = lab
    bot("/analyze " + case["id"])
    (menu,), _ = bot("Prepare a response for this incident")
    (prompt,), _ = bot(data=controls(menu)["Manual analyst policy"])
    bot("/new")
    bot("/analyze " + case["id"])
    (_,), result = bot("Analyst observed current lab network traffic.", reply=prompt["text"])
    assert result["error"]["code"] == 409
    with worker.store.connect() as db:
        assert db.execute("SELECT count(*) FROM assistant_action_intents").fetchone()[0] == 0
    assert_no_actions(worker)


def test_staging_foreign_operator_cannot_discover_or_reuse_controls(console, settings, lab, bot):
    case, url, worker, _ = lab
    iid = prepare(console, url)["id"]
    (preview,), _ = bot("/analyze " + case["id"])
    settings.telegram_users["456"] = "other"
    with worker.store.connect() as db:
        db.execute(
            "INSERT INTO users(username,password_hash,role,created) VALUES(?,?,'approver',?)",
            ("other", auth.password_hash("disposable-staging-other-user"), time.time()),
        )
    (other,), result = bot("/analyze " + case["id"], uid=456)
    assert iid not in json.dumps(result)
    assert "Approve" not in controls(other)
    _, result = bot(data=controls(preview)["Approve"], uid=456)
    assert result["error"]["code"] == 404
    _, result = bot(data=controls(preview)["View evidence"], uid=456)
    assert result["error"]["code"] == 409
    assert_no_actions(worker)


def test_staging_reprepare_after_expiry_preserves_the_old_intent(console, lab, bot):
    case, url, worker, _ = lab
    old = prepare(console, url)
    with worker.store.connect() as db:
        db.execute("UPDATE assistant_action_intents SET expires=? WHERE id=?", (time.time() - 1, old["id"]))
    (analysis,), _ = bot("/analyze " + case["id"])
    assert "Approve" not in controls(analysis)
    (menu,), _ = bot(data=controls(analysis)["Prepare response"])
    (prompt,), _ = bot(data=controls(menu)["Manual analyst policy"])
    _, result = bot("New analyst justification after reviewing the lab evidence.", reply=prompt["text"])
    replacement = result["copilot_action"]
    assert replacement["id"] != old["id"] and replacement["thread_id"] != old["thread_id"]
    by_id = {row["intent_id"]: row for row in incident_responses(console, case["id"])}
    assert by_id[old["id"]]["status"] == "expired"
    assert by_id[replacement["id"]]["status"] == "prepared"
    assert_no_actions(worker)
