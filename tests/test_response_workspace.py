"""Owner-scoped discovery and lifecycle projections on disposable SQLite fixtures."""

import time
from contextlib import closing
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from integrations.shuffle.agentsoc_bridge import query_reply
from src import auth
from tests.test_copilot import telegram, thread
from tests.test_live_copilot_broker import live_settings as live_settings
from tests.test_unified_live_ux import lab as lab

LIVE = {"expected_response_mode": "pfsense"}


def prepare(console, url):
    result = console.post(
        url + "/actions",
        json={"policy": "manual_analyst", "justification": "Required lab analyst evidence review"},
    )
    assert result.status_code == 200, result.text
    return result.json()


def incident_responses(console, incident_id):
    result = console.get(f"/api/v1/incidents/{incident_id}/responses")
    assert result.status_code == 200, result.text
    return result.json()["items"]


def test_linked_selection_and_telegram_approval_project_one_real_lease(console, settings, lab):
    case, url, worker, state = lab
    iid = prepare(console, url)["id"]
    (prepared,) = incident_responses(console, case["id"])
    assert prepared["intent_id"] == iid
    assert prepared["phase"] == "prepared" and prepared["current"]
    assert prepared["action_id"] is None and prepared["lease_id"] is None
    assert "lease" not in prepared
    listing = telegram(console, settings, "/prepared", "listing", **LIVE).json()
    message = query_reply(listing)
    for expected in (case["id"], "10.100.27.10", "manual_analyst", "Approval deadline", "/select " + iid):
        assert expected in message["text"]
    selection_button = message["reply_markup"]["inline_keyboard"][0][0]["callback_data"]
    assert selection_button == "sel:" + iid
    assert "error" in telegram(console, settings, f"/confirm {iid} approve", "no-preview", **LIVE).json()
    selected = telegram(
        console,
        settings,
        "/callback",
        "selected",
        callback_query_id="select",
        callback_data=selection_button,
        **LIVE,
    ).json()
    assert selected["copilot_action"]["id"] == iid
    assert selected["copilot_action"]["status"] == "prepared"
    assert state["calls"] == ["observe"]
    with worker.store.connect() as db:
        assert db.execute("SELECT count(*) FROM actions").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM managed_block_leases").fetchone()[0] == 0

    approved = telegram(console, settings, f"/confirm {iid} approve", "approve", **LIVE).json()[
        "copilot_action"
    ]
    assert approved["approval_channel"] == "telegram" and approved["approved_by"] == "admin"
    lease_id = approved["lease"]["id"]
    assert lease_id != iid
    assert (
        telegram(console, settings, f"/confirm {iid} approve", "duplicate", **LIVE).json()["copilot_action"]
        == approved
    )
    assert console.post(url + "/actions/" + iid, json={"decision": "approve"}).json() == approved
    for value, identifier in ((case["id"], "Incident ID"), (lease_id, "Lease ID")):
        error = telegram(console, settings, f"/select {value}", "select-" + identifier, **LIVE).json()[
            "error"
        ]
        assert error["code"] == 422 and identifier in error["message"]
    assert not telegram(console, settings, "/prepared", "empty", **LIVE).json()["prepared_intents"]
    (queued,) = incident_responses(console, case["id"])
    assert queued["phase"] == "queued" and queued["lease"]["id"] == lease_id
    state["now"] = max(state["now"], queued["lease"]["created_at"]) + 1
    assert worker.tick_managed()
    (active,) = incident_responses(console, case["id"])
    assert active["lease"]["id"] == lease_id
    assert active["phase"] == "active" and active["lease"]["runtime_verified_at"]
    assert active["lease"]["expires_at"] > active["lease"]["activated_at"]
    state["now"] = active["lease"]["expires_at"] + 1
    assert worker.tick_managed()
    (removed,) = incident_responses(console, case["id"])
    assert removed["phase"] == "removed" and removed["lease"]["removal_verified_at"]
    assert removed["traffic_verified"] is False
    assert state["calls"].count("create") == 1


@pytest.mark.parametrize("scenario", ["expired", "stale", "wrong-thread", "other-owner", "viewer"])
def test_select_errors_do_not_disclose_other_conversations(console, settings, lab, scenario):
    case, url, worker, _ = lab
    iid = prepare(console, url)["id"]
    sender = "123"
    with worker.store.connect() as db:
        if scenario == "expired":
            db.execute("UPDATE assistant_action_intents SET expires=? WHERE id=?", (time.time() - 1, iid))
        elif scenario == "stale":
            db.execute("UPDATE cases SET latest_run_id=NULL WHERE id=?", (case["id"],))
        elif scenario in {"other-owner", "viewer"}:
            role = "viewer" if scenario == "viewer" else "approver"
            db.execute(
                "INSERT INTO users(username,password_hash,role,created) VALUES(?,?,?,?)",
                ("second", auth.password_hash("fixture-second-password"), role, time.time()),
            )
            settings.telegram_users["456"] = "second"
            sender = "456"
    if scenario in {"other-owner", "viewer"}:
        telegram(console, settings, "/new", "second-thread", sender=sender, **LIVE)
    elif scenario == "wrong-thread":
        other = thread(console, incident_id=case["id"]).rsplit("/", 1)[1]
        telegram(console, settings, f"/use {other}", "other-thread", **LIVE)
    denied = telegram(console, settings, f"/select {iid}", "denied", sender=sender, **LIVE).json()
    assert "copilot_action" not in denied
    assert denied["error"]["code"] == {"other-owner": 404, "viewer": 403}.get(scenario, 409)
    assert {
        "expired": "expired",
        "stale": "stale",
        "wrong-thread": "another conversation",
        "other-owner": "unavailable or access denied",
        "viewer": "required",
    }[scenario] in denied["error"]["message"]
    if scenario == "other-owner":
        unknown = telegram(
            console, settings, f"/select {uuid4().hex}", "unknown", sender=sender, **LIVE
        ).json()
        assert denied["error"] == unknown["error"]
    if scenario in {"stale", "expired"}:
        records = incident_responses(console, case["id"])
        record = next(item for item in records if item["intent_id"] == iid)
        assert record["status"] == scenario
        assert record["current"] == (scenario == "expired")
    with worker.store.connect() as db:
        assert db.execute("SELECT count(*) FROM actions").fetchone()[0] == 0
        assert db.execute("SELECT count(*) FROM telegram_response_previews").fetchone()[0] == 0


def test_authenticated_search_filters_before_pagination_and_hides_private_actions(console, settings, lab):
    case, url, worker, _ = lab
    intent = prepare(console, url)
    iid = intent["id"]
    assert "copilot_action" in telegram(console, settings, f"/select {iid}", "select", **LIVE).json()
    approved = telegram(console, settings, f"/confirm {iid} approve", "approve", **LIVE).json()[
        "copilot_action"
    ]
    with worker.store.connect() as db:
        db.execute(
            "INSERT INTO users(username,password_hash,role,created) VALUES(?,?,'approver',?)",
            ("second", auth.password_hash("fixture-second-password"), time.time()),
        )
        db.executemany(
            "INSERT INTO actions(ts,case_id,action,ip,mode,result) VALUES(?,?,'approve','192.0.2.50','dry-run','dry_run')",
            [(time.time() + n, case["id"]) for n in range(1, 31)],
        )
    path = "/api/v1/responses"
    first = console.get(path).json()
    assert first["total"] == 31 and len(first["items"]) == 25
    assert all(row["intent_id"] is None for row in first["items"])
    filters = {
        "status": "queued",
        "channel": "telegram",
        "policy": "manual_analyst",
        "mode": "live",
        "since": int(intent["created"]) - 1,
        "until": int(intent["created"]) + 5,
        "limit": 1,
    }
    searches = (
        case["id"],
        intent["run_id"],
        iid,
        str(approved["action_id"]),
        approved["lease"]["id"],
        "10.100.27.10",
        "172.22.50.10",
        "100010",
    )
    for term in searches:
        response = console.get(path, params={**filters, "q": term.upper()})
        assert response.status_code == 200, response.text
        data = response.json()
        assert data["total"] == 1 and data["items"][0]["intent_id"] == iid
    for changed in (
        {"status": "prepared"},
        {"channel": "web"},
        {"policy": "standard"},
        {"mode": "dry-run"},
        {"since": int(intent["created"]) + 1},
    ):
        assert console.get(path, params={**filters, **changed}).json()["total"] == 0

    with closing(TestClient(console.app)) as other:
        assert other.get(path).status_code == 401
        login = other.post(
            "/api/v1/auth/login", json={"username": "second", "password": "fixture-second-password"}
        )
        assert login.status_code == 200
        assert other.get(path, params={"q": iid}).json()["total"] == 0
        assert other.get(path, params={"q": approved["lease"]["id"]}).json()["total"] == 0
        assert all(item["intent_id"] is None for item in incident_responses(other, case["id"]))
        detail = other.get(f"/api/v1/incidents/{case['id']}").json()
        assert approved["action_id"] not in {row["id"] for row in detail["actions"]}
