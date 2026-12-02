import json
import os
import ssl
import subprocess
import time
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from integrations.shuffle.agentsoc_bridge import notification_text, query_text
from src.api.main import create_app
from src.service import Service
from src.shuffle import deliver_pending
from src.thehive import sync_pending
from tests.test_assistant_control import telegram_settings
from tests.test_copilot import review_case, telegram, thread

PHP = os.getenv("AGENTSOC_TEST_PHP")
EXTENSIONS = os.getenv("AGENTSOC_TEST_PHP_EXTENSION_DIR")
FIXTURE = Path(__file__).parent / "fixtures" / "lease_broker_protocol.php"


@pytest.fixture
def live_settings(settings, tmp_path):
    proof = tmp_path / "accepted.json"
    origin = "https://10.8.0.5:8443"
    proof.write_text(
        json.dumps(
            {
                "origin": origin,
                "identity": "lab-firewall",
                "ruleset_sha256": "a" * 64,
                "exclusive_writer_verified": True,
                "staging_acceptance_verified": True,
                "valid_until": int(time.time()) + 3600,
            }
        ),
        encoding="utf-8",
    )

    def configure():
        settings.response_mode = "pfsense"
        settings.pfsense_live_enabled = True
        settings.pfsense_broker_url = origin
        settings.pfsense_broker_acceptance_file = str(proof)
        settings.llm_mode = "live"
        settings.llm_url = "https://model.invalid"
        settings.llm_key = "only-a-fixture"
        settings.llm_model = "test"
        settings.pfsense_broker_ca_file = "fixture-ca"
        settings.pfsense_broker_cert_file = "fixture-cert"
        settings.pfsense_broker_key_file = "fixture-key"
        telegram_settings(settings)
        return settings

    return configure


def attach_live_provenance(store, case, policy):
    # Use a recorded-model fixture, never invoke a provider for containment tests.
    verdict = {**case["verdict"], "mode": "live"}
    if policy == "standard":
        verdict.update(
            verdict="attack", confidence=0.99, grounded=1, evidence_ids=["n1"], block_ip="10.100.27.10"
        )
    with store.connect() as db:
        db.execute("UPDATE cases SET verdict=? WHERE id=?", (json.dumps(verdict), case["id"]))
        db.execute(
            "UPDATE runs SET mode='live',verdict=? WHERE id=?", (json.dumps(verdict), case["latest_run_id"])
        )


@pytest.mark.parametrize("gate", ["credentials", "mock_provenance", "stale_evidence", "ownership"])
def test_live_admission_gates_and_worker_fail_closed(console, settings, live_settings, monkeypatch, gate):
    case = review_case(console)
    repo = console.app.state.service.store
    if gate != "mock_provenance":
        attach_live_provenance(repo, case, "manual_analyst")
    live_settings()
    tls = ssl.create_default_context()
    monkeypatch.setattr(ssl, "create_default_context", lambda **kwargs: tls)
    monkeypatch.setattr(ssl.SSLContext, "load_cert_chain", lambda *args: None)
    now = time.time()
    seen = []

    def wire(request):
        data = json.loads(request.content)
        seen.append(data["operation"])
        if gate == "credentials":
            return httpx.Response(403, json={"reason": "forbidden"})
        if gate == "ownership" and data["id"] != "0" * 32:
            return httpx.Response(409, json={"reason": "externally_owned_membership"})
        return httpx.Response(
            200,
            json={
                "firewall_identity": "lab-firewall",
                "ruleset_sha256": "a" * 64,
                "table": "AGENTSOC_BLOCKLIST",
                "source": "10.100.27.10",
                "revision": 0,
                "runtime_member": False,
                "owned": False,
                "suspended": False,
                "traffic_verified": False,
                "lease": None,
            },
        )

    running = Service(
        settings,
        broker_worker=True,
        broker_http_transport=httpx.MockTransport(wire),
        managed_clock=lambda: now,
    )
    running.tick_managed()
    with TestClient(create_app(settings, worker=False)) as web:
        result = web.post("/api/v1/auth/login", json={"username": "admin", "password": settings.approve_key})
        web.headers["X-CSRF-Token"] = result.json()["csrf"]
        url = thread(web, incident_id=case["id"])
        prepared = web.post(
            url + "/actions",
            json={"policy": "manual_analyst", "justification": "Analyst verified lab network evidence"},
        )
        if gate in {"credentials", "mock_provenance"}:
            assert prepared.status_code == 409
            assert not web.get(url).json()["actions"]
        else:
            assert prepared.status_code == 200
            aid = prepared.json()["id"]
            assert web.post(url + "/actions/" + aid, json={"decision": "approve"}).status_code == 200
            if gate == "stale_evidence":
                with repo.connect() as db:
                    db.execute("UPDATE inbox SET provenance='legacy' WHERE id='n1'")
            # The simulated worker clock must follow the real API admission timestamp.
            now = max(now + 1, time.time())
            assert running.tick_managed()
            result = web.get(url).json()["actions"][0]
            assert result["status"] == ("reconciliation_required" if gate == "ownership" else "block_failed")
            assert result["blocked"] is False
    assert "create" not in seen and "revoke" not in seen


@pytest.mark.skipif(not PHP, reason="PHP/SQLite protocol fixture requires AGENTSOC_TEST_PHP")
@pytest.mark.parametrize("policy,channel", [("standard", "web"), ("manual_analyst", "telegram")])
def test_copilot_managed_worker_round_trip_with_real_php_protocol(
    console, settings, tmp_path, live_settings, monkeypatch, policy, channel
):
    case = review_case(console)
    attach_live_provenance(console.app.state.service.store, case, policy)
    live_settings()
    tls = ssl.create_default_context()
    monkeypatch.setattr(ssl, "create_default_context", lambda **kwargs: tls)
    monkeypatch.setattr(ssl.SSLContext, "load_cert_chain", lambda *args: None)

    now = time.time()
    suspended = False
    calls = []
    loss = policy == "manual_analyst"
    table = tmp_path / "fake-table"
    journal = tmp_path / "broker.sqlite"

    def wire(request):
        nonlocal loss
        submitted = json.loads(request.content)
        calls.append(submitted)
        cmd = [PHP]
        if EXTENSIONS:
            cmd += ["-n", "-d", "extension_dir=" + EXTENSIONS, "-d", "extension=pdo_sqlite"]
        result = subprocess.check_output(
            [*cmd, str(FIXTURE), str(journal), str(table), str(int(now)), str(int(suspended))],
            input=request.content,
            timeout=10,
        )
        status, data = json.loads(result)
        if submitted["operation"] == "create" and loss:
            assert status == 200 and table.exists()
            loss = False
            raise httpx.ReadTimeout("fixture lost acknowledgement", request=request)
        return httpx.Response(status, json=data)

    transport = httpx.MockTransport(wire)

    def worker():
        return Service(
            settings, broker_worker=True, broker_http_transport=transport, managed_clock=lambda: now
        )

    with TestClient(create_app(settings, worker=False)) as web:
        session = web.post("/api/v1/auth/login", json={"username": "admin", "password": settings.approve_key})
        web.headers["X-CSRF-Token"] = session.json()["csrf"]
        assert web.app.state.service.store.managed.transport is None
        url = thread(web, incident_id=case["id"])
        options = {"policy": policy, "ttl": 20, "justification": "Analyst verified lab network evidence"}
        assert web.post(url + "/actions", json=options).status_code == 409
        running = worker()
        assert running.tick_managed() is False
        original = web.post(url + "/actions", json=options)
        assert original.status_code == 200, original.text
        intent = original.json()
        aid = intent["id"]
        assert intent["mode"] == "pfsense" and intent["firewall_identity"] == "lab-firewall"
        assert not table.exists()
        if channel == "telegram":
            settings.telegram_live_response_enabled = True
            code = web.post(url + "/telegram-link").json()["code"]
            telegram(web, settings, "/link " + code, "link")
            telegram(web, settings, "/select " + aid, "select-live", expected_response_mode="pfsense")
            update = telegram(
                web,
                settings,
                "/callback",
                "approved",
                expected_response_mode="pfsense",
                callback_data="ac:a:" + aid + ":" + intent["preview_fingerprint"],
                callback_query_id="test-callback",
            ).json()
            queued = update["copilot_action"]
            assert "pfsense" in query_text(update)
        else:
            queued = web.post(url + "/actions/" + aid, json={"decision": "approve"}).json()
        assert queued["status"] == "pending_execution" and not queued["blocked"]
        assert web.post(url + "/actions/" + aid, json={"decision": "approve"}).json() == queued
        assert not table.exists()
        now = max(now, queued["lease"]["created_at"]) + 1
        assert running.tick_managed() and table.exists()
        if channel == "telegram":
            assert web.get(url).json()["actions"][0]["status"] == "action_unknown"
            now += 3
            running = worker()
            assert running.tick_managed()
        assert sum(op["operation"] == "create" for op in calls) == 1
        entry = web.get(url).json()["actions"][0]
        assert (
            entry["status"] == "runtime_block_verified" and entry["verification_status"] == "runtime_verified"
        )
        assert not entry["blocked"] and entry["traffic_verified"] is False
        settings.thehive_url = "https://thehive.invalid"
        settings.thehive_key = "fixture-thehive"
        mirrors = []

        def hive(request):
            if request.url.path.endswith("/query"):
                return httpx.Response(200, json=[{"_id": "~existing"}])
            assert request.method == "PATCH" and request.url.path.endswith("/~existing")
            mirrors.append(request.content)
            return httpx.Response(204)

        sync_pending(running.store, settings, transport=httpx.MockTransport(hive))
        assert b"runtime_block_verified" in mirrors[-1] and b"traffic_verified" in mirrors[-1]
        assert json.loads(mirrors[-1])["description"].count(case["id"]) >= 1

        suspended = True
        settings.response_mode = "dry-run"
        settings.pfsense_live_enabled = False
        now += 25
        running = worker()
        assert running.tick_managed()
        assert not table.exists()
        final = web.get(url).json()["actions"][0]
        assert final["status"] == "runtime_unblock_verified" and final["mode"] == "pfsense"
        sync_pending(running.store, settings, transport=httpx.MockTransport(hive))
        assert b"runtime_unblock_verified" in mirrors[-1]
        settings.shuffle_hook = "https://shuffle.invalid"
        events = []

        def shuffle(request):
            event = json.loads(request.content)
            events.append(event)
            notification_text(event)
            return httpx.Response(200, json={"success": True})

        for _ in range(6):
            deliver_pending(running.store, settings, transport=httpx.MockTransport(shuffle))
        live = [event for event in events if event.get("mode") == "pfsense"]
        assert sorted(event["event"] for event in live) == [
            "response.completed",
            "response.expired",
            "response.queued",
            "response.unblock.completed",
        ]
        assert all(not event["blocked"] and not event["traffic_verified"] for event in live)
        assert len({event["event_id"] for event in live}) == len(live)
        assert running.store.get(case["id"])["verdict"]["verdict"] == (
            "review" if policy == "manual_analyst" else "attack"
        )
