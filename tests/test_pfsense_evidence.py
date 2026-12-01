import json
import ssl
import time
from datetime import UTC, datetime

import httpx
import pytest
from fastapi.testclient import TestClient

from src.adapters.wazuh import normalize
from src.api.main import create_app
from src.incident import Grouper
from src.service import Service
from src.storage import Store
from tests.conftest import snort, windows
from tests.test_copilot import thread
from tests.test_live_copilot_broker import live_settings  # noqa: F401

SOURCE = "10.100.27.10"
DESTINATION = "172.22.50.10"
MANAGER = "wazuh-fixture-manager"
MANAGEMENT_IP = "192.0.2.10"
TRACKER = "1000000123"
MANUAL = {"policy": "manual_analyst", "justification": "Analyst verified the received lab evidence"}


def pf_alert(aid="pf-1", rule="87702", **data):
    group, level = {"87701": ("firewall_block", 5), "87702": ("multiple_blocks", 10)}[rule]
    return {
        "id": aid,
        "timestamp": datetime.now(UTC).isoformat(),
        "decoder": {"name": "pf"},
        "manager": {"name": MANAGER},
        "agent": {"name": MANAGER, "id": "000", "ip": MANAGEMENT_IP},
        "rule": {"id": rule, "level": level, "groups": ["pfsense", group], "description": "Firewall blocks"},
        "data": {
            "srcip": SOURCE,
            "dstip": DESTINATION,
            "protocol": "tcp",
            "srcport": "53001",
            "dstport": "22",
            "action": "block",
            "id": TRACKER,
            **data,
        },
    }


@pytest.mark.parametrize("rule", ["87701", "87702"])
def test_native_pf_network_evidence(rule):
    alert = pf_alert(rule=rule)
    alert["previous_output"] = "91.92.93.94 -> 95.96.97.98"
    alert["previous_log"] = "fixture for a previous firewall event"
    alert["rule"]["firedtimes"] = 24
    result = normalize(alert)
    row = result["evidence"]
    assert result["event_type"] == row["event_type"] == "network"
    assert row["kind"] == "net" and row["rule"] == rule
    assert row["src_ip"] == SOURCE and row["dst_ip"] == DESTINATION
    assert (row["proto"], row["src_port"], row["dst_port"], row["action"]) == ("TCP", 53001, 22, "block")
    assert row["firewall_rule_id"] == TRACKER
    assert row.get("observation_type") == ("correlation" if rule == "87702" else None)
    assert row["host_ip"] is None and result["entities"] == ["ip:" + SOURCE, "ip:" + DESTINATION]
    group = Grouper(quiet=0)
    group.add(alert)
    incident = group.ready()[0]
    assert incident["alerts"] == [{**row, "count": 1}]
    assert incident["raw_ids"] == [alert["id"]]


@pytest.mark.parametrize(
    "fields",
    [
        {"srcip": None},
        {"dstip": None},
        {"srcip": "999.100.27.10"},
        {"dstip": "172.22.50.10/24"},
        {"srcip": "0.0.0.0"},
        {"dstip": "127.0.0.1"},
        {"srcip": "::ffff:10.100.27.10"},
        {"dstip": "fe80::1%eth0"},
        {"src_addr": DESTINATION, "dst_addr": SOURCE},
    ],
)
def test_invalid_or_conflicting_endpoints_stay_uncorrelated(fields):
    result = normalize(pf_alert(**fields))
    assert result["evidence"]["kind"] == "generic"
    assert result["event_type"] == "generic"
    assert result["correlation_status"] == "uncorrelated" and result["entities"] == []


@pytest.mark.parametrize(
    "decoder,rule,groups,action",
    [
        (None, "87702", ["pfsense", "multiple_blocks"], "block"),
        ({"name": "snort"}, "87702", ["pfsense", "multiple_blocks", "snort"], "block"),
        ({"name": ["pf"]}, "87702", ["pfsense", "multiple_blocks"], "block"),
        ({"name": "pf"}, "87799", ["pfsense", "multiple_blocks"], "block"),
        ({"name": "pf"}, "87702", ["multiple_blocks", "firewall"], "block"),
        ({"name": "pf"}, "87702", ["pfsense", "firewall_block"], "block"),
        ({"name": "pf"}, "87701", ["pfsense", "firewall_block", "multiple_blocks"], "block"),
        ({"name": "pf"}, "87702", ["pfsense", "multiple_blocks"], "pass"),
    ],
)
def test_conflicting_pf_metadata_cannot_fall_back_to_legacy_network(decoder, rule, groups, action):
    alert = pf_alert(src_addr=SOURCE, dst_addr=DESTINATION, action=action)
    alert["decoder"] = decoder
    alert["rule"].update(id=rule, groups=groups)
    alert["agent"].update(name="remote-firewall", id="031")
    result = normalize(alert)
    assert result["evidence"]["kind"] == "generic" and result["correlation_status"] == "uncorrelated"
    assert result["ips"] == [] and result["entities"] == []


@pytest.mark.parametrize("port", [True, "", "1.5", "-1", "65536", 0, 65536, "１２", [22]])
def test_invalid_ports_are_omitted(port):
    row = normalize(pf_alert(srcport=port, dstport=port))["evidence"]
    assert row["kind"] == "net" and "src_port" not in row and "dst_port" not in row


def test_optional_fields_come_only_from_structured_data():
    alert = pf_alert(srcip="2001:0db8::1", dstip="2001:0db8::2")
    alert["data"] = {
        "srcip": alert["data"]["srcip"],
        "dstip": alert["data"]["dstip"],
        "protocol": "tcp 22",
        "id": "rule-123",
    }
    alert["full_log"] = "fixture claims TCP dstport=22 action=block"
    row = normalize(alert)["evidence"]
    assert row["kind"] == "net" and (row["src_ip"], row["dst_ip"]) == ("2001:db8::1", "2001:db8::2")
    assert not {"proto", "src_port", "dst_port", "action", "firewall_rule_id"} & row.keys()


def test_generic_sysmon_and_snort_keep_their_evidence_classes():
    generic = {
        "id": "generic",
        "rule": {"id": "3", "level": 10, "description": "Multiple pfSense firewall blocks from same source"},
        "data": {"srcip": SOURCE, "dstip": DESTINATION},
    }
    assert normalize(generic)["evidence"]["kind"] == "generic"
    generic["data"] = {"src_addr": SOURCE, "dst_addr": DESTINATION}
    assert normalize(generic)["evidence"]["kind"] == "generic"
    win = windows()
    win["data"]["win"]["eventdata"].update(sourceIp=SOURCE, destinationIp=DESTINATION)
    row = normalize(win)["evidence"]
    assert (row["kind"], row["event_type"], row["sourceIp"]) == ("host", "sysmon", SOURCE)
    net = snort()
    net["agent"] = {"name": "snort-sensor", "ip": MANAGEMENT_IP}
    net["data"]["proto"] = "TCP"
    result = normalize(net)
    row = result["evidence"]
    assert (row["kind"], row["dst_port"], row["proto"], row["msg"]) == ("net", 445, "TCP", "scan")
    assert "host:snort-sensor" not in result["entities"] and MANAGEMENT_IP not in result["ips"]


def test_manager_and_firewall_agent_do_not_join_distinct_incidents():
    first = pf_alert()
    second = pf_alert("pf-2", srcip="10.100.27.11", dstip="172.22.50.11")
    second["agent"] = {"id": "031", "name": "firewall-sensor", "ip": MANAGEMENT_IP}
    third = {
        "id": "generic",
        "manager": first["manager"],
        "agent": first["agent"],
        "rule": {"id": "3", "level": 9},
        "data": {"srcip": "10.100.27.12"},
    }
    group = Grouper(quiet=0)
    for alert in (first, second, third):
        group.add(alert)
    incidents = group.ready()
    assert len(incidents) == 3
    assert {entity for incident in incidents for entity in incident["entities"]} == {
        "ip:" + ip for ip in (SOURCE, DESTINATION, "10.100.27.11", "172.22.50.11", "10.100.27.12")
    }
    del third["agent"]["id"]
    assert normalize(third)["entities"] == ["ip:10.100.27.12"]


def ingest(client, settings, alert):
    response = client.post("/ingest", headers={"Authorization": "Bearer " + settings.ingest_key}, json=alert)
    assert response.status_code == 202, response.text
    return response.json()["accepted"]


def test_ingest_filters_levels_below_seven_for_all_network_decoders(console, settings):
    assert not ingest(console, settings, pf_alert(rule="87701"))
    assert not ingest(console, settings, snort(level=6))
    assert ingest(console, settings, snort(level=7))
    assert ingest(console, settings, pf_alert("correlation"))
    stored = console.get("/api/v1/alerts").json()["items"]
    assert {row["id"] for row in stored} == {"n1", "correlation"}


def recorded_provider(settings, service, *, attack=False):
    prompts = []

    def post(url, **kwargs):
        assert url == settings.llm_url
        messages = kwargs["json"]["messages"]
        payload = json.loads(messages[1]["content"])
        prompts.append(payload)
        if isinstance(payload, list):
            result = {
                "finding": "Firewall block recorded",
                "evidence_ids": [row["id"] for row in payload],
                "suspicious": True,
                "candidate": payload[0]["src_ip"],
            }
        else:
            result = {
                "verdict": "attack" if attack else "review",
                "confidence": 0.99 if attack else 0.6,
                "evidence_ids": payload["ids"],
                "supporting_evidence": payload["ids"] if attack else [],
                "reason": "Recorded firewall evidence",
                "block_ip": payload["net"]["candidate"] if attack else None,
            }
        return httpx.Response(
            200,
            json={"choices": [{"message": {"content": json.dumps(result)}}]},
            request=httpx.Request("POST", url),
        )

    service.llm.post = post
    return prompts


@pytest.fixture
def live_pf(settings, live_settings, monkeypatch):  # noqa: F811
    live_settings()
    settings.auto_response_mode = settings.response_mode
    settings.auto_response_rule_ids = ("87701", "87702", "100010")
    settings.auto_response_ttl = 10
    context = ssl.create_default_context()
    monkeypatch.setattr(ssl, "create_default_context", lambda **_: context)
    monkeypatch.setattr(ssl.SSLContext, "load_cert_chain", lambda *args: None)
    operations = []

    def broker(request):
        operation = json.loads(request.content)["operation"]
        operations.append(operation)
        assert operation == "observe", "Preparing or declining an intent must not mutate firewall state"
        return httpx.Response(
            200,
            json={
                "firewall_identity": "lab-firewall",
                "ruleset_sha256": "a" * 64,
                "table": "AGENTSOC_BLOCKLIST",
                "source": SOURCE,
                "revision": 0,
                "runtime_member": False,
                "owned": False,
                "suspended": False,
                "traffic_verified": False,
                "lease": None,
            },
        )

    with TestClient(create_app(settings, worker=False)) as client:
        worker = Service(settings, broker_worker=True, broker_http_transport=httpx.MockTransport(broker))
        worker.tick_managed()
        login = client.post(
            "/api/v1/auth/login", json={"username": "admin", "password": settings.approve_key}
        )
        assert login.status_code == 200
        client.headers["X-CSRF-Token"] = login.json()["csrf"]
        yield client, worker, operations


@pytest.mark.parametrize("reported_attack", [False, True])
def test_current_received_pf_review_can_prepare_manual_only(live_pf, settings, reported_attack):
    client, worker, operations = live_pf
    prompts = recorded_provider(settings, worker, attack=reported_attack)
    alert = pf_alert()
    alert["full_log"] = "raw-message-never-exported"
    alert["rule"]["firedtimes"] = 24
    assert ingest(client, settings, alert)
    assert not ingest(client, settings, alert)
    worker.tick(time.time() + settings.quiet + 1)
    case = worker.store.cases()[0]
    run = worker.store.get_run(case["latest_run_id"])
    assert run["status"] == "completed" and run["mode"] == "live" and not run["replay"]
    assert case["verdict"]["verdict"] == "review" and case["verdict"]["block_ip"] is None
    with worker.store.connect() as db:
        original = db.execute(
            "SELECT alert,normalized,provenance FROM inbox WHERE id=?", (alert["id"],)
        ).fetchone()
        original_evidence = json.loads(original["normalized"])["evidence"]
        assert json.loads(original["alert"]) == alert and original["provenance"] == "received"
        assert run["evidence"]["alerts"] == [{**original_evidence, "count": 1}]
        assert db.execute("SELECT reason FROM automatic_responses").fetchone()[0] == "attack_verdict_required"
    net_prompt, judge_prompt = prompts
    assert net_prompt[0] == judge_prompt["evidence"][0]
    assert net_prompt[0]["src_ip"].startswith("INT_IP_") and net_prompt[0]["dst_ip"].startswith("INT_IP_")
    assert net_prompt[0]["hostname"].startswith("HOST_")
    assert net_prompt[0]["observation_type"] == "correlation"
    assert (net_prompt[0]["proto"], net_prompt[0]["dst_port"], net_prompt[0]["firewall_rule_id"]) == (
        "TCP",
        22,
        TRACKER,
    )
    assert all(
        value not in json.dumps(prompts)
        for value in (SOURCE, DESTINATION, MANAGER, "raw-message-never-exported")
    )
    url = thread(client, incident_id=case["id"])
    standard = client.post(url + "/actions", json={"policy": "standard"})
    assert standard.status_code == 409 and "standard policy" in standard.json()["error"]["message"]
    prepared = client.post(url + "/actions", json=MANUAL)
    assert prepared.status_code == 200, prepared.text
    intent = prepared.json()
    assert intent["status"] == "prepared" and intent["evidence_ids"] == [alert["id"]]
    assert intent["approval_policy"] == "manual_analyst" and intent["original_judge_verdict"] == "review"
    assert not intent["blocked"]
    assert not worker.tick_managed()
    with worker.store.connect() as db:
        assert not db.execute("SELECT 1 FROM actions").fetchone()
        assert not db.execute("SELECT 1 FROM managed_block_leases").fetchone()
    assert operations and set(operations) == {"observe"}
    approval = client.post(url + "/actions/" + intent["id"], json={"decision": "approve"})
    assert approval.status_code == 200 and approval.json()["status"] == "pending_execution"
    assert (
        client.post(url + "/actions/" + intent["id"], json={"decision": "approve"}).json() == approval.json()
    )
    with worker.store.connect() as db:
        assert db.execute("SELECT approved_by FROM actions").fetchone()[0] == "admin"
        assert db.execute("SELECT count(*) FROM managed_block_leases").fetchone()[0] == 1
    assert worker.store.get(case["id"])["verdict"] == case["verdict"]


@pytest.mark.parametrize(
    "scenario,detail",
    [
        ("ambiguous", "one unambiguous current network source"),
        ("protected", "protected, invalid or outside the lab scope"),
        ("synthetic", "current trusted live investigation"),
        ("different_snapshot", "direction must match the original"),
        ("outside_destination", "original received traffic in the authorized direction"),
        ("expired_intent", "expired"),
    ],
)
def test_manual_pf_eligibility_still_fails_closed(live_pf, settings, scenario, detail):
    client, worker, operations = live_pf
    recorded_provider(settings, worker)
    alert = pf_alert(dstip="172.22.50.11") if scenario == "outside_destination" else pf_alert()
    if scenario == "synthetic":
        assert worker.store.ingest(alert, synthetic=True)
    else:
        assert ingest(client, settings, alert)
    if scenario == "ambiguous":
        assert ingest(client, settings, pf_alert("pf-2", srcip="10.100.27.11"))
    if scenario == "protected":
        settings.protected = (*settings.protected, SOURCE + "/32")
    worker.tick(time.time() + settings.quiet + 1)
    case = worker.store.cases()[0]
    if scenario == "different_snapshot":
        run = worker.store.get_run(case["latest_run_id"])
        run["evidence"]["alerts"][0]["dst_ip"] = "172.22.50.11"
        with worker.store.connect() as db:
            db.execute("UPDATE runs SET evidence=? WHERE id=?", (json.dumps(run["evidence"]), run["id"]))
    url = thread(client, incident_id=case["id"])
    result = client.post(url + "/actions", json=MANUAL)
    if scenario == "expired_intent":
        assert result.status_code == 200, result.text
        aid = result.json()["id"]
        with worker.store.connect() as db:
            db.execute("UPDATE assistant_action_intents SET expires=0 WHERE id=?", (aid,))
        result = client.post(url + "/actions/" + aid, json={"decision": "approve"})
    assert result.status_code == 409 and detail in result.json()["error"]["message"], result.text
    with worker.store.connect() as db:
        assert not db.execute("SELECT 1 FROM actions").fetchone()
        assert not db.execute("SELECT 1 FROM managed_block_leases").fetchone()
    assert set(operations) == {"observe"}


@pytest.mark.parametrize("rule", ["87701", "87702"])
def test_auto_policy_excludes_pf_even_with_attack_and_allowlisted_high_level_rule(live_pf, settings, rule):
    client, worker, operations = live_pf
    recorded_provider(settings, worker, attack=True)
    alert = pf_alert(rule=rule)
    alert["rule"]["level"] = 13
    assert ingest(client, settings, alert)
    companion = snort(aid="net-2", level=13, src=SOURCE, dst=DESTINATION)
    companion["timestamp"] = datetime.fromtimestamp(time.time() - 1, UTC).isoformat()
    assert ingest(client, settings, companion)
    worker.tick(time.time() + settings.quiet + 1)
    assert worker.store.cases()[0]["verdict"]["verdict"] == "attack"
    with worker.store.connect() as db:
        result = db.execute("SELECT reason,action_id FROM automatic_responses").fetchone()
        assert tuple(result) == ("network_evidence_outside_policy", None)
        assert not db.execute("SELECT 1 FROM managed_block_leases").fetchone()
    assert set(operations) == {"observe"}


def test_historical_generic_evidence_is_preserved_on_reopen_duplicate_and_replay(settings, monkeypatch):
    store = Store(settings.db)
    old = pf_alert("historical")

    def previous_normalization(alert, _):
        value = normalize(
            {
                **alert,
                "agent": {"id": "001", "name": MANAGER, "ip": MANAGEMENT_IP},
                "decoder": {},
                "rule": {**alert["rule"], "id": "legacy", "groups": []},
            }
        )
        value["evidence"]["rule"] = alert["rule"]["id"]
        return value

    with monkeypatch.context() as patch:
        patch.setattr("src.storage.normalize", previous_normalization)
        assert store.ingest(old)
    Service(settings).tick(time.time() + settings.quiet + 1)
    case = store.cases()[0]
    run_id = case["latest_run_id"]

    def stored_bytes(repo):
        with repo.connect() as db:
            original = db.execute("SELECT alert,normalized FROM inbox WHERE id=?", (old["id"],)).fetchone()
            historical = db.execute("SELECT evidence,verdict FROM runs WHERE id=?", (run_id,)).fetchone()
            return tuple(original) + tuple(historical)

    before = stored_bytes(store)
    assert json.loads(before[0]) == old
    assert (
        json.loads(before[1])["evidence"]["kind"] == json.loads(before[2])["alerts"][0]["kind"] == "generic"
    )
    reopened = Store(settings.db)
    assert not reopened.ingest(old)
    assert reopened.ingest(pf_alert("fresh"))
    replay_id = reopened.new_run(case["id"], parent=run_id, settings=settings)
    assert reopened.get_run(replay_id)["evidence"] == reopened.get_run(run_id)["evidence"]
    assert stored_bytes(reopened) == before
