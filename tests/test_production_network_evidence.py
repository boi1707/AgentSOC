import json
import time
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path

import pytest

from src.adapters.wazuh import normalize
from src.automatic_response import evidence as automatic_evidence
from src.incident import Grouper
from src.response import candidate
from src.storage import Store
from tests.conftest import windows
from tests.test_copilot import thread
from tests.test_live_copilot_broker import live_settings  # noqa: F401
from tests.test_pfsense_evidence import (
    MANUAL,
    ingest,
    live_pf,  # noqa: F401
    recorded_provider,
)


@pytest.fixture
def production_alerts():
    return json.loads(
        Path(__file__).with_name("fixtures").joinpath("wazuh_production_network_evidence.json").read_text()
    )


@pytest.fixture
def multicast_alert(production_alerts):
    alert = deepcopy(production_alerts["udp"])
    alert["rule"]["level"] = 7
    alert["data"].update(src_addr="172.22.50.1", dst_addr="224.0.0.251")
    return alert


@pytest.mark.parametrize(
    "name,rule,protocol,source,destination",
    [
        ("icmp", "100101", "ICMP", "10.100.27.10", "172.22.50.10"),
        ("rdp", "100102", "TCP", "10.100.27.10", "172.22.50.10"),
        ("udp", "100116", "UDP", "172.22.50.10", "160.250.132.244"),
        ("pfsense", "87702", "TCP", "10.100.27.10", "172.22.50.10"),
    ],
)
def test_production_shapes_normalize_as_network(production_alerts, name, rule, protocol, source, destination):
    result = normalize(production_alerts[name])
    row = result["evidence"]
    assert result["event_type"] == row["event_type"] == "network"
    assert (row["kind"], row["rule"], row["proto"]) == ("net", rule, protocol)
    assert (row["src_ip"], row["dst_ip"]) == (source, destination)
    assert result["entities"] == ["ip:" + source, "ip:" + destination]
    if name == "pfsense":
        assert row["observation_type"] == "correlation"
        assert (row["src_port"], row["dst_port"], row["firewall_rule_id"]) == (51428, 22, "1000000103")
    else:
        assert "observation_type" not in row


def test_snort3_accepts_valid_custom_rule_and_matching_numeric_signature(production_alerts):
    alert = production_alerts["rdp"]
    alert["rule"]["id"] = 100200
    alert["data"].update(sid=1000004, rule="1:1000004:1")
    assert normalize(alert)["evidence"]["kind"] == "net"


@pytest.mark.parametrize("rule", ["100100", "100101", "100102", "100110", "100112", "100114", "100116"])
def test_snort3_custom_rules_retain_unicast_classification(production_alerts, rule):
    alert = production_alerts["udp"]
    alert["rule"]["id"] = rule
    result = normalize(alert)
    assert result["event_type"] == "network"
    assert result["evidence"]["kind"] == "net"
    assert result["entities"] == ["ip:172.22.50.10", "ip:160.250.132.244"]


@pytest.mark.parametrize(
    "source,destination,canonical_destination",
    [
        ("172.22.50.1", "224.0.0.251", "224.0.0.251"),
        ("172.22.50.1", "239.255.255.250", "239.255.255.250"),
        ("fe80::1", "FF02:0000:0000:0000:0000:0000:0000:00FB", "ff02::fb"),
    ],
)
def test_snort3_preserves_multicast_destination_as_evidence(
    multicast_alert, source, destination, canonical_destination
):
    multicast_alert["data"].update(src_addr=source, dst_addr=destination, dstip=canonical_destination)
    result = normalize(multicast_alert)
    row = result["evidence"]
    assert result["event_type"] == row["event_type"] == "network"
    assert (row["kind"], row["rule"], row["proto"]) == ("net", "100116", "UDP")
    assert (row["src_ip"], row["dst_ip"]) == (source, destination)
    assert result["ips"] == [source, canonical_destination]
    assert result["entities"] == ["ip:" + source]


@pytest.mark.parametrize(
    "fields",
    [
        {"src_addr": "224.0.0.251"},
        {"src_addr": "ff02::1", "dst_addr": "ff02::fb"},
        {"src_addr": "::ffff:224.0.0.251", "dst_addr": "ff02::fb"},
        {"src_addr": "0.0.0.0"},
        {"src_addr": "127.0.0.1"},
        {"src_addr": "172.22.50.1:5353"},
        {"dst_addr": "224.0.0.251/32"},
        {"dst_addr": "0.0.0.0"},
        {"dst_addr": "127.0.0.1"},
        {"dst_addr": "ff02::fb"},
        {"src_addr": "fe80::1", "dst_addr": "ff02::fb%eth0"},
        {"dstip": "239.255.255.250"},
        {"srcip": "224.0.0.251"},
    ],
)
def test_multicast_destination_cannot_bypass_endpoint_validation(multicast_alert, fields):
    multicast_alert["data"].update(fields)
    multicast_alert["agent"] = {"id": "031", "name": "ids-sensor", "ip": "192.0.2.31"}
    result = normalize(multicast_alert)
    assert result["evidence"]["kind"] == "generic"
    assert result["entities"] == [] and result["correlation_status"] == "uncorrelated"


def test_native_pf_destination_validation_is_unchanged(production_alerts):
    alert = production_alerts["pfsense"]
    assert normalize(alert)["evidence"]["kind"] == "net"
    alert["data"]["dstip"] = "224.0.0.251"
    assert normalize(alert)["evidence"]["kind"] == "generic"


def test_unrelated_snort3_sources_do_not_group_by_multicast_destination(multicast_alert):
    second = deepcopy(multicast_alert)
    second["id"] = "second-source"
    second["data"]["src_addr"] = "172.22.50.2"
    group = Grouper(quiet=0)
    for alert in (multicast_alert, second):
        group.add(alert, now=10)
    first_incident, second_incident = group.ready(now=10)
    assert first_incident["entities"] == ["ip:172.22.50.1"]
    assert second_incident["entities"] == ["ip:172.22.50.2"]
    for incident in (first_incident, second_incident):
        assert incident["alerts"][0]["dst_ip"] == "224.0.0.251" and len(incident["raw_ids"]) == 1


def test_multicast_ingest_obeys_existing_level_seven_floor(console, settings, multicast_alert):
    multicast_alert["rule"]["level"] = 6
    assert not ingest(console, settings, multicast_alert)
    multicast_alert["rule"]["level"] = 7
    assert ingest(console, settings, multicast_alert)
    response = console.get("/api/v1/alerts/" + multicast_alert["id"])
    assert response.status_code == 200
    assert response.json()["normalized"]["evidence"]["dst_ip"] == "224.0.0.251"


@pytest.mark.parametrize(
    "section,key,value",
    [
        ("decoder", "name", "snort"),
        ("decoder", "name", None),
        ("decoder", "name", ["json"]),
        ("rule", "groups", ["agentsoc", "ids", "network"]),
        ("rule", "groups", ["ids", "snort3", "network"]),
        ("rule", "groups", ["agentsoc", "snort3", "network"]),
        ("rule", "id", "99999"),
        ("rule", "id", "120001"),
        ("rule", "id", "   100116"),
        ("data", "sid", None),
        ("data", "sid", 0),
        ("data", "sid", True),
        ("data", "sid", "4294967296"),
        ("data", "sid", "23;"),
        ("data", "rule", "1:24:1"),
        ("data", "rule", "23"),
        ("data", "src_addr", "not-an-address"),
        ("data", "dst_addr", None),
        ("data", "dst_addr", "fe80::1%eth0"),
        ("data", "dst_addr", "2001:db8::2"),
        ("data", "srcip", "192.0.2.1"),
        ("data", "win", {}),
    ],
)
def test_snort3_metadata_must_pass_validation_before_any_network_path(production_alerts, section, key, value):
    alert = production_alerts["udp"]  # Its network group would otherwise qualify for the legacy path.
    alert["agent"] = {"id": "031", "name": "ids-sensor", "ip": "192.0.2.31"}
    alert[section][key] = value
    result = normalize(alert)
    assert result["evidence"]["kind"] == "generic"
    assert result["entities"] == [] and result["correlation_status"] == "uncorrelated"


def test_json_ips_and_sid_do_not_establish_network_evidence(production_alerts):
    alert = production_alerts["rdp"]
    alert["rule"].update(id="100200", groups=["agentsoc", "ids"], description="Snort 3 RDP alert")
    assert normalize(alert)["evidence"]["kind"] == "generic"


def test_pf_with_conflicting_snort3_groups_cannot_be_network_evidence(production_alerts):
    alert = production_alerts["pfsense"]
    alert["rule"]["groups"].extend(["agentsoc", "ids", "snort3", "network"])
    assert normalize(alert)["evidence"]["kind"] == "generic"


def test_explicit_legacy_network_groups_and_sysmon_keep_their_classification(production_alerts):
    alert = production_alerts["icmp"]
    del alert["decoder"]
    alert["rule"]["groups"] = ["snort"]
    del alert["data"]["sid"]
    assert normalize(alert)["evidence"]["kind"] == "net"
    alert["rule"].update(id="100200", groups=["network"])
    assert normalize(alert)["evidence"]["kind"] == "net"
    win = windows()
    win["data"]["win"]["eventdata"].update(sourceIp="10.100.27.10", destinationIp="172.22.50.10")
    row = normalize(win)["evidence"]
    assert (row["kind"], row["event_type"], row["host_ip"]) == ("host", "sysmon", "192.168.10.20")


def test_production_flows_exclude_manager_and_sensor_entities(production_alerts):
    agent = {"id": "031", "name": "ids-sensor", "ip": "192.0.2.31"}
    manager = {"id": "000", "name": "manager", "ip": "192.0.2.32"}
    snort_first = production_alerts["rdp"]
    snort_first["agent"] = agent
    snort_second = production_alerts["udp"]
    snort_second["agent"] = agent
    snort_second["data"].update(src_addr="192.0.2.11", dst_addr="192.0.2.12")
    pf = production_alerts["pfsense"]
    pf["agent"] = manager
    pf["data"].update(srcip="192.0.2.21", dstip="192.0.2.22")
    manager_alert = {
        "id": "manager-event",
        "agent": manager,
        "rule": {"id": "3", "level": 7},
        "data": {"srcip": "192.0.2.41"},
    }
    group = Grouper(quiet=0)
    for alert in (snort_first, snort_second, pf, manager_alert):
        group.add(alert)
    incidents = group.ready()
    assert len(incidents) == 4
    assert {entity for incident in incidents for entity in incident["entities"]} == {
        "ip:" + ip
        for ip in (
            "10.100.27.10",
            "172.22.50.10",
            "192.0.2.11",
            "192.0.2.12",
            "192.0.2.21",
            "192.0.2.22",
            "192.0.2.41",
        )
    }


def finish_received_review(client, worker, settings, alert):
    alert["timestamp"] = datetime.now(UTC).isoformat()
    assert ingest(client, settings, alert)
    worker.tick(time.time() + settings.quiet + 1)
    case = worker.store.cases()[0]
    run = worker.store.get_run(case["latest_run_id"])
    assert run["status"] == "completed" and run["mode"] == "live" and not run["replay"]
    assert case["verdict"]["verdict"] == "review"
    return case, run


@pytest.mark.parametrize("name", ["rdp", "pfsense"])
def test_production_review_requires_manual_preparation_and_explicit_human_approval(
    production_alerts,
    live_pf,  # noqa: F811
    settings,
    name,
):
    client, worker, operations = live_pf
    recorded_provider(settings, worker, attack=name == "pfsense")
    alert = production_alerts[name]
    case, run = finish_received_review(client, worker, settings, alert)
    assert run["evidence"]["alerts"] == [{**normalize(alert)["evidence"], "count": 1}]
    assert case["verdict"]["block_ip"] is None
    url = thread(client, incident_id=case["id"])
    rejected = client.post(url + "/actions", json={"policy": "standard"})
    assert rejected.status_code == 409 and "standard policy" in rejected.json()["error"]["message"]
    prepared = client.post(url + "/actions", json=MANUAL)
    assert prepared.status_code == 200, prepared.text
    intent = prepared.json()
    assert intent["status"] == "prepared" and intent["evidence_ids"] == [alert["id"]]
    assert intent["approval_policy"] == "manual_analyst"
    assert not worker.tick_managed()
    with worker.store.connect() as db:
        assert not db.execute("SELECT 1 FROM actions").fetchone()
        assert not db.execute("SELECT 1 FROM managed_block_leases").fetchone()
        assert db.execute("SELECT reason FROM automatic_responses").fetchone()[0] == "attack_verdict_required"
    assert set(operations) == {"observe"}
    approved = client.post(url + "/actions/" + intent["id"], json={"decision": "approve"})
    assert approved.status_code == 200 and approved.json()["status"] == "pending_execution"
    with worker.store.connect() as db:
        assert db.execute("SELECT approved_by FROM actions").fetchone()[0] == "admin"
        assert db.execute("SELECT count(*) FROM managed_block_leases").fetchone()[0] == 1


@pytest.mark.parametrize("name", ["rdp", "pfsense", "multicast"])
def test_production_review_replay_preserves_original_and_cannot_prepare(
    production_alerts,
    multicast_alert,
    live_pf,  # noqa: F811
    settings,
    name,
):
    client, worker, operations = live_pf
    recorded_provider(settings, worker)
    alert = multicast_alert if name == "multicast" else production_alerts[name]
    case, run = finish_received_review(client, worker, settings, alert)

    def stored_rows():
        with Store(settings.db).connect() as db:
            return (
                tuple(db.execute("SELECT alert,normalized FROM inbox WHERE id=?", (alert["id"],)).fetchone()),
                tuple(db.execute("SELECT evidence,verdict FROM runs WHERE id=?", (run["id"],)).fetchone()),
            )

    before = stored_rows()
    assert json.loads(before[0][0]) == alert
    result = client.post(f"/api/v1/incidents/{case['id']}/replay", json={"parent_run_id": run["id"]})
    assert result.status_code == 202 and result.json()["response_allowed"] is False
    replay_id = result.json()["run_id"]
    worker.tick()
    replay = worker.store.get_run(replay_id)
    assert replay["status"] == "completed" and replay["replay"] and replay["evidence"] == run["evidence"]
    assert worker.store.get(case["id"])["latest_run_id"] == run["id"]
    assert before == stored_rows()

    # Even if a completed replay were selected as current, policy would still reject it.
    with worker.store.connect() as db:
        db.execute("UPDATE cases SET latest_run_id=? WHERE id=?", (replay_id, case["id"]))
    url = thread(client, incident_id=case["id"])
    rejected = client.post(url + "/actions", json=MANUAL)
    assert rejected.status_code == 400 and "Replay" in rejected.json()["error"]["message"]
    with worker.store.connect() as db:
        assert not db.execute("SELECT 1 FROM actions").fetchone()
        assert not db.execute("SELECT 1 FROM managed_block_leases").fetchone()
    assert set(operations) == {"observe"}


def test_multicast_only_evidence_cannot_authorize_pf_containment(
    multicast_alert,
    live_pf,  # noqa: F811
    settings,
):
    client, worker, operations = live_pf
    settings.auto_response_rule_ids = ("100116",)
    recorded_provider(settings, worker, attack=True)
    multicast_alert["rule"]["level"] = 13
    multicast_alert["data"]["src_addr"] = "10.100.27.10"
    case, run = finish_received_review(client, worker, settings, multicast_alert)
    assert case["verdict"]["block_ip"] is None
    assert "independent evidence" in case["verdict"]["review_reason"]
    assert run["evidence"]["alerts"][0]["dst_ip"] == "224.0.0.251"
    url = thread(client, incident_id=case["id"])
    manual = client.post(url + "/actions", json=MANUAL)
    assert manual.status_code == 409 and "authorized direction" in manual.json()["error"]["message"]

    # An existing attack judgment in the fixture must still pass the live direction gate.
    attack = {**case["verdict"], "verdict": "attack", "confidence": 0.99, "block_ip": "10.100.27.10"}
    case["verdict"] = attack
    with worker.store.connect() as db:
        db.execute("UPDATE cases SET verdict=? WHERE id=?", (json.dumps(attack), case["id"]))
        db.execute("UPDATE runs SET verdict=? WHERE id=?", (json.dumps(attack), run["id"]))
        stored_run = db.execute("SELECT * FROM runs WHERE id=?", (run["id"],)).fetchone()
        assert automatic_evidence(db, settings, case, stored_run, time.time()) == (
            "untrusted_or_ineligible_evidence",
            None,
            [],
        )
    standard = client.post(url + "/actions", json={"policy": "standard"})
    assert standard.status_code == 409 and "authorized direction" in standard.json()["error"]["message"]
    assert not worker.tick_managed()
    with worker.store.connect() as db:
        assert not db.execute("SELECT 1 FROM actions").fetchone()
        assert not db.execute("SELECT 1 FROM managed_block_leases").fetchone()
    assert set(operations) == {"observe"}


def test_legacy_ssh_cannot_propose_multicast_only_evidence(multicast_alert, settings):
    settings.response_mode = "ssh"
    row = normalize(multicast_alert)["evidence"]
    case = {
        "synthetic": False,
        "restore": {},
        "verdict": {
            "verdict": "attack",
            "mode": "live",
            "confidence": 0.99,
            "grounded": 1,
            "block_ip": row["src_ip"],
            "evidence_ids": [row["id"]],
        },
        "incident": {"alerts": [row]},
    }
    with pytest.raises(ValueError, match="cited network source"):
        candidate(case, settings)
    row["dst_ip"] = "172.22.50.10"
    assert candidate(case, settings) == row["src_ip"]


@pytest.mark.parametrize(
    "scenario,message",
    [
        ("protected", "protected, invalid or outside the lab scope"),
        ("ambiguous", "one unambiguous current network source"),
        ("synthetic", "current trusted live investigation"),
        ("different_direction", "direction must match the original"),
    ],
)
def test_production_rdp_cannot_bypass_manual_evidence_policy(
    production_alerts,
    live_pf,  # noqa: F811
    settings,
    scenario,
    message,
):
    client, worker, operations = live_pf
    recorded_provider(settings, worker)
    alert = production_alerts["rdp"]
    if scenario == "ambiguous":
        icmp = production_alerts["icmp"]
        icmp["data"]["src_addr"] = "10.100.27.11"
        assert ingest(client, settings, icmp)
    elif scenario == "protected":
        settings.protected = (*settings.protected, alert["data"]["src_addr"] + "/32")
    if scenario == "synthetic":
        assert worker.store.ingest(alert, synthetic=True)
        worker.tick(time.time() + settings.quiet + 1)
        case = worker.store.cases()[0]
    else:
        case, run = finish_received_review(client, worker, settings, alert)
        if scenario == "different_direction":
            run["evidence"]["alerts"][0]["dst_ip"] = "172.22.50.11"
            with worker.store.connect() as db:
                db.execute("UPDATE runs SET evidence=? WHERE id=?", (json.dumps(run["evidence"]), run["id"]))
    url = thread(client, incident_id=case["id"])
    rejected = client.post(url + "/actions", json=MANUAL)
    assert rejected.status_code == 409 and message in rejected.json()["error"]["message"], rejected.text
    with worker.store.connect() as db:
        assert not db.execute("SELECT 1 FROM actions").fetchone()
        assert not db.execute("SELECT 1 FROM managed_block_leases").fetchone()
    assert set(operations) == {"observe"}
