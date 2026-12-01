import json
import time
from datetime import UTC, datetime
from pathlib import Path

import pytest

from src.adapters.wazuh import normalize
from src.incident import Grouper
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


@pytest.mark.parametrize("name", ["rdp", "pfsense"])
def test_production_review_replay_preserves_original_and_cannot_prepare(
    production_alerts,
    live_pf,  # noqa: F811
    settings,
    name,
):
    client, worker, operations = live_pf
    recorded_provider(settings, worker)
    alert = production_alerts[name]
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
