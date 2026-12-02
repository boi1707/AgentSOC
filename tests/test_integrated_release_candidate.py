"""Cross-feature acceptance with disposable state and no external credentials."""

import io
import json
import sqlite3
import subprocess
import sys
import tarfile
import time
from contextlib import closing

import pytest

from integrations.notification_gateway import notify_gateway
from integrations.telegram_poller import poller
from scripts.migration_lab import assert_relationships, seed_v1, snapshot
from src.storage import Store
from tests.test_assistant_control import telegram_settings
from tests.test_assistant_grounding import lab_case
from tests.test_copilot import ask, telegram, thread

PR18 = "b93d69116186f8337851ab719c155999bc6447f8"


@pytest.mark.parametrize(
    "prompt",
    [
        "Cho tôi xem incident 24 giờ qua",
        "Liệt kê alert trong 24 giờ qua",
        "Tóm tắt log Wazuh 24 giờ qua",
        "Các alert mới có gì?",
        "Rà soát 24 giờ qua",
    ],
)
def test_mixed_language_overview_uses_current_evidence_across_both_channels(console, settings, prompt):
    telegram_settings(settings)
    store = console.app.state.service.store
    current = {lab_case(store, settings, count=1) for _ in range(2)}
    old = lab_case(store, settings, count=1, created=time.time() - 90000)
    url = thread(console, incident_id=old)
    code = console.post(url + "/telegram-link").json()["code"]
    assert (
        "Selected conversation" in telegram(console, settings, "/link " + code, "link").json()["copilot_text"]
    )
    web = ask(console, url, prompt, incident_id=old).json()["answer"]
    tg = telegram(console, settings, prompt, "overview").json()
    for result in (web, tg):
        assert result["response_kind"] == "investigation"
        assert {fact["incident_id"] for fact in result["facts"]} == current
        assert {ref["incident_id"] for ref in result["citations"]} == current


@pytest.mark.parametrize(
    "prompt",
    [
        "Mã thử nghiệm tôi vừa cung cấp là gì? Không phân tích incident hoặc log Wazuh.",
        "Wazuh là gì?",
        "What does a security alert mean?",
        "Thời tiết 24 giờ qua thế nào?",
    ],
)
def test_operational_terms_do_not_override_conversational_intent(console, settings, prompt):
    cid = lab_case(console.app.state.service.store, settings, count=1)
    result = ask(console, thread(console, incident_id=cid), prompt, incident_id=cid).json()["answer"]
    assert result["response_kind"] == "conversation"
    assert result["facts"] == result["citations"] == []


def test_profile_limits_endpoints_and_never_selects_production_state(tmp_path, monkeypatch):
    bridge = tmp_path / "bridge.json"
    ingress = tmp_path / "notify.json"
    monkeypatch.setattr(notify_gateway, "BRIDGE_PATH", bridge)
    monkeypatch.setattr(notify_gateway, "CONFIG_PATH", ingress)
    cfg = {
        "token": "123:test-bot-fixture",
        "callback_secret": "c" * 40,
        "users": {"111": "staging-admin", "222": "staging-viewer"},
    }

    def configure(agent, host, port=8788):
        bridge.write_text(json.dumps({**cfg, "agent_url": agent}), encoding="utf-8")
        ingress.write_text(
            json.dumps({"ingress_key": "n" * 48, "bind_host": host, "port": port}), encoding="utf-8"
        )

    monkeypatch.delenv("AGENTSOC_RC_STAGING", raising=False)
    configure("http://10.8.0.1:8000", "10.8.0.1")
    assert poller.load_config(bridge)["agent_url"] == "http://10.8.0.1:8000"
    prod_gateway = notify_gateway.read_config()["db_path"]
    prod_offset = poller.offset_path()
    configure("http://127.0.0.1:8000", "127.0.0.1")
    with pytest.raises(ValueError, match="private AgentSOC endpoint"):
        poller.load_config(bridge)
    with pytest.raises(RuntimeError, match="listener"):
        notify_gateway.read_config()
    monkeypatch.setenv("AGENTSOC_RC_STAGING", "1")
    monkeypatch.setenv("TELEGRAM_OFFSET_FILE", str(prod_offset))
    assert poller.load_config(bridge)["agent_url"] == "http://127.0.0.1:8000"
    assert poller.offset_path() == poller.STAGING_OFFSET != prod_offset
    assert notify_gateway.read_config()["db_path"] != prod_gateway
    configure("http://10.8.0.1:8000", "10.8.0.1")
    with pytest.raises(ValueError, match="private AgentSOC endpoint"):
        poller.load_config(bridge)
    with pytest.raises(RuntimeError, match="listener"):
        notify_gateway.read_config()
    configure("http://127.0.0.1:8000@other.invalid:8000", "127.0.0.1", 8789)
    with pytest.raises(ValueError, match="private AgentSOC endpoint"):
        poller.load_config(bridge)
    with pytest.raises(RuntimeError, match="listener"):
        notify_gateway.read_config()
    configure("http://127.0.0.1:8000", "127.0.0.1")
    bridge.write_text(json.dumps({**cfg, "callback_secret": "n" * 48}), encoding="utf-8")
    with pytest.raises(RuntimeError, match="must be independent"):
        notify_gateway.read_config()


def test_schema_v6_to_v7_with_copilot_data_and_v6_source_rollback(tmp_path):
    source = tmp_path / "previous"
    source.mkdir()
    archive = subprocess.check_output(["git", "archive", PR18, "src"])
    with tarfile.open(fileobj=io.BytesIO(archive)) as bundle:
        bundle.extractall(source, filter="data")

    def run_previous(path, code):
        subprocess.run(
            [sys.executable, "-c", "import sqlite3\n" + code, str(path)],
            cwd=source,
            stdin=subprocess.DEVNULL,
            check=True,
        )

    path = tmp_path / "from-v6.sqlite3"
    seed_v1(path)
    run_previous(
        path,
        """
import sys
from src.storage import Store
from src.copilot import create
store = Store(sys.argv[1])
with store.connect() as db:
    thread = create(db, "fixture-reviewer", "Pre-upgrade conversation")
    db.execute("INSERT INTO assistant_messages VALUES(?,?,?,?,?,?,?,?,?,?,?)",
               ("fixture-message",thread["id"],"request","digest","Saved",None,1,0,"claim","completed","{}"))
""",
    )
    before = snapshot(path)
    assert {row[0] for row in before["schema_migrations"]} == set(range(1, 7))
    Store(path)
    after = snapshot(path)
    assert set(after) - set(before) == {
        "automatic_responses",
        "telegram_response_previews",
        "response_event_sequences",
        "operator_traffic_observations",
        "pfsense_broker_diagnostics",
        "response_decision_channels",
        "telegram_conversation_access",
    }
    assert after["automatic_responses"] == []
    assert {row[0] for row in after["schema_migrations"]} == set(range(1, 11))
    assert all(after[name] == before[name] for name in before if name != "schema_migrations")
    assert_relationships(path)
    rollback_copy = tmp_path / "rollback-copy.sqlite3"
    with closing(sqlite3.connect(path)) as original, closing(sqlite3.connect(rollback_copy)) as copy:
        original.backup(copy)
    run_previous(
        rollback_copy,
        """
import sys
from src.storage import Store
from src.copilot import list_threads
store = Store(sys.argv[1])
assert list_threads(store, "fixture-reviewer")["items"][0]["title"] == "Pre-upgrade conversation"
""",
    )
    assert snapshot(rollback_copy) == after
