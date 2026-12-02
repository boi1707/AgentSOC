"""Private Telegram long polling for the authenticated AgentSOC Copilot API."""

import json
import logging
import os
import re
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from integrations.shuffle.agentsoc_bridge import (
    CALLBACK_PATTERN,
    callback_request,
    justification_reply,
    query_reply,
)
from integrations.shuffle.telegram_views import evidence_followups

CONFIG = Path(os.environ.get("BRIDGE_CONFIG", "/etc/agentsoc-telegram/bridge.json"))
PRODUCTION_OFFSET = Path("/var/lib/agentsoc-telegram/next_offset")
STAGING_OFFSET = Path("/var/lib/agentsoc-rc/poller/next_offset")
LOG = logging.getLogger("agentsoc.telegram")
RESPONSE_COMMANDS = {"/approve", "/ignore", "/reject", "/prepare", "/select", "/confirm", "/prepared"}
READ_LIST_COMMANDS = {"/pending", "/review", "/incidents"}
MAX_HTTP_BODY = 1024 * 1024


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


OPENER = build_opener(NoRedirect)


def load_config(path=CONFIG):
    with path.open(encoding="utf-8") as source:
        cfg = json.load(source)
    if not isinstance(cfg, dict):
        raise ValueError("Invalid bridge configuration")
    token, secret, users = (cfg.get(key) for key in ("token", "callback_secret", "users"))
    if not isinstance(token, str) or not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", token):
        raise ValueError("Invalid Telegram token")
    if not isinstance(secret, str) or len(secret) < 32:
        raise ValueError("Invalid callback secret")
    if (
        not isinstance(users, dict)
        or len(users) != 2
        or any(not re.fullmatch(r"[1-9][0-9]{0,29}", uid) for uid in users)
        or any(not isinstance(owner, str) or not owner.strip() for owner in users.values())
        or len(set(users.values())) != 2
    ):
        raise ValueError("Expected two authorized private Telegram users")
    if type(cfg.get("live_response_enabled", False)) is not bool:
        raise ValueError("live_response_enabled must be a boolean")
    staging = os.environ.get("AGENTSOC_RC_STAGING") == "1"
    endpoints = ("http://127.0.0.1:8000",) if staging else ("http://10.8.0.1:8000", "https://10.8.0.1:8000")
    if cfg.get("agent_url") not in endpoints:
        raise ValueError("Expected the private AgentSOC endpoint")
    if cfg.get("language", "vi") not in ("vi", "en"):
        raise ValueError("Unsupported poller language")
    return cfg


def offset_path():
    if os.environ.get("AGENTSOC_RC_STAGING") == "1":
        return STAGING_OFFSET
    return Path(os.environ.get("TELEGRAM_OFFSET_FILE", PRODUCTION_OFFSET))


def read_json(request, *, timeout):
    with OPENER.open(request, timeout=timeout) as response:
        raw = response.read(MAX_HTTP_BODY + 1)
    if len(raw) > MAX_HTTP_BODY:
        raise ValueError("Response exceeds byte limit")
    return json.loads(raw)


def telegram(cfg, method, payload, *, timeout=15):
    request = Request(
        "https://api.telegram.org/bot" + cfg["token"] + "/" + method,
        data=json.dumps(payload, ensure_ascii=False).encode(),
        headers={"Content-Type": "application/json"},
    )
    result = read_json(request, timeout=timeout)
    if not isinstance(result, dict) or result.get("ok") is not True:
        raise RuntimeError("Telegram API rejected the request")
    return result.get("result")


def dry_run_available(cfg):
    health = read_json(cfg["agent_url"] + "/health", timeout=8)
    if not isinstance(health, dict) or health.get("response_mode") != "dry-run":
        return False
    broker = health.get("pfsense_enforcement")
    return isinstance(broker, dict) and broker.get("live_available") is False


def agent(cfg, update, *, require_dry_run=False):
    expected = "dry-run"
    if cfg.get("live_response_enabled") is True and not require_dry_run:
        health = read_json(cfg["agent_url"] + "/health", timeout=8)
        if health.get("response_mode") == "pfsense":
            expected = "pfsense"
    prepared = callback_request(
        update,
        cfg["callback_secret"],
        language=cfg.get("language", "vi"),
        dry_run_required=require_dry_run,
        expected_response_mode=expected,
    )
    request = Request(
        cfg["agent_url"] + "/api/v1/integrations/telegram",
        data=prepared["body"].encode(),
        headers=prepared["headers"],
    )
    try:
        result = read_json(request, timeout=60)
    except HTTPError as error:
        if error.code not in {400, 403, 404, 409, 422}:
            raise
        # Transport-level errors lack a trusted reply destination. The caller supplies the verified chat.
        return {"error": {"code": error.code, "message": "AgentSOC rejected the request."}}
    if not isinstance(result, dict):
        raise ValueError("Invalid AgentSOC response")
    return result


def object_value(value):
    return value if isinstance(value, dict) else {}


def event_sender(update):
    if "callback_query" in update:
        cb = object_value(update["callback_query"])
        message = object_value(cb.get("message"))
        return object_value(cb.get("from")), object_value(message.get("chat")), cb
    message = object_value(update.get("message"))
    return object_value(message.get("from")), object_value(message.get("chat")), None


def ack(callback_id, text):
    return "answerCallbackQuery", {"callback_query_id": callback_id, "text": text[:190], "show_alert": False}


def send(chat_id, text):
    return "sendMessage", {"chat_id": chat_id, "text": text[:3500]}


def legacy_controls(chat_id, result):
    """Keep the older pending-list controls for eligible, versioned human dry-run proposals."""
    facts = result.get("facts")
    if not isinstance(facts, list):
        return
    for fact in facts[:10]:
        fact = object_value(fact)
        p = object_value(fact.get("proposal"))
        run = p.get("run_id")
        automatic = object_value(p.get("automation"))
        if (
            p.get("eligible") is not True
            or p.get("mode") != "dry-run"
            or automatic.get("handled") is True
            or run != p.get("id")
            or not isinstance(run, str)
            or not re.fullmatch(r"[a-f0-9]{32}", run)
            or not isinstance(fact.get("incident_id"), str)
        ):
            continue
        yield (
            "sendMessage",
            {
                "chat_id": chat_id,
                "text": f"AgentSOC {fact['incident_id']} · dry-run\nProposal {run}",
                "reply_markup": {
                    "inline_keyboard": [
                        [
                            {"text": "Approve", "callback_data": "as:a:" + run},
                            {"text": "Ignore", "callback_data": "as:i:" + run},
                        ]
                    ]
                },
            },
        )


def response_operations(
    chat_id, update_id, callback_id, result, command, require_dry_run, *, live_enabled=False
):
    # Successful AgentSOC replies are correlated to the exact signed update and chat.
    expected = {"chat_id": chat_id, "update_id": str(update_id), "callback_query_id": callback_id}
    if (result.keys() & expected.keys() or "error" not in result) and any(
        result.get(key) != value for key, value in expected.items()
    ):
        raise ValueError("AgentSOC reply identity does not match the update")
    action = result.get("copilot_action")
    if (
        isinstance(action, dict)
        and action.get("status") == "prepared"
        and (
            action.get("mode") not in (("dry-run", "pfsense") if live_enabled else ("dry-run",))
            or action.get("blocked") is not False
            or action.get("decision_source") != "human"
            or action.get("approval_policy") not in ("standard", "manual_analyst")
            or result.get("confirmation_decision") not in (None, "approve", "reject")
            or not isinstance(action.get("id"), str)
            or not re.fullmatch(r"[a-f0-9]{32}", action["id"])
        )
    ):
        result = {"error": {"message": "This preview is unavailable through the dry-run poller."}}
    if require_dry_run and "error" not in result:
        outcome = action if isinstance(action, dict) else result if "status" in result else None
        if outcome and (outcome.get("mode") != "dry-run" or outcome.get("blocked") is not False):
            result = {"error": {"message": "Verify the response outcome in AgentSOC."}}
    supported = True
    try:
        body = query_reply({**result, "chat_id": chat_id})
        body["text"] = body["text"].strip() or "No reply returned by AgentSOC."
    except (KeyError, ValueError, TypeError, AttributeError):
        supported = False
        body = {"chat_id": chat_id, "text": "AgentSOC returned an unsupported reply."}
    operations = []
    if callback_id:
        operations.append(
            ack(
                callback_id,
                body["text"]
                if "error" in result or not supported
                else (
                    "Preview opened for review."
                    if isinstance(action, dict) and action.get("status") == "prepared"
                    else "Context opened."
                    if "incident_workflow" in result or "manual_prompt" in result
                    else "Decision receipt recorded."
                ),
            )
        )
    operations.append(("sendMessage", body))
    if supported and "error" not in result:
        operations.extend(send(chat_id, part) for part in evidence_followups(result))
    if command in READ_LIST_COMMANDS and "error" not in result:
        operations.extend(legacy_controls(chat_id, result))
    return operations


def process(cfg, update):
    sender, chat, cb = event_sender(update)
    uid, chat_id = str(sender.get("id", "")), str(chat.get("id", ""))
    callback_id = cb.get("id") if cb is not None else None
    if not isinstance(callback_id, str) or not 1 <= len(callback_id) <= 128:
        callback_id = None
    if uid not in cfg["users"] or uid != chat_id or chat.get("type") != "private" or sender.get("is_bot"):
        LOG.warning("Rejected unauthorized or non-private update")
        return [ack(callback_id, "Use an authorized private chat.")] if callback_id else []
    command = ""
    if cb is not None:
        data = cb.get("data")
        if not callback_id or not isinstance(data, str) or not CALLBACK_PATTERN.fullmatch(data):
            return [ack(callback_id, "Invalid response button.")] if callback_id else []
    else:
        content = object_value(update.get("message")).get("text")
        if not isinstance(content, str) or not content.strip():
            return []
        if len(content) > 2000:
            return [send(chat_id, "Use at most 2,000 characters.")]
        # The backend owns the command list and returns structured errors for unknown commands.
        command = content.split()[0].split("@", 1)[0].lower()
    legacy = (cb is not None and cb.get("data", "").startswith("as:")) or command in {
        "/approve",
        "/ignore",
        "/reject",
    }
    read_control = cb is not None and data.startswith(("tw:a:", "tw:e:", "tw:r:", "tw:l:"))
    response_control = (
        (cb is not None and not read_control)
        or command in RESPONSE_COMMANDS
        or justification_reply(object_value(update.get("message"))) is not None
    )
    require_dry_run = response_control and (legacy or cfg.get("live_response_enabled") is not True)
    if require_dry_run:
        try:
            available = dry_run_available(cfg)
        except (OSError, ValueError):
            available = False
        if not available:
            text = "Telegram response controls require AgentSOC dry-run."
            return [ack(callback_id, text)] if callback_id else [send(chat_id, text)]
    if response_control and not require_dry_run:
        try:
            health = read_json(cfg["agent_url"] + "/health", timeout=8)
            ready = health.get("response_mode") == "dry-run" or (
                health.get("response_mode") == "pfsense"
                and health.get("pfsense_enforcement", {}).get("live_available") is True
            )
        except (OSError, ValueError, AttributeError):
            ready = False
        if not ready:
            text = "Telegram response controls unavailable: verify worker, acceptance and broker readiness."
            return [ack(callback_id, text)] if callback_id else [send(chat_id, text)]
    result = agent(cfg, update, require_dry_run=require_dry_run)
    return response_operations(
        chat_id,
        update["update_id"],
        callback_id,
        result,
        command,
        require_dry_run,
        live_enabled=cfg.get("live_response_enabled") is True,
    )


def read_offset(path):
    if not path.exists():
        return 0
    offset = int(path.read_text(encoding="ascii").strip())
    if offset < 0:
        raise ValueError("Invalid Telegram offset")
    return offset


def save_offset(path, value):
    tmp = path.with_suffix(".tmp")
    with tmp.open("w", encoding="ascii") as target:
        target.write(str(value) + "\n")
        target.flush()
        os.fsync(target.fileno())
    os.replace(tmp, path)


def poll_once(cfg, current, path):
    updates = telegram(
        cfg,
        "getUpdates",
        {
            "offset": current,
            "timeout": 25,
            "limit": 25,
            "allowed_updates": ["message", "callback_query"],
        },
        timeout=40,
    )
    if not isinstance(updates, list) or any(
        not isinstance(item, dict) or type(item.get("update_id")) is not int or item["update_id"] < 0
        for item in updates
    ):
        raise ValueError("Invalid Telegram update batch")
    for update in sorted(updates, key=lambda item: item["update_id"]):
        uid = update["update_id"]
        if uid < current:
            continue
        operations = process(cfg, update)
        current = uid + 1
        # Persist the checkpoint before sending. An ambiguous Telegram reply is never replayed automatically.
        save_offset(path, current)
        for method, payload in operations:
            try:
                telegram(cfg, method, payload)
            except (HTTPError, URLError, OSError, ValueError, RuntimeError):
                LOG.warning("Telegram %s receipt unavailable", method)
    return current


def main():
    import fcntl

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    cfg = load_config()
    path = offset_path()
    with path.with_suffix(".lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit("Telegram polling offset is already in use") from None
        while True:
            try:
                poll_once(cfg, read_offset(path), path)
            except (HTTPError, URLError, OSError, ValueError, RuntimeError, KeyError, TypeError) as exc:
                LOG.warning("Polling or dispatch failed: %s", type(exc).__name__)
                time.sleep(5)


if __name__ == "__main__":
    main()
