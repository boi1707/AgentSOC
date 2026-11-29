#!/usr/bin/env python3
"""AgentSOC outbound notification gateway for Shuffle.

Receives only authenticated AgentSOC envelopes from Shuffle, queues messages
in SQLite, sends eligible and response events to two private Telegram chats,
and coalesces review-only alerts into a low-noise digest.

Uses read-only AgentSOC bridge helper; it never executes mitigations.
"""

import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import sqlite3
import threading
import time
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, Request, build_opener

from integrations.shuffle.agentsoc_bridge import notification_requests, notification_text
from integrations.shuffle.lifecycle import advance, delivery_context, position, restore_current

CONFIG_PATH = os.environ.get("NOTIFY_CONFIG", "/etc/agentsoc-telegram/notify.json")
BRIDGE_PATH = os.environ.get("BRIDGE_CONFIG", "/etc/agentsoc-telegram/bridge.json")
LOG = logging.getLogger("agentsoc.notify")
EVENT_RE = re.compile(r"^[A-Za-z0-9:._-]{1,150}$")
CASE_RE = re.compile(r"^[A-Za-z0-9:._-]{1,150}$")
RUN_RE = re.compile(r"^[a-f0-9]{32}$")
MAX_BYTES = 65536
LIVE_STATES = {
    "response.queued": {"pending_execution": ("approve", "not_verified")},
    "response.completed": {
        "runtime_block_verified": ("approve", "runtime_verified"),
        "block_failed": ("approve", "not_verified"),
        "action_unknown": ("approve", "not_verified"),
        "rejected": ("reject", "not_verified"),
    },
    "response.expired": {"unblock_pending": ("approve", "not_verified")},
    "response.unblock.completed": {
        "runtime_unblock_verified": ("approve", "runtime_verified"),
        "unblock_retained": ("approve", "not_verified"),
        "unblock_failed": ("approve", "not_verified"),
    },
    "response.reconciliation_required": {"reconciliation_required": ("approve", "not_verified")},
}
DRY_RUN_STATES = {
    "dry_run": "approve",
    "action_unknown": "approve",
    "block_failed": "approve",
    "rejected": "reject",
}
POLICY_AUTH = {
    "authorization": "policy",
    "actor": "service:automatic-response",
    "policy_id": "lab-containment-v1",
}


class BadEvent(ValueError):
    pass


def read_config():
    with open(CONFIG_PATH, encoding="utf-8") as f:
        notify = json.load(f, object_pairs_hook=unique_object, parse_constant=invalid_constant)
    with open(BRIDGE_PATH, encoding="utf-8") as f:
        bridge = json.load(f, object_pairs_hook=unique_object, parse_constant=invalid_constant)
    if not isinstance(notify, dict) or not isinstance(bridge, dict):
        raise RuntimeError("Expected configuration objects")
    key = notify.get("ingress_key")
    if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_-]{48,512}", key):
        raise RuntimeError("Invalid notification ingress key")
    users = bridge.get("users")
    ids = list(users) if isinstance(users, dict) else []
    if len(ids) != 2 or not all(re.fullmatch(r"[1-9][0-9]{0,29}", i) for i in ids):
        raise RuntimeError("Expected two private-chat recipients")
    token = bridge.get("token")
    if not isinstance(token, str) or not re.fullmatch(r"[0-9]+:[A-Za-z0-9_-]+", token):
        raise RuntimeError("Missing Telegram bot token")
    port = notify.get("port")
    staging = os.environ.get("AGENTSOC_RC_STAGING") == "1"
    if staging and key == bridge.get("callback_secret"):
        raise RuntimeError("Staging notification ingress and callback secrets must be independent")
    host = "127.0.0.1" if staging else "10.8.0.1"
    if (
        notify.get("bind_host") != host
        or type(port) is not int
        or not 1024 <= port <= 65535
        or staging
        and port != 8788
    ):
        raise RuntimeError("Expected the fixed staging loopback or private WireGuard listener")
    notify["token"] = token
    notify["chats"] = ids
    notify["db_path"] = (
        "/var/lib/agentsoc-rc/gateway/notification.sqlite3"
        if staging
        else "/var/lib/agentsoc-telegram/notification.sqlite3"
    )
    notify.setdefault("digest_seconds", 120)
    notify.setdefault("digest_cooldown_seconds", 180)
    if (
        type(notify["digest_seconds"]) is not int
        or not 60 <= notify["digest_seconds"] <= 3600
        or type(notify["digest_cooldown_seconds"]) is not int
        or not 0 <= notify["digest_cooldown_seconds"] <= 3600
    ):
        raise RuntimeError("Invalid digest window")
    return notify


@contextmanager
def database(path):
    db = sqlite3.connect(path, timeout=20)
    db.row_factory = sqlite3.Row
    try:
        db.execute("PRAGMA busy_timeout=20000")
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def init_db(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with database(path) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS events (
          event_id TEXT PRIMARY KEY,
          digest TEXT NOT NULL,
          kind TEXT NOT NULL,
          payload TEXT NOT NULL,
          received REAL NOT NULL,
          review_state TEXT NOT NULL DEFAULT 'none')""")
        db.execute("""CREATE TABLE IF NOT EXISTS deliveries (
          event_id TEXT NOT NULL,
          chat_id TEXT NOT NULL,
          body TEXT NOT NULL,
          status TEXT NOT NULL,
          created REAL NOT NULL,
          available REAL NOT NULL DEFAULT 0,
          attempts INTEGER NOT NULL DEFAULT 0,
          message_id TEXT,
          error_code TEXT,
          PRIMARY KEY(event_id,chat_id))""")
        db.execute(
            "CREATE TABLE IF NOT EXISTS lifecycle_current(scope TEXT PRIMARY KEY,payload TEXT NOT NULL)"
        )
        db.execute(
            "CREATE TABLE IF NOT EXISTS lifecycle_ordering(scope TEXT PRIMARY KEY,payload TEXT NOT NULL)"
        )
        columns = {r[1] for r in db.execute("PRAGMA table_info(deliveries)")}
        if "lifecycle_scope" not in columns:
            db.execute("ALTER TABLE deliveries ADD COLUMN lifecycle_scope TEXT")
        # Rebuild independent producer authority from immutable events, including ledgers written by older gateways.
        for row in db.execute("SELECT event_id,payload FROM events ORDER BY event_id").fetchall():
            event = json.loads(row["payload"])
            pos = position(event)
            if pos:
                advance(db, event)
                db.execute(
                    "UPDATE deliveries SET lifecycle_scope=? WHERE event_id=?", (pos[0], row["event_id"])
                )
        restore_current(db)
        db.execute("CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        # If process crashed after Telegram accepted a send, don't blindly resend.
        db.execute(
            "UPDATE deliveries SET status='unknown', error_code='restart_during_send' WHERE status='sending'"
        )


def valid_time(value):
    return type(value) in (int, float) and 0 < value <= 253402300799


def validate_proposal(event):
    priority = event.get("priority")
    if type(priority) is not int or not 0 <= priority <= 15:
        raise BadEvent("Invalid Wazuh level")
    prop = event.get("proposal")
    if priority < 8 and "proposal" not in event:
        return None, "filtered"  # Minimal legacy offline health probe.
    if not isinstance(prop, dict) or type(prop.get("eligible")) is not bool:
        raise BadEvent("Missing proposal eligibility")
    if not isinstance(prop.get("id"), str) or not EVENT_RE.fullmatch(prop["id"]):
        raise BadEvent("Invalid proposal ID")
    rid = prop.get("run_id")
    if rid is not None and (not isinstance(rid, str) or not RUN_RE.fullmatch(rid)):
        raise BadEvent("Invalid proposal run ID")
    if prop.get("mode") not in ("dry-run", "pfsense") or ("blocked" in prop and prop["blocked"] is not False):
        raise BadEvent("Unsupported proposal mode or state")
    if (
        not valid_time(prop.get("expires"))
        or not isinstance(prop.get("evidence_ids"), list)
        or any(not isinstance(ref, str) or len(ref) > 256 for ref in prop["evidence_ids"])
    ):
        raise BadEvent("Invalid proposal metadata")
    if prop.get("source_ip") is not None and not isinstance(prop["source_ip"], str):
        raise BadEvent("Invalid proposal source")
    if "automation" in prop:
        auto = prop["automation"]
        if (
            not isinstance(auto, dict)
            or any(type(auto.get(flag)) is not bool for flag in ("eligible", "handled"))
            or not isinstance(auto.get("reason"), str)
            or not re.fullmatch(r"[a-z][a-z0-9_]{0,99}", auto["reason"])
            or auto["handled"]
        ):
            raise BadEvent("Invalid policy review metadata")
    if prop["eligible"] and (
        prop["id"] != rid or event.get("verdict") != "attack" or prop["mode"] != "dry-run"
    ):
        raise BadEvent("Eligible proposal has invalid run, verdict or mode")
    if priority < 8:
        return None, "filtered"
    if not prop["eligible"]:
        return (event, []), "review"
    return (event, format_event(event)), "actionable"


def validate_response(event):
    mode, kind = event.get("mode"), event["event"]
    status, decision = event.get("status"), event.get("decision")
    if not isinstance(status, str) or not isinstance(decision, str):
        raise BadEvent("Invalid response status or decision type")
    if event.get("blocked") is not False or any(
        field in event and event[field] is not False for field in ("traffic_verified", "simulated")
    ):
        raise BadEvent("Unsupported traffic or simulation claim")
    if "action_id" in event or mode == "pfsense":
        action_id = event.get("action_id")
        if type(action_id) is not int or action_id <= 0:
            raise BadEvent("Invalid action ID")
    if "completed_at" in event and not valid_time(event["completed_at"]):
        raise BadEvent("Invalid event timestamp")
    target = event.get("ip")
    if target is not None:
        try:
            if not isinstance(target, str):
                raise ValueError
            ipaddress.IPv4Address(target)
        except ValueError:
            raise BadEvent("Invalid response source") from None
    if decision == "reject" and target is not None:
        raise BadEvent("Rejected response has a source")
    if "lifecycle_sequence" in event or "lifecycle_scope" in event:
        if (
            type(event.get("lifecycle_sequence")) is not int
            or event["lifecycle_sequence"] <= 0
            or event.get("lifecycle_scope") != f"action:{event.get('action_id')}"
        ):
            raise BadEvent("Invalid producer lifecycle order")
    if mode == "pfsense":
        verification = event.get("verification_status")
        if (
            event.get("traffic_verified") is not False
            or (decision == "approve" and target is None)
            or LIVE_STATES[kind].get(status) != (decision, verification)
        ):
            raise BadEvent("Invalid pfSense lifecycle state")
    elif mode == "dry-run":
        if (
            kind != "response.completed"
            or DRY_RUN_STATES.get(status) != decision
            or event.get("verification_status", "not_verified") != "not_verified"
        ):
            raise BadEvent("Invalid dry-run result state")
    else:
        raise BadEvent("Unsupported response mode")
    if POLICY_AUTH.keys() & event.keys() and (
        decision != "approve" or any(event.get(key) != value for key, value in POLICY_AUTH.items())
    ):
        raise BadEvent("Invalid policy authorization metadata")


def format_event(event):
    try:
        deliveries = notification_requests(event)
    except (ValueError, TypeError, KeyError) as exc:
        raise BadEvent("Invalid notification envelope") from exc
    if event.get("authorization") == "policy":
        for item in deliveries:
            # The PR #18 formatter predates policy metadata. Keep compatibility with both formatter revisions.
            item["body"]["text"] = item["body"]["text"].replace(
                "\nDecision: approve\n", f"\nAutomatic response · {event['policy_id']}\n", 1
            )
    return deliveries


def validate_event(payload, cfg):
    if not isinstance(payload, dict):
        raise BadEvent("JSON object required")
    kind, event_id, case = payload.get("event"), payload.get("event_id"), payload.get("case_id")
    if not isinstance(kind, str) or (kind != "proposal.created" and kind not in LIVE_STATES):
        raise BadEvent("Unsupported event type")
    if not isinstance(event_id, str) or not EVENT_RE.fullmatch(event_id) or event_id.startswith("digest:"):
        raise BadEvent("Invalid event ID")
    if not isinstance(case, str) or not CASE_RE.fullmatch(case):
        raise BadEvent("Invalid case ID")
    if "schema_version" in payload and (
        type(payload["schema_version"]) is not int or payload["schema_version"] != 1
    ):
        raise BadEvent("Unsupported event schema version")
    recipients = payload.get("notification_recipients", [])
    if not isinstance(recipients, list) or any(not isinstance(chat, str) for chat in recipients):
        raise BadEvent("Invalid recipient list")
    event = dict(payload)
    event["notification_recipients"] = cfg["chats"]  # Never let upstream pick arbitrary chats.
    if kind == "proposal.created":
        if POLICY_AUTH.keys() & event.keys() or any(
            field in event and event[field] is not False
            for field in ("blocked", "traffic_verified", "simulated")
        ):
            raise BadEvent("Proposal cannot carry a response outcome or policy decision")
        return validate_proposal(event)
    validate_response(event)
    return (event, format_event(event)), "result"


def ingest(path, cfg, payload):
    prepared, kind = validate_event(payload, cfg)
    if prepared is None:
        with database(path) as db:
            if db.execute("SELECT 1 FROM events WHERE event_id=?", (payload["event_id"],)).fetchone():
                raise BadEvent("Event ID collision with changed content")
        return {"success": True, "accepted": False, "reason": kind}
    event, items = prepared
    try:
        canonical = json.dumps(
            event, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False
        )
        canonical_bytes = canonical.encode()
    except (ValueError, TypeError, UnicodeError):
        raise BadEvent("Unsupported JSON content") from None
    digest = hashlib.sha256(canonical_bytes).hexdigest()
    now = time.time()
    with database(path) as db:
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT digest FROM events WHERE event_id=?", (event["event_id"],)).fetchone()
        if prior:
            if prior["digest"] != digest:
                raise BadEvent("Event ID collision with changed content")
            return {"success": True, "accepted": True, "duplicate": True}
        db.execute(
            "INSERT INTO events(event_id,digest,kind,payload,received,review_state) VALUES(?,?,?,?,?,?)",
            (event["event_id"], digest, kind, canonical, now, "pending" if kind == "review" else "none"),
        )
        advance(db, event)
        for item in items:
            db.execute(
                """INSERT INTO deliveries(event_id,chat_id,body,status,created,available)
                          VALUES(?,?,?,?,?,?)""",
                (
                    item["event_id"],
                    item["chat_id"],
                    json.dumps(item["body"], ensure_ascii=False, separators=(",", ":")),
                    "pending",
                    now,
                    now,
                ),
            )
        pos = position(event)
        if pos:
            db.execute(
                "UPDATE deliveries SET lifecycle_scope=? WHERE event_id=?", (pos[0], event["event_id"])
            )
    return {"success": True, "accepted": True, "kind": kind, "queued": len(items)}


def summarize(events):
    critical = sum(int(e["priority"]) >= 15 for e in events)
    high = sum(12 <= int(e["priority"]) < 15 for e in events)
    medium = len(events) - critical - high
    lines = [
        "AgentSOC - BAN TONG HOP CAN REVIEW",
        f"{len(events)} incident Wazuh level >= 8 (Critical {critical}, High {high}, Medium {medium}).",
        "Chua du dieu kien phan ung tu dong; KHONG co nut Approve.",
        "Chi tiet va AI: /pending hoac /review 24h",
        "",
    ]
    for idx, e in enumerate(sorted(events, key=lambda o: -int(o["priority"]))[:8], 1):
        reason = " ".join(str(e.get("explanation") or "Chua co giai thich").split())[:170]
        verdict = str(e.get("verdict") or "review")[:25]
        lines.append(f"{idx}. Level {e['priority']}, {e['case_id']}, {verdict}")
        lines.append("AI: " + reason)
    if len(events) > 8:
        lines.append(f"... va {len(events) - 8} incident khac. Xem /pending.")
    return "\n".join(lines)[:3900]


def queue_digest(path, cfg):
    now = time.time()
    with database(path) as db:
        db.execute("BEGIN IMMEDIATE")
        first = db.execute("""SELECT MIN(received) as oldest FROM events
                              WHERE review_state='pending' """).fetchone()["oldest"]
        if first is None:
            return 0
        peek = db.execute(
            "SELECT payload FROM events WHERE review_state='pending' ORDER BY received LIMIT 25"
        ).fetchall()
        has_critical = any(int(json.loads(r["payload"])["priority"]) >= 15 for r in peek)
        # Critical review events get a short 15s aggregation window; other reviews 2 minutes.
        quiet_window = 15 if has_critical else float(cfg["digest_seconds"])
        if now - first < quiet_window:
            return 0
        prev = db.execute("SELECT value FROM state WHERE key='last_review_digest'").fetchone()
        if prev and now - float(prev["value"]) < float(cfg["digest_cooldown_seconds"]):
            return 0
        rows = db.execute("""SELECT event_id,payload FROM events
                             WHERE review_state='pending' ORDER BY received LIMIT 25""").fetchall()
        event_ids = [r["event_id"] for r in rows]
        evs = [json.loads(r["payload"]) for r in rows]
        text = summarize(evs)
        batch_id = "digest:" + hashlib.sha256("|".join(event_ids).encode()).hexdigest()[:32]
        for chat in cfg["chats"]:
            msg = {"chat_id": chat, "text": text}
            db.execute(
                """INSERT OR IGNORE INTO deliveries(event_id,chat_id,body,status,created,available)
                          VALUES(?,?,?,?,?,?)""",
                (batch_id, chat, json.dumps(msg, ensure_ascii=False), "pending", now, now),
            )
        db.executemany("UPDATE events SET review_state='queued' WHERE event_id=?", ((i,) for i in event_ids))
        db.execute("INSERT OR REPLACE INTO state(key,value) VALUES('last_review_digest',?)", (str(now),))
        return len(event_ids)


def claim_delivery(path):
    with database(path) as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute(
            """SELECT d.event_id,d.chat_id,d.body FROM deliveries d
                            WHERE d.status='pending' AND d.available<=?
                              AND NOT EXISTS(SELECT 1 FROM deliveries busy
                                WHERE busy.status='sending' AND busy.chat_id=d.chat_id
                                AND busy.lifecycle_scope=d.lifecycle_scope)
                            ORDER BY d.created, d.event_id, d.chat_id LIMIT 1""",
            (time.time(),),
        ).fetchone()
        if row is None:
            return None
        db.execute(
            "UPDATE deliveries SET status='sending',attempts=attempts+1 WHERE event_id=? AND chat_id=? AND status='pending'",
            (row["event_id"], row["chat_id"]),
        )
        item = dict(row)
        stored = db.execute("SELECT payload FROM events WHERE event_id=?", (row["event_id"],)).fetchone()
        if stored:
            event = json.loads(stored[0])
            pos = position(event)
            current = (
                db.execute("SELECT payload FROM lifecycle_current WHERE scope=?", (pos[0],)).fetchone()
                if pos
                else None
            )
            if current:
                body = json.loads(item["body"])
                body["text"] = notification_text({**event, **delivery_context(event, json.loads(current[0]))})
                item["body"] = json.dumps(body, ensure_ascii=False)
                db.execute(
                    "UPDATE deliveries SET body=? WHERE event_id=? AND chat_id=?",
                    (item["body"], row["event_id"], row["chat_id"]),
                )
        return item


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


TELEGRAM_OPENER = build_opener(NoRedirect)


def telegram_send(cfg, body):
    url = "https://api.telegram.org/bot" + cfg["token"] + "/sendMessage"
    req = Request(
        url,
        data=json.dumps(body, ensure_ascii=False).encode(),
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    with TELEGRAM_OPENER.open(req, timeout=15) as resp:
        result = json.load(resp)
    details = result.get("result") if isinstance(result, dict) and result.get("ok") is True else None
    message_id = details.get("message_id") if isinstance(details, dict) else None
    if type(message_id) is not int or message_id <= 0:
        raise RuntimeError("Telegram acceptance was not confirmed")
    return message_id


def finish_delivery(path, item, status, message_id=None, error_code=None, retry_sec=0):
    with database(path) as db:
        db.execute(
            """UPDATE deliveries SET status=?,message_id=?,error_code=?,available=?
                      WHERE event_id=? AND chat_id=? AND status='sending' """,
            (
                status,
                str(message_id) if message_id else None,
                error_code,
                time.time() + retry_sec,
                item["event_id"],
                item["chat_id"],
            ),
        )


def dispatch_one(path, cfg):
    item = claim_delivery(path)
    if item is None:
        return False
    try:
        body = json.loads(item["body"])
        if (
            item["chat_id"] not in cfg["chats"]
            or not isinstance(body, dict)
            or body.get("chat_id") != item["chat_id"]
        ):
            finish_delivery(path, item, "failed", error_code="recipient_not_allowed")
            return True
        mid = telegram_send(cfg, body)
        finish_delivery(path, item, "delivered", message_id=mid)
    except HTTPError as exc:
        if exc.code == 429:
            finish_delivery(path, item, "pending", error_code="rate_limited", retry_sec=60)
        elif 400 <= exc.code < 500 and exc.code != 408:
            finish_delivery(path, item, "failed", error_code="HTTP" + str(exc.code))
        else:
            # 5xx may represent a message sent with its acknowledgement lost.
            finish_delivery(path, item, "unknown", error_code="uncertain_HTTP" + str(exc.code))
        LOG.warning("Telegram delivery outcome: HTTP %s", exc.code)
    except (URLError, OSError, ValueError, RuntimeError) as exc:
        finish_delivery(path, item, "unknown", error_code=type(exc).__name__)
        LOG.warning("Telegram delivery unknown: %s", type(exc).__name__)
    return True


def queue_loop(path, cfg):
    while True:
        try:
            queue_digest(path, cfg)
            if dispatch_one(path, cfg):
                time.sleep(0.5)
            else:
                time.sleep(3)
        except Exception as exc:
            LOG.error("Queue loop: %s", type(exc).__name__)
            time.sleep(5)


def unique_object(items):
    obj = dict(items)
    if len(obj) != len(items):
        raise BadEvent("Duplicate JSON field")
    return obj


def invalid_constant(value):
    raise BadEvent("Non-finite JSON number")


class Handler(BaseHTTPRequestHandler):
    server_version = "AgentSOCNotify/1.0"

    def setup(self):
        self.request.settimeout(10)
        super().setup()

    def do_GET(self):
        if self.path != "/health":
            return self.reply(404, {"error": "Not found"})
        counts = {}
        with database(self.server.db_path) as db:
            for r in db.execute("SELECT status,COUNT(*) n FROM deliveries GROUP BY status"):
                counts[r["status"]] = r["n"]
        self.reply(200, {"status": "ok", "queue": counts})

    def do_POST(self):
        if self.path != "/notify":
            return self.reply(404, {"error": "Not found"})
        actual = self.headers.get("X-AgentSOC-Notify-Key", "")
        if not hmac.compare_digest(actual.encode(), self.server.cfg["ingress_key"].encode()):
            return self.reply(401, {"error": "Unauthorized"})
        if self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower() != "application/json":
            return self.reply(415, {"error": "application/json required"})
        lengths = self.headers.get_all("Content-Length", [])
        if (
            self.headers.get("Transfer-Encoding") is not None
            or len(lengths) != 1
            or not re.fullmatch(r"[0-9]{1,7}", lengths[0])
        ):
            return self.reply(400, {"error": "Bad length"})
        length = int(lengths[0])
        if length <= 0 or length > MAX_BYTES:
            return self.reply(413, {"error": "Invalid length"})
        try:
            raw = self.rfile.read(length)
            if len(raw) != length:
                return self.reply(400, {"error": "Incomplete body"})
            payload = json.loads(raw, object_pairs_hook=unique_object, parse_constant=invalid_constant)
            result = ingest(self.server.db_path, self.server.cfg, payload)
        except TimeoutError:
            return self.reply(408, {"error": "Body timeout"})
        except (json.JSONDecodeError, UnicodeDecodeError, RecursionError):
            return self.reply(422, {"error": "Invalid JSON"})
        except BadEvent as exc:
            return self.reply(422, {"error": str(exc)[:160]})
        except ValueError:
            return self.reply(422, {"error": "Invalid JSON"})
        except sqlite3.Error:
            return self.reply(503, {"error": "Queue unavailable"})
        self.reply(200, result)

    def reply(self, code, content):
        raw = json.dumps(content, ensure_ascii=False, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, fmt, *args):
        # Do not log requests or header values, which may contain credentials.
        LOG.info(
            "HTTP %s %s", self.command, self.path if self.path in {"/health", "/notify"} else "unmatched"
        )


def main():
    import fcntl

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    cfg = read_config()
    path = Path(cfg["db_path"])
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.with_suffix(".lock").open("a") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise SystemExit("Notification delivery ledger is already in use") from None
        with ThreadingHTTPServer((cfg["bind_host"], cfg["port"]), Handler) as server:
            init_db(path)
            server.db_path = path
            server.cfg = cfg
            worker = threading.Thread(target=queue_loop, args=(path, cfg), daemon=True)
            worker.start()
            LOG.info(
                "Notification gateway listening on private WireGuard address; chats=%s", len(cfg["chats"])
            )
            server.serve_forever(poll_interval=0.5)


if __name__ == "__main__":
    main()
