"""Incident investigation and human review in a signed, private Telegram conversation."""

import hashlib
import hmac
import json
import re
import time

from fastapi import HTTPException

from . import copilot, copilot_actions, response_review, telegram_response
from .assistant import Question, addresses, folded, object_value, text

POLICIES = ("standard", "manual_analyst")
READ_OPERATIONS = {"a", "e", "r", "l"}
CONTROL_TTL = 900
MENU_SIZE = 8
CALLBACK = re.compile(r"tw:([aeprlsmvj]):([a-f0-9]{32}):([a-f0-9]{8}):([a-f0-9]{16})")
ACCESS = """
    SELECT i.*,t.title AS conversation_title FROM assistant_action_intents i
    JOIN assistant_threads t ON t.id=i.thread_id AND t.owner=? AND t.archived=0
    JOIN telegram_conversation_access g ON g.thread_id=t.id AND g.owner=t.owner
    WHERE g.user_id=? AND g.chat_id=? AND i.case_id=?
      AND t.incident_id=i.case_id
"""


def natural_request(message):
    command = folded(message).strip(" .!?")
    if copilot.prepare_requested(command) or command == "prepare temporary containment":
        if not (copilot.IPV4.search(message) or copilot.IPV6.search(message)):
            return "p"
    if re.fullmatch(
        r"(?:analy[sz]e|review|investigate) (?:(?:the )?latest|this|the current) incident"
        r"|(?:phan tich|kiem tra|ra soat) su co (?:moi nhat|nay|hien tai)",
        command,
    ):
        return "a"
    return None


def context_id(db, owner, tid, message, cid):
    thread = copilot.owned(db, owner, tid, active=True)
    if cid:
        return cid
    if re.search(r"\b(?:latest incident|su co moi nhat)\b", folded(message)):
        row = db.execute("SELECT id FROM cases ORDER BY created DESC,id LIMIT 1").fetchone()
        return row["id"] if row else None
    return thread["incident_id"]


def button(settings, payload, owner, tid, operation, reference, *, issued=None):
    issued = int(time.time()) if issued is None else issued
    prefix = f"tw:{operation}:{reference}:{issued:08x}"
    mode = None if operation in READ_OPERATIONS else (payload.expected_response_mode or "dry-run")
    binding = json.dumps([prefix, owner, payload.user_id, payload.chat_id, tid, mode], separators=(",", ":"))
    signature = hmac.new(settings.shuffle_callback_secret.encode(), binding.encode(), hashlib.sha256)
    return prefix + ":" + signature.hexdigest()[:16]


def check_button(settings, payload, owner, tid, data):
    parsed = CALLBACK.fullmatch(data)
    if parsed:
        op, reference, stamp, _ = parsed.groups()
        issued = int(stamp, 16)
        expected = button(settings, payload, owner, tid, op, reference, issued=issued)
        if 0 <= time.time() - issued < CONTROL_TTL and hmac.compare_digest(expected, data):
            return op, reference
    raise HTTPException(
        409, "This control has expired or the conversation changed. Analyze the incident again"
    )


def workflow_controls(settings, payload, owner, tid, cid):
    if not re.fullmatch(r"[a-f0-9]{32}", cid):
        return {}
    return {
        key: button(settings, payload, owner, tid, op, cid)
        for key, op in (("analyze", "a"), ("evidence", "e"), ("refresh", "r"), ("lifecycle", "l"))
    }


def investigation(db, repo, settings, cid):
    row = db.execute("SELECT * FROM cases WHERE id=?", (cid,)).fetchone()
    if not row:
        raise HTTPException(404, "Incident not found")
    case = repo.decode(row)
    run = db.execute(
        """SELECT * FROM runs WHERE case_id=? AND status='completed' AND finished IS NOT NULL AND replay=0
           ORDER BY (id IS ?) DESC,finished DESC,id LIMIT 1""",
        (cid, case["latest_run_id"]),
    ).fetchone()
    verdict = object_value(run["verdict"]) if run else {}
    snapshot = object_value(run["evidence"]) if run else {}
    alerts = snapshot.get("alerts", [])
    evidence_rows = [
        {
            "id": text(item.get("id"), 100),
            "rule_id": text(item.get("rule"), 60),
            "level": item.get("level"),
            "source": next(iter(addresses([item.get("src_ip")])), None),
            "destination": next(iter(addresses([item.get("dst_ip")])), None),
            "description": copilot.redact(text(item.get("description") or item.get("msg"), 120), settings),
        }
        for item in alerts
        if isinstance(item, dict)
    ]
    limits = []
    if not run:
        limits.append("No completed investigation is available.")
    elif run["id"] != case["latest_run_id"]:
        limits.append(
            "Showing the latest completed investigation. The current investigation is not ready for response."
        )
    if not evidence_rows:
        limits.append("The investigation has no recorded evidence rows.")
    if snapshot.get("dropped_rows"):
        limits.append(
            f"{snapshot['dropped_rows']} evidence rows were omitted from the investigation snapshot."
        )
    if verdict and verdict.get("grounded") != 1:
        limits.append("Stored investigation is not fully grounded in evidence.")
    if isinstance(gaps := verdict.get("missing_data"), list):
        limits.extend(copilot.redact(text(item, 160), settings) for item in gaps[:8] if isinstance(item, str))
    confidence = verdict.get("confidence")
    return {
        "incident_id": cid,
        "run_id": run["id"] if run else None,
        "status": case["status"],
        "workflow_status": case["workflow_status"],
        "verdict": verdict.get("verdict"),
        "confidence": confidence if type(confidence) in (int, float) and 0 <= confidence <= 1 else None,
        "evidence": evidence_rows,
        "source_ips": addresses(item["source"] for item in evidence_rows),
        "destination_ips": addresses(item["destination"] for item in evidence_rows),
        "limitations": limits,
    }


def eligibility(db, repo, settings, cid):
    try:
        case, run = copilot_actions.context(db, repo, settings, cid, time.time())
    except HTTPException as exc:
        return {policy: {"eligible": False, "reason": exc.detail} for policy in POLICIES}, None, {}
    policies, matches = {}, {}
    validate = (
        copilot_actions.live_policy_evidence
        if settings.response_mode == "pfsense"
        else copilot_actions.policy_evidence
    )
    for policy in POLICIES:
        try:
            target, refs = validate(db, case, run, settings, policy)
            copilot_actions.require_unambiguous_source(run, target)
            if settings.response_mode == "pfsense" and not 1 < settings.pfsense_block_ttl <= 86400:
                raise HTTPException(409, "Configured live containment duration is unavailable")
        except HTTPException as exc:
            reason = exc.detail
            if policy == "standard" and case["verdict"].get("verdict") != "attack":
                reason = "Standard approval requires a stored attack verdict."
            elif policy == "standard" and type(confidence := case["verdict"].get("confidence")) in (
                int,
                float,
            ):
                if confidence < settings.confidence:
                    reason = "Stored confidence is below the standard approval threshold."
            policies[policy] = {"eligible": False, "reason": reason}
        else:
            matches[policy] = (target, refs)
            policies[policy] = {"eligible": True, "target": target, "evidence_ids": refs}
    return policies, (case, run), matches


def account_can_review(db, settings, payload, owner):
    try:
        expected = telegram_response.mode(settings, payload)
        copilot_actions.authorized(db, owner)
    except HTTPException as exc:
        return None, exc.detail
    return expected, None


def candidates(db, repo, settings, payload, owner, cid, expected, context, matches, *, intent_id=None):
    rows = db.execute(
        ACCESS
        + """ AND i.run_id=? AND i.mode=? AND i.status='prepared' AND i.expires>?
                     AND (? IS NULL OR i.id=?) ORDER BY i.created DESC,i.id""",
        (
            owner,
            payload.user_id,
            payload.chat_id,
            cid,
            context[1]["id"],
            expected,
            time.time(),
            intent_id,
            intent_id,
        ),
    )
    result = []
    for row in rows:
        if row["policy"] not in matches:
            continue
        data = dict(row)
        title = data.pop("conversation_title")
        action = copilot_actions.preview(data)
        try:
            telegram_response.validate_preview(
                db,
                repo,
                settings,
                owner,
                action,
                expected,
                context=context,
                evidence=matches[row["policy"]],
            )
        except HTTPException:
            continue
        result.append((action, title))
        if len(result) > MENU_SIZE:
            break
    return result


def attach_preview(db, repo, settings, payload, owner, tid, action, result):
    if action["thread_id"] != tid:
        # candidates() checks the original owner and this private chat's prior authorization.
        copilot.set_telegram_thread(db, owner, payload, action["thread_id"])
    telegram_response.grant(repo, settings, payload, owner, action, select=True, db=db)
    return {
        **result,
        "copilot_action": action,
        "workflow_controls": workflow_controls(
            settings, payload, owner, action["thread_id"], action["case_id"]
        ),
    }


def inspect(repo, settings, payload, owner, tid, cid, *, view="a", intent_id=None):
    with repo.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        telegram_response.linked(db, owner, payload, tid)
        thread = copilot.owned(db, owner, tid, active=True)
        if thread["incident_id"] != cid:
            raise HTTPException(409, "Conversation investigation changed. Analyze the incident again")
        workspace = investigation(db, repo, settings, cid)
        result = {
            "incident_workflow": workspace,
            "workflow_controls": workflow_controls(settings, payload, owner, tid, cid),
        }
        workspace["view"] = view
        if view in {"e", "l", "r"}:
            if view in {"l", "r"}:
                items = response_review.listing(
                    repo,
                    settings,
                    owner,
                    cid=cid,
                    limit=3,
                    telegram_chat=(payload.user_id, payload.chat_id),
                    db=db,
                )
                workspace["responses"] = items["items"]
                workspace["response_total"] = items["total"]
            if view != "r":
                return result
        workspace["policies"], context, matches = eligibility(db, repo, settings, cid)
        expected, workspace["control_reason"] = account_can_review(db, settings, payload, owner)
        if intent_id and (not expected or not matches):
            raise HTTPException(409, "Response intent unavailable or no longer eligible")
        if not expected or not matches:
            return result
        previews = candidates(
            db,
            repo,
            settings,
            payload,
            owner,
            cid,
            expected,
            context,
            matches,
            intent_id=intent_id,
        )
        if intent_id and not previews:
            raise HTTPException(409, "Response intent unavailable or no longer eligible")
        if len(previews) == 1:
            return attach_preview(db, repo, settings, payload, owner, tid, previews[0][0], result)
        if previews:
            workspace["choices"] = [
                {
                    "id": action["id"],
                    "title": copilot.redact(title, settings),
                    "target": action["target"],
                    "policy": action["approval_policy"],
                    "created": action["created"],
                    "expires": action["expires"],
                    "callback": button(settings, payload, owner, tid, "v", action["id"]),
                }
                for action, title in previews[:MENU_SIZE]
            ]
            workspace["more_choices"] = len(previews) > MENU_SIZE
            return result
        rid = context[1]["id"]
        if intent_slot_used(db, tid, rid):
            workspace["control_reason"] = (
                "A previous intent for this investigation is unavailable. "
                "Prepare response opens a fresh conversation for review."
            )
            result["workflow_controls"]["prepare"] = button(settings, payload, owner, tid, "p", rid)
        elif view == "p":
            for policy, op in (("standard", "s"), ("manual_analyst", "m")):
                if policy in matches:
                    result["workflow_controls"][policy] = button(settings, payload, owner, tid, op, rid)
        else:
            result["workflow_controls"]["prepare"] = button(settings, payload, owner, tid, "p", rid)
        return result


def analyze(repo, settings, payload, owner, message, *, cid=None, view="a"):
    tid = copilot.telegram_thread(repo, owner, payload)
    with repo.connect() as db:
        cid = context_id(db, owner, tid, message, cid)
    if not cid:
        return {
            "copilot_text": "Choose an incident with /analyze <incident_id> or ask to analyze the latest incident."
        }
    exchange = copilot.ask(
        repo,
        settings,
        owner,
        tid,
        "tg-" + payload.update_id,
        Question(message=message, language=payload.language, incident_id=cid),
        evidence_only=True,
    )
    if not exchange["answer"]:
        return {"copilot_text": "Conversation request is still processing."}
    return {
        **exchange["answer"],
        **inspect(repo, settings, payload, owner, tid, cid, view=view),
        "language": payload.language,
    }


def intent_slot_used(db, tid, rid):
    return (
        db.execute(
            "SELECT 1 FROM assistant_action_intents WHERE thread_id=? AND run_id=?", (tid, rid)
        ).fetchone()
        is not None
    )


def preparation(repo, settings, payload, owner, tid, op, rid, justification=""):
    expected = telegram_response.mode(settings, payload)
    with repo.connect() as db:
        db.execute("BEGIN IMMEDIATE")
        telegram_response.linked(db, owner, payload, tid)
        copilot_actions.authorized(db, owner)
        thread = copilot.owned(db, owner, tid, active=True)
        cid = thread["incident_id"]
        if (
            not cid
            or not db.execute("SELECT 1 FROM cases WHERE id=? AND latest_run_id=?", (cid, rid)).fetchone()
        ):
            raise HTTPException(409, "Investigation changed. Analyze the incident again")
        policies, context, matches = eligibility(db, repo, settings, cid)
        if op == "p":
            if (
                matches
                and intent_slot_used(db, tid, rid)
                and not candidates(db, repo, settings, payload, owner, cid, expected, context, matches)
            ):
                tid = copilot.create(db, owner, "Telegram response review", incident_id=cid)["id"]
                copilot.set_telegram_thread(db, owner, payload, tid)
            return cid, tid
        policy = "standard" if op == "s" else "manual_analyst"
        if policy not in matches:
            raise HTTPException(409, policies[policy]["reason"])
        if candidates(db, repo, settings, payload, owner, cid, expected, context, matches):
            # A concurrent preparation may now need explicit selection.
            return cid, tid
        if op == "m":
            return {
                "manual_prompt": button(settings, payload, owner, tid, "j", rid),
                "copilot_text": "Reply with your own justification for manual analyst containment (8–1,000 characters). "
                "This prepares a preview for review.",
            }
        if op == "j" and (not 8 <= len(justification) <= 1000 or justification.startswith("/")):
            raise HTTPException(
                422, "Reply to the justification prompt with 8–1,000 characters of analyst reasoning"
            )
        action = copilot_actions.prepare(
            repo,
            settings,
            owner,
            tid,
            cid=cid,
            policy=policy,
            justification=justification,
            expected_run=rid,
            db=db,
        )
        return attach_preview(
            db,
            repo,
            settings,
            payload,
            owner,
            tid,
            action,
            {
                "incident_workflow": {"incident_id": cid, "view": "preview"},
            },
        )


def handle(repo, settings, payload, owner, data, *, justification=None):
    if payload.user_id != payload.chat_id:
        raise HTTPException(403, "Use an authorized private chat")
    tid = copilot.telegram_thread(repo, owner, payload, require_link=True)
    op, reference = check_button(settings, payload, owner, tid, data)
    if (op == "j") != (justification is not None):
        raise HTTPException(422, "Reply to the manual analyst justification prompt")
    if op in READ_OPERATIONS:
        return inspect(repo, settings, payload, owner, tid, reference, view=op)
    if op == "v":
        with repo.connect() as db:
            cid = copilot.owned(db, owner, tid, active=True)["incident_id"]
        return inspect(repo, settings, payload, owner, tid, cid, intent_id=reference)
    stage = preparation(repo, settings, payload, owner, tid, op, reference, justification or "")
    if isinstance(stage, dict):
        return stage
    cid, tid = stage
    return inspect(repo, settings, payload, owner, tid, cid, view="p")


def decision_receipt(settings, payload, owner, tid, action):
    return {
        "copilot_action": action,
        "workflow_controls": workflow_controls(settings, payload, owner, tid, action["case_id"]),
    }
