"""Plain-text rendering for authorized Telegram investigation and response records."""

import time
from datetime import UTC, datetime

from .response_labels import state_label

POLICY_NAMES = {
    "standard": "Standard approval",
    "manual_analyst": "Manual analyst policy",
    "automatic": "Automatic",
}
EVIDENCE_PAGE_SIZE = 6
LABELS = {
    "analyze": ("Analyze", "Phân tích"),
    "evidence": ("View evidence", "Xem bằng chứng"),
    "prepare": ("Prepare response", "Chuẩn bị phản ứng"),
    "standard": ("Standard approval", "Phê duyệt tiêu chuẩn"),
    "manual_analyst": ("Manual analyst policy", "Chính sách chuyên viên"),
    "refresh": ("Refresh status", "Cập nhật trạng thái"),
    "lifecycle": ("View response lifecycle", "Xem vòng đời phản ứng"),
}


def stamp(value):
    return (
        datetime.fromtimestamp(value, UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
        if value is not None
        else "Not recorded"
    )


def lease_text(action):
    lease = action.get("lease") or {}
    lines = [
        f"Action ID {action.get('action_id') or 'Not allocated yet'}",
        f"Lease ID {lease.get('id') or 'Not allocated yet'}",
    ]
    if actor := action.get("approved_by") or action.get("rejected_by"):
        lines.append(f"Decision by {actor} · {action.get('approval_channel') or 'channel not recorded'}")
        if action.get("approved_at"):
            lines.append(f"Approved at {stamp(action['approved_at'])}")
    if lease:
        lines.extend(
            [
                f"Activation first observed {stamp(lease.get('activated_at'))}",
                f"Authoritative expiration {stamp(lease.get('expires_at'))}",
                f"Runtime verified {stamp(lease.get('runtime_verified_at'))} · membership {lease.get('observed_state')}",
                f"Removal verified {stamp(lease.get('removal_verified_at'))}",
            ]
        )
        if lease.get("desired_state") == lease.get("observed_state") == "present" and lease.get("expires_at"):
            remaining = int(lease["expires_at"] - time.time())
            if remaining > 0:
                lines.append(f"Lease remaining {remaining} seconds")
        if error := lease.get("last_error"):
            lines.append(f"Lease detail {clipped(error, 200)}")
    if observations := action.get("traffic_observations"):
        lines.append(f"Operator-reported traffic observations {len(observations)}")
        latest = observations[-1]["payload"]
        observed = [
            f"{key} {'yes' if latest[key] else 'no'}"
            for key in ("baseline", "interruption", "recovery")
            if latest.get(key) is not None
        ]
        if observed:
            lines.append("Latest observation " + " · ".join(observed))
    lines.append(
        "Independent traffic verification "
        + ("verified" if action.get("traffic_verified") else "not automated")
    )
    return "\n".join(lines)


def action_text(result):
    action = result["copilot_action"]
    policy = action["approval_policy"]
    lines = [
        (
            f"{state_label(action['status'], result.get('language', 'en'))} ({action['status']})"
            if action["status"] != "prepared"
            else "Response preview · awaiting your decision"
        ),
        f"Response Intent ID {action['id']}",
        f"Incident ID {action['case_id']} · Investigation Run ID {action['run_id']}",
        f"Target IP {action['target']} · Destination scope {action.get('destination_scope') or 'not recorded'}",
        f"{POLICY_NAMES.get(policy, policy)} ({policy}) · Mode {action['mode']}",
        f"Firewall identity {action.get('firewall_identity') or 'not recorded'}",
        f"TTL {action['ttl']} seconds · Approval deadline {stamp(action['expires'])}",
        f"Stored verdict {action['original_judge_verdict']}",
    ]
    if justification := action.get("justification"):
        lines.append("Analyst justification " + justification)
    if gaps := action.get("evidence_gaps"):
        lines.append("Evidence limitations " + "; ".join(gaps))
    if action["status"] != "prepared":
        lines.append(lease_text(action))
    elif "incident_workflow" in result:
        lines.append("Action and Lease IDs not allocated yet")
    refs = ", ".join(action.get("evidence_ids", []))
    lines.append("Current evidence " + clipped(refs, 540))
    if action["status"] == "prepared" and "incident_workflow" not in result:
        choice = result.get("confirmation_decision")
        decisions = (choice,) if choice in {"approve", "reject"} else ("approve", "reject")
        lines.extend(f"/confirm {action['id']} {decision}" for decision in decisions)
    return "\n".join(lines)


def clipped(value, size):
    return value if len(value) <= size else value[: size - 1] + "…"


def evidence_line(item):
    rule = item.get("rule_id") or "not recorded"
    result = f"{item['id']} · Wazuh rule {rule} · level {item.get('level', 'unknown')}"
    if item.get("source") or item.get("destination"):
        result += f" · {item.get('source') or 'unknown'} → {item.get('destination') or 'unknown'}"
    if item.get("description"):
        result += " · " + item["description"]
    return result


def evidence_followups(result):
    work = result.get("incident_workflow") or {}
    if work.get("view") != "e":
        return []
    evidence = work["evidence"]
    return [
        f"Evidence {start + 1}–{min(start + EVIDENCE_PAGE_SIZE, len(evidence))} of {len(evidence)}\n"
        + "\n".join(evidence_line(item) for item in evidence[start : start + EVIDENCE_PAGE_SIZE])
        for start in range(EVIDENCE_PAGE_SIZE, len(evidence), EVIDENCE_PAGE_SIZE)
    ]


def investigation_text(work):
    confidence = work["confidence"]
    evidence = work["evidence"]
    evidence_displayed = evidence[: (EVIDENCE_PAGE_SIZE if work["view"] == "e" else 4)]
    source = clipped(", ".join(work["source_ips"]), 280) or "not recorded"
    destination = clipped(", ".join(work["destination_ips"]), 280) or "not recorded"
    rule_ids = ", ".join(dict.fromkeys(item["rule_id"] for item in evidence if item["rule_id"]))
    lines = [
        f"Incident ID {work['incident_id']}",
        f"Investigation Run ID {work['run_id'] or 'not recorded'}",
        f"Stored verdict {work['verdict'] or 'not recorded'} · Confidence {confidence if confidence is not None else 'not recorded'}",
        f"Source IPs {source}",
        f"Destination IPs {destination}",
        f"Wazuh rules {clipped(rule_ids, 400) or 'not recorded'}",
        f"Incident status {work['status']} · {work['workflow_status']}",
    ]
    if limits := work["limitations"]:
        lines.append("Evidence limitations " + clipped(" · ".join(limits), 320))
    if evidence_displayed:
        lines.append(f"Evidence ({len(evidence_displayed)} of {len(evidence)})")
        lines.extend(evidence_line(item) for item in evidence_displayed)
    return "\n".join(lines)


def workflow_text(result):
    work = result["incident_workflow"]
    if work["view"] == "preview":
        return action_text(result)
    header = (
        investigation_text(work)
        if work["view"] != "l"
        else f"Response lifecycle · Incident {work['incident_id']}"
    )
    policies = work.get("policies", {})
    lines = []
    for policy, summary in policies.items():
        lines.append(
            POLICY_NAMES[policy] + " · " + ("Eligible" if summary["eligible"] else summary["reason"])
        )
    if reason := work.get("control_reason"):
        lines.append(reason)
    if work.get("choices"):
        lines.append("Choose one prepared response to review before deciding.")
        for index, choice in enumerate(work["choices"], 1):
            lines.append(
                f"{index}. {clipped(choice['title'], 60)} · {choice['target']} · {choice['policy']} · {choice['id']}"
                f"\nPrepared {stamp(choice['created'])} · Deadline {stamp(choice['expires'])}"
            )
        if work.get("more_choices"):
            lines.append(
                "More intents are available. Use /prepared in the corresponding linked conversation."
            )
    if work["view"] == "l":
        total = work["response_total"]
        lines.append(f"Showing {len(work['responses'])} of {total} response records.")
        for record in work["responses"]:
            title = f"{state_label(record['status'], result.get('language', 'en'))} · {record['target'] or 'target not recorded'}"
            identifiers = [
                f"{label} {record[field]}"
                for field, label in (("intent_id", "Response Intent ID"), ("proposal_id", "Proposal ID"))
                if record.get(field)
            ]
            policy = POLICY_NAMES.get(record["approval_policy"], record["approval_policy"])
            ttl = f"{record['ttl']} seconds" if record["ttl"] is not None else "not recorded"
            lines.append(
                "\n".join(
                    [
                        title,
                        *identifiers,
                        f"Investigation Run ID {record['run_id'] or 'not recorded'}",
                        f"{policy} · Mode {record['mode']} · TTL {ttl}",
                        f"Destination scope {record['destination_scope'] or 'not recorded'}",
                        f"Approval deadline {stamp(record['expires'])}",
                        lease_text(record),
                    ]
                )
            )
    elif work["view"] == "r" and work["responses"] and "copilot_action" not in result:
        latest = work["responses"][0]
        lines.append("Latest response " + state_label(latest["status"], result.get("language", "en")))
    if "copilot_action" in result:
        lines.insert(0, action_text(result))
    # Make approval and decision information visible within a single Telegram message.
    if lines:
        detail = "\n".join(lines)
        panels = (clipped(header, max(400, 3480 - min(2500, len(detail)))), clipped(detail, 2500))
        return "\n\n".join(reversed(panels) if "copilot_action" in result else panels)
    return header


def workflow_keyboard(result):
    work = result.get("incident_workflow") or {}
    rows = [
        [{"text": f"Review response {index}", "callback_data": choice["callback"]}]
        for index, choice in enumerate(work.get("choices", []), 1)
    ]
    controls = result.get("workflow_controls", {})
    language = int(result.get("language") == "vi")
    for group in (
        ("prepare", "standard", "manual_analyst"),
        ("analyze", "evidence"),
        ("refresh", "lifecycle"),
    ):
        if buttons := [
            {"text": LABELS[key][language], "callback_data": controls[key]}
            for key in group
            if key in controls
        ]:
            rows.append(buttons)
    return rows
