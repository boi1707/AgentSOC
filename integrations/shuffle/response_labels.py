"""Operator language: runtime membership is distinct from traffic evidence."""

LABELS = {
    "prepared": ("Prepared — awaiting human confirmation", "Đã chuẩn bị — chờ xác nhận"),
    "pending_execution": ("Approved — queued for the worker", "Đã duyệt — chờ worker xử lý"),
    "runtime_block_verified": ("IP added to the pfSense runtime table", "Đã thêm IP vào bảng chặn pfSense"),
    "unblock_pending": ("Lease expired — verifying removal", "Lease đã hết hạn — đang xác minh gỡ chặn"),
    "runtime_unblock_verified": ("Runtime removal verified — completed", "Đã tự động gỡ chặn — hoàn tất"),
    "unblock_retained": ("Runtime membership retained — review required", "IP vẫn trong bảng — cần kiểm tra"),
    "reconciliation_required": ("Reconciliation required", "Cần đối soát trạng thái"),
    "block_failed": ("Admission failed — review required", "Tiếp nhận thất bại — cần kiểm tra"),
    "unblock_failed": ("Removal failed — operator recovery required", "Gỡ chặn thất bại — cần khôi phục"),
    "action_unknown": ("Outcome unknown — inspect runtime", "Chưa rõ kết quả — cần kiểm tra runtime"),
    "rejected": ("Rejected", "Đã từ chối"),
    "expired": ("Approval deadline expired", "Đã hết hạn duyệt"),
    "dry_run": ("Dry-run completed", "Đã mô phỏng xong"),
}


def state_label(status, language="vi"):
    return LABELS.get(status, ("State unavailable", "Chưa rõ trạng thái"))[language == "vi"]


def response_text(event):
    vi = event.get("language", "vi") == "vi"

    def label(en, vn):
        return vn if vi else en

    state = state_label(event["status"], "vi" if vi else "en")
    lines = ["AgentSOC — " + state]
    if event.get("ordering_uncertain"):
        lines = [
            label(
                "ORDERING UNCERTAIN — observation is not authoritative current state",
                "CHƯA RÕ THỨ TỰ — quan sát không phải trạng thái hiện tại có thẩm quyền",
            ),
            label("Latest sequenced state: ", "Trạng thái có số thứ tự mới nhất: ")
            + state_label(event.get("current_status"), "vi" if vi else "en")
            if event.get("producer_sequence") is not None
            else label("Unresolved legacy state: ", "Trạng thái cũ cần đối soát: ")
            + state_label(event.get("current_status"), "vi" if vi else "en"),
            label("Observed event (causal order unknown): ", "Sự kiện quan sát (chưa rõ thứ tự nhân quả): ")
            + state,
        ]
    elif event.get("historical"):
        lines = [
            label(
                "HISTORICAL EVENT — delayed; not current state",
                "SỰ KIỆN LỊCH SỬ — đến trễ; không phải trạng thái hiện tại",
            ),
            label("Current state: ", "Trạng thái hiện tại: ")
            + state_label(event.get("current_status"), "vi" if vi else "en"),
            label("Earlier event: ", "Sự kiện trước đó: ") + state,
        ]
    if event.get("legacy_warning_status"):
        lines.append(
            label(
                "Unsequenced warning — operator review required: ",
                "Cảnh báo không có số thứ tự — cần kiểm tra: ",
            )
            + state_label(event["legacy_warning_status"], "vi" if vi else "en")
        )
    lines += [
        f"Incident: INC-{event['case_id'][:12]}",
        label("Target: ", "Mục tiêu: ") + str(event.get("ip") or label("Unknown", "Chưa rõ")),
    ]
    policy = (
        "Automatic response"
        if event.get("authorization") == "policy"
        else {
            "manual_analyst": "Manual analyst",
            "standard": "Standard",
        }.get(event.get("approval_policy"), label("Not recorded", "Chưa ghi nhận"))
    )
    lines += [
        label("Approval: ", "Phê duyệt: ") + policy,
        label("Approved by: ", "Người duyệt: ")
        + str(event.get("approved_by") or label("Not recorded", "Chưa ghi nhận")),
    ]
    if event.get("duration_seconds"):
        lines.append(
            label("Duration: ", "Thời lượng: ") + str(event["duration_seconds"]) + label(" seconds", " giây")
        )
    if event["mode"] == "pfsense":
        membership = {
            "runtime_block_verified": label("Present (verified)", "Có mặt (đã xác minh)"),
            "runtime_unblock_verified": label("Absent (verified)", "Không có (đã xác minh)"),
            "unblock_retained": label("Present", "Có mặt"),
        }.get(event["status"], label("Unknown", "Chưa rõ"))
        lines += [
            (
                label("Event runtime membership observation: ", "Quan sát IP runtime của sự kiện: ")
                if event.get("historical") or event.get("ordering_uncertain")
                else label("Firewall runtime membership: ", "IP trong bảng runtime: ")
            )
            + membership,
            label(
                "Independent traffic verification: Not recorded", "Xác minh lưu lượng độc lập: Chưa ghi nhận"
            ),
        ]
        if event["status"] == "runtime_unblock_verified":
            lines.append(label("Reason: Lease cleanup / TTL expiration", "Lý do: Dọn lease / hết TTL"))
    lines += [
        "",
        label("Technical details", "Chi tiết kỹ thuật"),
        f"Mode: {event['mode']} · Status: {event['status']}",
        f"Decision: {event.get('decision', 'unknown')}"
        if event.get("authorization") != "policy"
        else f"Policy: {event.get('policy_id', 'unknown')}",
        f"Event: {event['event_id']} · Action: {event.get('action_id', '?')}",
        f"Lease: {event.get('lease_id', '?')} · Sequence: {event.get('lifecycle_sequence', 'legacy')}",
    ]
    return "\n".join(lines)[:3500]
