export function duration(seconds: number, language = "en"): string {
  if (!Number.isFinite(seconds) || seconds < 0) return "—";
  let remaining = Math.floor(seconds);
  const parts: string[] = [];
  for (const [unit, size, vi] of [
    ["hour", 3600, "giờ"],
    ["minute", 60, "phút"],
    ["second", 1, "giây"],
  ] as const) {
    const value = Math.floor(remaining / size);
    remaining %= size;
    if (value)
      parts.push(
        `${value} ${language === "vi" ? vi : unit + (value === 1 ? "" : "s")}`,
      );
  }
  return parts.join(" ") || (language === "vi" ? "0 giây" : "0 seconds");
}

export function lifecycleLabel(status: string, language: string) {
  const labels: Record<string, [string, string]> = {
    prepared: [
      "Prepared — awaiting confirmation",
      "Đã chuẩn bị — chờ xác nhận",
    ],
    awaiting_approval: ["Awaiting approval", "Chờ phê duyệt"],
    stale: ["Stale investigation", "Điều tra đã thay đổi"],
    pending_execution: ["Approved — queued", "Đã duyệt — đang chờ xử lý"],
    executing: ["Worker processing", "Worker đang xử lý"],
    runtime_block_verified: [
      "Runtime block verified",
      "Đã xác minh IP trong bảng chặn",
    ],
    unblock_pending: [
      "Expiring — verifying removal",
      "Hết hạn — đang xác minh gỡ chặn",
    ],
    runtime_unblock_verified: [
      "Runtime removal verified",
      "Đã xác minh gỡ khỏi bảng",
    ],
    unblock_retained: [
      "Membership retained — review required",
      "IP vẫn trong bảng — cần kiểm tra",
    ],
    unblock_failed: [
      "Removal failed — recovery required",
      "Gỡ chặn thất bại — cần khôi phục",
    ],
    block_failed: ["Admission failed", "Tiếp nhận thất bại"],
    action_unknown: ["Outcome unknown", "Chưa rõ kết quả"],
    reconciliation_required: [
      "Reconciliation required",
      "Cần đối soát trạng thái",
    ],
    expired: ["Approval deadline expired", "Đã hết hạn duyệt"],
    rejected: ["Rejected", "Đã từ chối"],
    dry_run: ["Dry-run completed", "Đã mô phỏng xong"],
  };
  return labels[status]?.[language === "vi" ? 1 : 0] ?? status;
}
