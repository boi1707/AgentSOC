import { useEffect, useState } from "react";
import { api } from "./api";

export type Lease = {
  id: string;
  created_at: number;
  admitted_at: number | null;
  activated_at: number | null;
  expires_at: number | null;
  runtime_verified_at: number | null;
  removal_verified_at: number | null;
  desired_state: string;
  observed_state: string;
  last_error: string | null;
};
export type LifecycleIntent = {
  id: string;
  status: string;
  target: string;
  mode: string;
  created: number;
  expires: number;
  ttl: number;
  approved_at?: number;
  lease?: Lease;
  traffic_observations?: {
    id: string;
    operator: string;
    recorded_at: number;
    payload: unknown;
  }[];
};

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

export function ResponseLifecycle({
  item,
  language,
  thread,
  canRecord,
  refresh,
}: {
  item: LifecycleIntent;
  language: string;
  thread: string;
  canRecord: boolean;
  refresh: () => Promise<void>;
}) {
  const label = (en: string, vi: string) => (language === "vi" ? vi : en);
  const [now, setNow] = useState(() => Date.now() / 1000);
  const [kind, setKind] = useState("baseline");
  const [result, setResult] = useState("true");
  const [at, setAt] = useState("");
  const [provenance, setProvenance] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now() / 1000), 1000);
    return () => window.clearInterval(timer);
  }, []);
  const lease = item.lease;
  const active =
    lease?.desired_state === "present" &&
    lease.observed_state === "present" &&
    Number.isFinite(lease.expires_at) &&
    (lease.expires_at ?? 0) > now;
  const stamp = (value: number | null | undefined) =>
    value && Number.isFinite(value)
      ? new Date(value * 1000).toLocaleString(language)
      : label("Not recorded", "Chưa ghi nhận");
  const status =
    item.status === "prepared" && item.expires <= now ? "expired" : item.status;
  return (
    <section
      className="response-lifecycle"
      aria-label={label("Response lifecycle", "Vòng đời phản ứng")}
    >
      <strong role="status">{lifecycleLabel(status, language)}</strong>
      <p className="small muted">
        {label(
          "Prepared → Approved → Queued → Runtime verified → Expiring → Removal verified",
          "Chuẩn bị → Duyệt → Xếp hàng → Xác minh runtime → Hết hạn → Xác minh gỡ",
        )}
      </p>
      <p>
        {label("Configured lease duration", "Thời lượng lease cấu hình")}:{" "}
        {duration(item.ttl, language)}
      </p>
      <dl className="response-times">
        {[
          [label("Prepared at", "Thời điểm chuẩn bị"), item.created],
          [label("Approval deadline", "Hạn duyệt"), item.expires],
          [label("Approved at", "Thời điểm duyệt"), item.approved_at],
          [label("Queued at", "Thời điểm xếp hàng"), lease?.created_at],
          [
            label("Actual admission time", "Thời điểm tiếp nhận thực tế"),
            lease?.admitted_at,
          ],
          [
            label("Activation first observed", "Lần đầu ghi nhận kích hoạt"),
            lease?.activated_at,
          ],
          [
            label("Authoritative lease expiration", "Hạn lease có thẩm quyền"),
            lease?.expires_at,
          ],
          [
            label("Runtime verification", "Xác minh runtime"),
            lease?.runtime_verified_at,
          ],
          [
            label("Removal verification", "Xác minh gỡ"),
            lease?.removal_verified_at,
          ],
        ].map(([name, value]) => (
          <div key={String(name)}>
            <dt>{name}</dt>
            <dd>{stamp(value as number | null | undefined)}</dd>
          </div>
        ))}
      </dl>
      {active && (
        <p data-testid="lease-countdown">
          {label("Lease remaining", "Lease còn lại")}:{" "}
          {duration(Math.ceil(lease!.expires_at! - now), language)}
        </p>
      )}
      {item.mode === "pfsense" && (
        <p>
          {label("Runtime table membership", "IP trong bảng runtime")}:{" "}
          {lease?.observed_state ?? label("Unknown", "Chưa rõ")}.{" "}
          {label(
            "Independent traffic: no automated verification",
            "Lưu lượng độc lập: chưa xác minh tự động",
          )}
        </p>
      )}
      {lease?.last_error && <p role="alert">{lease.last_error}</p>}
      {!!item.traffic_observations?.length && (
        <details>
          <summary>
            {label(
              "Operator-reported traffic observations",
              "Quan sát lưu lượng do người vận hành ghi nhận",
            )}
          </summary>
          {item.traffic_observations.map((o) => (
            <div key={o.id}>
              <p>
                {o.operator} · {stamp(o.recorded_at)}
              </p>
              <pre className="json">{JSON.stringify(o.payload, null, 2)}</pre>
            </div>
          ))}
        </details>
      )}
      {canRecord && lease && item.mode === "pfsense" && (
        <details>
          <summary>
            {label(
              "Record operator observation",
              "Ghi nhận quan sát của người vận hành",
            )}
          </summary>
          <p>
            {label(
              "Operator-reported evidence only. Target",
              "Bằng chứng do người vận hành báo cáo. Mục tiêu",
            )}
            : {item.target} → 172.22.50.10 · lease {lease.id}
          </p>
          <label>
            {label("Observation", "Quan sát")}
            <select value={kind} onChange={(e) => setKind(e.target.value)}>
              <option value="baseline">
                {label("Baseline reachable", "Kết nối ban đầu")}
              </option>
              <option value="interruption">
                {label("Traffic interruption", "Gián đoạn lưu lượng")}
              </option>
              <option value="recovery">
                {label("Traffic recovery", "Lưu lượng phục hồi")}
              </option>
            </select>
          </label>
          <label>
            {label("Observed result", "Kết quả quan sát")}
            <select value={result} onChange={(e) => setResult(e.target.value)}>
              <option value="true">{label("Yes", "Có")}</option>
              <option value="false">{label("No", "Không")}</option>
            </select>
          </label>
          <label>
            {label(
              "Observed at (local time)",
              "Thời điểm quan sát (giờ địa phương)",
            )}
            <input
              type="datetime-local"
              step="1"
              value={at}
              onChange={(e) => setAt(e.target.value)}
            />
          </label>
          <label>
            {label("Evidence provenance", "Nguồn bằng chứng")}
            <textarea
              value={provenance}
              maxLength={1000}
              onChange={(e) => setProvenance(e.target.value)}
            />
          </label>
          <button
            type="button"
            disabled={saving || !at || provenance.trim().length < 8}
            onClick={async () => {
              setSaving(true);
              setError("");
              try {
                await api(
                  `/assistant/threads/${thread}/actions/${item.id}/traffic-observations`,
                  {
                    method: "POST",
                    body: JSON.stringify({
                      id: crypto.randomUUID().replaceAll("-", ""),
                      lease_id: lease.id,
                      target: item.target,
                      destination: "172.22.50.10",
                      [kind]: result === "true",
                      [kind + "_at"]: new Date(at).getTime() / 1000,
                      provenance,
                    }),
                  },
                );
                await refresh();
                setProvenance("");
              } catch (e) {
                setError(e instanceof Error ? e.message : String(e));
              } finally {
                setSaving(false);
              }
            }}
          >
            {label("Save observation", "Lưu quan sát")}
          </button>
          {error && <p role="alert">{error}</p>}
        </details>
      )}
    </section>
  );
}
