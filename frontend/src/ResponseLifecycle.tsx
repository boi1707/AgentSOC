import { useEffect, useState } from "react";
import { Copy } from "lucide-react";
import { api } from "./api";
import { t } from "./i18n";
import { duration, lifecycleLabel } from "./responseLabels";
export { lifecycleLabel } from "./responseLabels";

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
  id?: string | null;
  case_id: string;
  run_id?: string | null;
  proposal_id?: string | null;
  action_id?: number | null;
  status: string;
  target?: string | null;
  destination_scope?: string | null;
  mode: string;
  approval_policy: string;
  approval_channel?: "web" | "telegram" | null;
  approved_by?: string | null;
  rejected_by?: string | null;
  created: number;
  expires?: number | null;
  ttl?: number | null;
  approved_at?: number | null;
  lease?: Lease;
  traffic_verified?: boolean;
  failure_reason?: string | null;
  traffic_observations?: {
    id: string;
    operator: string;
    recorded_at: number;
    payload: unknown;
  }[];
};

export function CopyValue({
  value,
  label,
  compact = false,
}: {
  value: string | number;
  label: string;
  compact?: boolean;
}) {
  const [feedback, setFeedback] = useState("");
  return (
    <span className="copy-value">
      <button
        type="button"
        className="copy-button"
        aria-label={label}
        title={label}
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(String(value));
            setFeedback(t("Copied"));
          } catch {
            setFeedback(
              t("Clipboard unavailable. Select the value to copy it."),
            );
          }
        }}
      >
        <Copy size={14} aria-hidden />
        {!compact && label}
      </button>
      {feedback && <small role="status">{feedback}</small>}
    </span>
  );
}

function TelegramSelection({ id, thread }: { id: string; thread?: string }) {
  const command = `/select ${id}`;
  return (
    <div className="telegram-selection">
      <p>
        {t(
          "Open the linked private Telegram conversation. Use /prepared to find responses, or paste this command. Review the preview before confirming.",
        )}
      </p>
      <div className="identifier-value">
        <code>{command}</code>
        <CopyValue value={command} label={t("Copy Telegram Command")} />
      </div>
      {thread && (
        <details>
          <summary>{t("Switch to this conversation")}</summary>
          <p>
            {t(
              "If you already linked the Assistant, switch to this conversation in the private bot chat.",
            )}
          </p>
          <div className="identifier-value">
            <code>/use {thread}</code>
            <CopyValue
              value={"/use " + thread}
              label={t("Copy Telegram Conversation Command")}
            />
          </div>
        </details>
      )}
    </div>
  );
}

export function ResponseLifecycle({
  item,
  language,
  thread,
  canRecord,
  refresh,
  telegram = false,
}: {
  item: LifecycleIntent;
  language: string;
  thread?: string;
  canRecord?: boolean;
  refresh?: () => Promise<void>;
  telegram?: boolean;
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
    if (!item.expires && !item.lease?.expires_at) return;
    const timer = window.setInterval(() => setNow(Date.now() / 1000), 1000);
    return () => window.clearInterval(timer);
  }, [item.expires, item.lease?.expires_at]);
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
    item.status === "prepared" && item.expires != null && item.expires <= now
      ? "expired"
      : item.status;
  return (
    <section
      className="response-lifecycle"
      aria-label={label("Response lifecycle", "Vòng đời phản ứng")}
    >
      <strong role="status">{lifecycleLabel(status, language)}</strong>
      <dl className="response-identifiers">
        {(
          [
            [t("Response Intent ID"), item.id, t("Copy Intent ID")],
          [t("Incident ID"), item.case_id, t("Copy Incident ID")],
            [
              t("Investigation Run ID"),
              item.run_id,
              t("Copy Investigation Run ID"),
            ],
            [t("Proposal ID"), item.proposal_id, t("Copy Proposal ID")],
              [t("Action ID"), item.action_id, t("Copy Action ID")],
            [t("Lease ID"), lease?.id, t("Copy Lease ID")],
          ] as const
        )
          .filter(([, value], index) => value != null || index >= 4)
          .map(([name, value, copy]) => (
            <div key={name}>
              <dt>{name}</dt>
              <dd className="identifier-value">
                {value != null && copy ? (
                  <>
                    <code>{value}</code>
                    <CopyValue
                      value={value}
                      label={copy}
                      compact={name !== t("Response Intent ID")}
                    />
                  </>
                ) : (
                  t("Not allocated yet")
                )}
              </dd>
            </div>
          ))}
      </dl>
      {telegram && status === "prepared" && item.id && (
        <TelegramSelection id={item.id} thread={thread} />
      )}
      <dl className="response-times">
        {[
          [t("Target IP"), item.target],
          [
            t("Destination scope"),
            item.destination_scope ?? t("No destination scope recorded"),
          ],
          [t("Approval policy"), t(item.approval_policy)],
          [t("Response mode"), t(item.mode)],
          [
            item.rejected_by ? t("Decision channel") : t("Approval channel"),
            item.approval_channel
              ? t(item.approval_channel === "web" ? "Web" : "Telegram")
              : null,
          ],
          [
            item.rejected_by
              ? t("Rejecting operator")
              : t("Approving operator"),
            item.rejected_by ?? item.approved_by,
          ],
        ].map(([name, value]) => (
          <div key={name}>
            <dt>{name}</dt>
            <dd>{value ?? t("Not recorded")}</dd>
          </div>
        ))}
      </dl>
      {item.ttl != null && (
        <p>
          {label("Configured lease duration", "Thời lượng lease cấu hình")}:{" "}
          {duration(item.ttl, language)}
        </p>
      )}
      <dl className="response-times">
        {[
          [
            item.id
              ? label("Prepared at", "Thời điểm chuẩn bị")
              : t("Response recorded at"),
            item.created,
          ],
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
      <p data-testid={active ? "lease-countdown" : undefined}>
        {label("Lease remaining", "Lease còn lại")}:{" "}
        {active
          ? duration(Math.ceil(lease!.expires_at! - now), language)
          : t("No active countdown")}
      </p>
      {lease && (
        <p>
          {label("Runtime table membership", "IP trong bảng runtime")}:{" "}
          {t(lease.observed_state)}
        </p>
      )}
      <p>
        {item.traffic_verified
          ? t("Independent traffic verified")
          : label(
              "Independent traffic: no automated verification",
              "Lưu lượng độc lập: chưa xác minh tự động",
            )}
      </p>
      {status === "rejected" && !item.failure_reason && (
        <p>{t("Operator rejected the response. No reason was recorded.")}</p>
      )}
      {(item.failure_reason || lease?.last_error) && (
        <p role="alert">{item.failure_reason || lease?.last_error}</p>
      )}
      {[
        "failed",
        "block_failed",
        "unblock_failed",
        "unblock_retained",
        "action_unknown",
        "reconciliation_required",
      ].includes(status) &&
        !item.failure_reason &&
        !lease?.last_error && <p>{t("No failure detail was recorded.")}</p>}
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
      {canRecord &&
        thread &&
        item.id &&
        lease &&
        item.destination_scope &&
        item.mode === "pfsense" && (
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
              : {item.target} → {item.destination_scope} · lease {lease.id}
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
              <select
                value={result}
                onChange={(e) => setResult(e.target.value)}
              >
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
                        destination: item.destination_scope,
                        [kind]: result === "true",
                        [kind + "_at"]: new Date(at).getTime() / 1000,
                        provenance,
                      }),
                    },
                  );
                  await refresh?.();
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
