import { useEffect, useState } from "react";
import { ShieldCheck } from "lucide-react";
import { responsesUpdated, useData } from "./api";
import { t, useLanguage } from "./i18n";
import {
  CopyValue,
  ResponseLifecycle,
  lifecycleLabel,
  type LifecycleIntent,
} from "./ResponseLifecycle";
import type { Page } from "./types";

export type ResponseRecord = LifecycleIntent & {
  intent_id: string | null;
  thread_id: string | null;
  kind: "intent" | "action" | "proposal";
  phase: string;
  current: boolean;
};

export function useResponses(path: string, interval = 5000) {
  const query = useData<Page<ResponseRecord>>(path, interval);
  const { refresh } = query;
  useEffect(() => {
    window.addEventListener(responsesUpdated, refresh);
    return () => window.removeEventListener(responsesUpdated, refresh);
  }, [refresh]);
  return query;
}

export function responseKey(item: ResponseRecord) {
  return (
    item.intent_id ??
    (item.action_id != null
      ? `action-${item.action_id}`
      : `proposal-${item.proposal_id}`)
  );
}

export function IncidentResponses({
  id,
  run,
  canDecide,
}: {
  id: string;
  run?: string | null;
  canDecide: boolean;
}) {
  const [language] = useLanguage();
  const [offset, setOffset] = useState(0);
  const query = useResponses(
    `/incidents/${encodeURIComponent(id)}/responses?limit=20&offset=${offset}`,
  );
  const current = query.data?.items.filter((item) => item.current) ?? [];
  const historical = query.data?.items.filter((item) => !item.current) ?? [];
  const card = (item: ResponseRecord) => (
    <ResponseLifecycle
      key={responseKey(item)}
      item={{ ...item, id: item.intent_id }}
      language={language}
      thread={item.thread_id ?? undefined}
      telegram={canDecide && item.current}
      canRecord={canDecide && item.current && !!item.intent_id}
      refresh={async () => query.refresh()}
    />
  );

  return (
    <section
      className="panel incident-responses"
      aria-labelledby="incident-responses-heading"
    >
      <div className="panel-heading">
        <h2 id="incident-responses-heading">
          <ShieldCheck size={17} />
          {t("Response & Lease Management")}
        </h2>
        <button type="button" onClick={query.refresh}>
          {t("Refresh responses")}
        </button>
      </div>
      <div className="response-content">
        {query.error && (
          <p role="alert" className="warn">
            {query.error}
          </p>
        )}
        {query.loading && !query.data && (
          <p role="status">{t("Loading responses…")}</p>
        )}
        {query.data?.total === 0 && (
          <>
            <dl className="response-identifiers">
              {[
                [t("Incident ID"), id, t("Copy Incident ID")],
                [
                  t("Investigation Run ID"),
                  run,
                  t("Copy Investigation Run ID"),
                ],
              ]
                .filter(([, value]) => value)
                .map(([name, value, copy]) => (
                  <div key={name}>
                    <dt>{name}</dt>
                    <dd className="identifier-value">
                      <code>{value}</code>
                      <CopyValue value={value!} label={copy!} compact />
                    </dd>
                  </div>
                ))}
              <div>
                <dt>{t("Lease ID")}</dt>
                <dd>{t("Not allocated yet")}</dd>
              </div>
            </dl>
            <p>{t("No responses recorded for this incident.")}</p>
          </>
        )}
        {!!current.length && (
          <div className="response-group">
            <h3>{t("Current responses")}</h3>
            {current.map(card)}
          </div>
        )}
        {!!historical.length && (
          <div className="response-group">
            <h3>{t("Historical responses")}</h3>
            {historical.map((item) => (
              <details key={responseKey(item)} className="response-disclosure">
                <summary>
                  {lifecycleLabel(item.status, language)} ·{" "}
                  {item.target ?? t("Target unavailable")} ?{" "}
                  <code>
                    {item.intent_id ?? item.action_id ?? item.proposal_id}
                  </code>
                </summary>
                {card(item)}
              </details>
            ))}
          </div>
        )}
        {query.data && (offset > 0 || query.data.total > 20) && (
          <div className="response-pagination">
            <button
              type="button"
              disabled={offset === 0}
              onClick={() => setOffset(Math.max(0, offset - 20))}
            >
              {t("Previous")}
            </button>
            <span>
              {offset + 1}–{Math.min(offset + 20, query.data.total)} /{" "}
              {query.data.total}
            </span>
            <button
              type="button"
              disabled={offset + 20 >= query.data.total}
              onClick={() => setOffset(offset + 20)}
            >
              {t("Next")}
            </button>
          </div>
        )}
      </div>
    </section>
  );
}
