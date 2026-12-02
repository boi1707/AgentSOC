import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type FormEvent,
} from "react";
import { Link, useLocation } from "react-router-dom";
import { api, responsesUpdated } from "./api";
import {
  CopyValue,
  ResponseLifecycle,
  lifecycleLabel,
  type LifecycleIntent,
} from "./ResponseLifecycle";
import { t, useLanguage } from "./i18n";

type Fact = {
  incident_id: string;
  status: string;
  priority: string;
  wazuh_level: number;
  missing_evidence: boolean;
  verdict: string | null;
  confidence: number | null;
  grounded: number | null;
  source_ips: string[];
  destination_ips: string[];
  policy_explanation: string;
  rules: { evidence_id: string; rule_id: string; level: number | null }[];
  proposal: {
    id: string;
    eligible: boolean;
    source_ip: string | null;
    expires: number;
  };
};
type Citation = {
  id: string;
  source: string;
  incident_id: string;
  normalized: unknown;
};
type Answer = {
  response_kind?: "conversation" | "investigation" | "response";
  language: string;
  summary: string;
  notice: string;
  interpretation: string | null;
  model_status: string;
  fallback?: {
    origin: "stored_analysis";
    label: string;
    text: string;
    truncated: boolean;
  } | null;
  facts: Fact[];
  citations: Citation[];
  analysis: unknown[];
  related?: { incident_id: string; run_id: string; status: string }[];
  confirmation?: { intent_id: string; decision: Decision };
  truncated: boolean;
};
type Thread = {
  id: string;
  title: string;
  incident_id: string | null;
  archived: number;
};
type ResponseIntent = LifecycleIntent & {
  id: string;
  run_id: string;
  target: string;
  expires: number;
  ttl: number;
  current: boolean;
  firewall_identity?: string | null;
  justification: string;
  evidence_ids: string[];
  evidence_gaps: string[];
  original_judge_verdict: string;
};
type Message = {
  id: string;
  request_key: string;
  question: string;
  status: string;
  incident_id: string | null;
  answer?: Answer;
  error?: string;
};
type History = {
  thread: Thread;
  messages: Message[];
  actions: ResponseIntent[];
  before: number | null;
  draft: Draft;
};
type Draft = { content: string; revision: number };
type Decision = "approve" | "reject";
type Older = Pick<History, "messages" | "before">;
type Outbound = {
  request_key: string;
  message: string;
  incident_id: string | null;
  language: string;
  selected_intent_id?: string;
};
const path = "/assistant/threads";

function InlineMarkdown({ line }: { line: string }) {
  return line.split(/(\*\*[^*]+\*\*|`[^`]+`)/).map((part, index) => {
    if (part.startsWith("**") && part.endsWith("**"))
      return <strong key={index}>{part.slice(2, -2)}</strong>;
    if (part.startsWith("`") && part.endsWith("`")) {
      const value = part.slice(1, -1);
      return (
        <span key={index} className="inline-code">
          <code>{value}</code>
          {/^\/\w|^[a-f0-9]{32}$/.test(value) && (
            <CopyValue value={value} label={t("Copy value")} compact />
          )}
        </span>
      );
    }
    return <span key={index}>{part}</span>;
  });
}

function Markdown({ text }: { text: string }) {
  const blocks = text.split(/(?:^|\n)```[^\n]*\n([\s\S]*?)\n```(?=\n|$)/);
  return (
    <div className="assistant-interpretation">
      {blocks.map((block, index) => {
        if (index % 2 === 1)
          return (
            <div className="assistant-code" key={index}>
              <CopyValue value={block} label={t("Copy code")} />
              <pre>
                <code>{block}</code>
              </pre>
            </div>
          );
        return block
          .trim()
          .split(/\n{2,}/)
          .filter(Boolean)
          .map((paragraph, position) => {
            const lines = paragraph.split("\n");
            const key = index + "-" + position;
            if (lines.every((line) => /^\s*[-*]\s+/.test(line)))
              return (
                <ul key={key}>
                  {lines.map((line, i) => (
                    <li key={i}>
                      <InlineMarkdown line={line.replace(/^\s*[-*]\s+/, "")} />
                    </li>
                  ))}
                </ul>
              );
            return (
              <p key={key}>
                {lines.map((line, i) => (
                  <span className="markdown-line" key={i}>
                    {/^#{1,6}\s/.test(line) ? (
                      <strong>
                        <InlineMarkdown line={line.replace(/^#{1,6}\s+/, "")} />
                      </strong>
                    ) : (
                      <InlineMarkdown line={line} />
                    )}
                  </span>
                ))}
              </p>
            );
          });
      })}
    </div>
  );
}

export function AssistantPanel({
  username,
  role,
  open,
  expanded,
  onExpand,
  onClose,
}: {
  username: string;
  role: string;
  open: boolean;
  expanded: boolean;
  onExpand: () => void;
  onClose: () => void;
}) {
  const [language] = useLanguage();
  const label = (en: string, vi: string) => (language === "vi" ? vi : en);
  const [threads, setThreads] = useState<Thread[]>([]);
  const [offset, setOffset] = useState(30);
  const [more, setMore] = useState(false);
  const [selected, select] = useState(
    () => localStorage.getItem("agentsoc-copilot:" + username) ?? "",
  );
  const [details, setDetails] = useState<Record<string, History>>({});
  const [drafts, setDrafts] = useState<Record<string, Draft>>({});
  const draftVersions = useRef<Record<string, number>>({});
  const draftChanges = useRef<Record<string, Draft>>({});
  const [savingDrafts, setSavingDrafts] = useState<Record<string, boolean>>({});
  const draftTimers = useRef<Record<string, number>>({});
  const [older, setOlder] = useState<Record<string, Older>>({});
  const loadingOlder = useRef(new Set<string>());
  const [selectedIntents, setSelectedIntents] = useState<
    Record<string, string>
  >({});
  const [pending, setPending] = useState<Record<string, Outbound>>({});
  const sending = useRef(new Set<string>());
  const [busyIds, setBusyIds] = useState<string[]>([]);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [link, setLink] = useState<{ thread: string; code: string }>();
  const [policy, setPolicy] = useState("standard");
  const [justification, setJustification] = useState("");
  const [actionBusy, setActionBusy] = useState(false);
  const [creating, setCreating] = useState(false);
  const canDecide = role === "approver" || role === "admin";
  const location = useLocation();
  const incidentId = location.pathname.match(
    /^\/console\/incidents\/([^/]+)$/,
  )?.[1];
  const current = details[selected];
  const contextId = incidentId ?? current?.thread.incident_id;
  const currentActions = (current?.actions ?? []).filter(
    (item) => item.current && (!contextId || item.case_id === contextId),
  );
  const history = (current?.actions ?? []).filter(
    (item) => !currentActions.includes(item),
  );
  const selectedIntent = currentActions.find(
    (item) =>
      item.id === selectedIntents[selected] && item.status === "prepared",
  )?.id;
  const text = drafts[selected]?.content ?? "";
  const before = older[selected] ? older[selected].before : current?.before;
  const latest = current?.messages ?? [];
  const messageIds = new Set(latest.map((message) => message.id));
  const messages = [
    ...(older[selected]?.messages ?? []).filter(
      (message) => !messageIds.has(message.id),
    ),
    ...latest,
  ];
  const busy = busyIds.includes(selected);
  const scrollPane = useRef<HTMLDivElement>(null);
  const messagesEnd = useRef<HTMLDivElement>(null);
  const panel = useRef<HTMLElement>(null);
  const latestMessageId = messages.at(-1)?.id;
  const viewedMessage = useRef<string | undefined>(undefined);
  useEffect(() => {
    if (open) panel.current?.focus({ preventScroll: true });
  }, [open]);
  useEffect(() => {
    if (!open || !latestMessageId || viewedMessage.current === latestMessageId)
      return;
    viewedMessage.current = latestMessageId;
    const pane = scrollPane.current;
    const end = messagesEnd.current;
    if (pane && end) {
      pane.scrollTop = Math.max(
        0,
        pane.scrollTop +
          end.getBoundingClientRect().bottom -
          pane.getBoundingClientRect().bottom +
          12,
      );
    }
  }, [open, latestMessageId]);
  const version = useRef<Record<string, number>>({});
  const setError = (id: string, error: string) =>
    setErrors((previous) => ({ ...previous, [id]: error }));
  const reload = useCallback(async (id: string) => {
    const serial = (version.current[id] ?? 0) + 1;
    version.current[id] = serial;
    const next = await api<History>(path + "/" + id);
    if (version.current[id] !== serial) return;
    setDetails((previous) => {
      const stored = previous[id];
      const merged = new Map(
        stored?.messages.map((message) => [message.id, message]),
      );
      for (const message of next.messages) merged.set(message.id, message);
      return {
        ...previous,
        [id]: {
          ...next,
          before: stored ? stored.before : next.before,
          messages: [...merged.values()],
        },
      };
    });
    draftVersions.current[id] = Math.max(
      draftVersions.current[id] ?? 0,
      next.draft.revision,
    );
    setDrafts((previous) =>
      (previous[id]?.revision ?? -1) < next.draft.revision
        ? { ...previous, [id]: next.draft }
        : previous,
    );
  }, []);
  async function loadOlder(id: string, cursor: number) {
    if (loadingOlder.current.has(id)) return;
    loadingOlder.current.add(id);
    try {
      const page = await api<History>(path + "/" + id + "?before=" + cursor);
      setOlder((previous) => ({
        ...previous,
        [id]: {
          before: page.before,
          messages: [...page.messages, ...(previous[id]?.messages ?? [])],
        },
      }));
    } catch (error) {
      setError(
        id,
        error instanceof Error
          ? error.message
          : t("Assistant unavailable. Try again."),
      );
    } finally {
      loadingOlder.current.delete(id);
    }
  }
  const flushDraft = useCallback(async (id: string) => {
    window.clearTimeout(draftTimers.current[id]);
    const draft = draftChanges.current[id];
    if (!draft) return;
    try {
      const saved = await api<Draft>(path + "/" + id + "/draft", {
        method: "PUT",
        keepalive: true,
        body: JSON.stringify(draft),
      });
      if (draftChanges.current[id]?.revision === draft.revision) {
        delete draftChanges.current[id];
        setSavingDrafts((previous) => ({ ...previous, [id]: false }));
      }
      if (saved.revision > draft.revision) {
        draftVersions.current[id] = Math.max(
          draftVersions.current[id] ?? 0,
          saved.revision,
        );
        setDrafts((previous) =>
          previous[id]?.revision <= saved.revision
            ? { ...previous, [id]: saved }
            : previous,
        );
      }
    } catch {
      // Keep unsent text in memory and retry on blur, refresh, or the next edit.
      setSavingDrafts((previous) => ({ ...previous, [id]: true }));
    }
  }, []);
  useEffect(() => {
    const flush = () => {
      for (const id of Object.keys(draftChanges.current)) void flushDraft(id);
    };
    window.addEventListener("pagehide", flush);
    window.addEventListener("online", flush);
    return () => {
      window.removeEventListener("pagehide", flush);
      window.removeEventListener("online", flush);
      flush();
    };
  }, [flushDraft]);
  function saveDraft(id: string, content: string) {
    const revision = Math.max(
      Date.now() * 1000,
      (draftVersions.current[id] ?? 0) + 1,
    );
    draftVersions.current[id] = revision;
    const draft = { content, revision };
    draftChanges.current[id] = draft;
    setDrafts((previous) => ({ ...previous, [id]: draft }));
    setSavingDrafts((previous) => ({ ...previous, [id]: true }));
    window.clearTimeout(draftTimers.current[id]);
    draftTimers.current[id] = window.setTimeout(() => void flushDraft(id), 300);
  }
  const listing = useCallback(async () => {
    const result = await api<{ items: Thread[]; more: boolean }>(path);
    setThreads(result.items);
    setMore(result.more);
    setOffset(result.items.length);
    select(
      (previous) =>
        previous || result.items.find((thread) => !thread.archived)?.id || "",
    );
  }, []);
  useEffect(() => {
    if (!open) return;
    void listing().catch((error: Error) =>
      setErrors((previous) => ({ ...previous, "": error.message })),
    );
  }, [open, listing]);
  useEffect(() => {
    if (!open || !selected) return;
    localStorage.setItem("agentsoc-copilot:" + username, selected);
    const load = () =>
      void reload(selected).catch((error: Error) =>
        setErrors((previous) => ({ ...previous, [selected]: error.message })),
      );
    load();
    const timer = window.setInterval(load, 5000);
    return () => window.clearInterval(timer);
  }, [open, selected, reload, username]);
  async function createThread() {
    setCreating(true);
    try {
      const thread = await api<Thread>(path, {
        method: "POST",
        body: JSON.stringify({ incident_id: incidentId }),
      });
      setThreads((previous) => [thread, ...previous]);
      select(thread.id);
      return thread.id;
    } finally {
      setCreating(false);
    }
  }
  async function ask(question: string, retry?: Outbound) {
    if (busy || !question.trim()) return;
    const reserved = selected;
    const draftAtSend = drafts[reserved]?.revision;
    if (sending.current.has(reserved)) return;
    sending.current.add(reserved);
    let id = selected;
    try {
      if (!id) id = await createThread();
      const context =
        retry?.incident_id ?? incidentId ?? current?.thread.incident_id ?? null;
      const payload = retry ?? {
        message: question,
        language,
        incident_id: context,
        selected_intent_id: selectedIntents[id] || undefined,
        request_key: Array.from(
          crypto.getRandomValues(new Uint8Array(16)),
          (n) => n.toString(16).padStart(2, "0"),
        ).join(""),
      };
      setBusyIds((previous) => [...previous, id]);
      setError(id, "");
      setPending((previous) => ({ ...previous, [id]: payload }));
      const message = await api<Message>(path + "/" + id + "/messages", {
        method: "POST",
        body: JSON.stringify(payload),
      });
      if (message.answer?.response_kind === "response") {
        window.dispatchEvent(new Event(responsesUpdated));
      }
      if (
        draftAtSend !== undefined &&
        draftVersions.current[reserved] === draftAtSend &&
        drafts[reserved]?.content === question
      ) {
        saveDraft(reserved, "");
        void flushDraft(reserved);
      }
      await reload(id);
      setPending((previous) => {
        const next = { ...previous };
        delete next[id];
        return next;
      });
    } catch (error) {
      setError(
        id,
        error instanceof Error
          ? error.message
          : t("Assistant unavailable. Try again."),
      );
    } finally {
      sending.current.delete(reserved);
      setBusyIds((previous) => previous.filter((value) => value !== id));
    }
  }
  async function update(body: object) {
    await api(path + "/" + selected, {
      method: "PATCH",
      body: JSON.stringify(body),
    });
    await Promise.all([listing(), reload(selected)]);
  }
  async function action(id?: string, decision?: Decision) {
    if (actionBusy) return;
    const ownerThread = selected;
    setActionBusy(true);
    setError(ownerThread, "");
    try {
      await api(path + "/" + ownerThread + "/actions" + (id ? "/" + id : ""), {
        method: "POST",
        body: JSON.stringify(
          id
            ? { decision }
            : {
                policy,
                justification,
                incident_id: incidentId ?? current?.thread.incident_id,
              },
        ),
      });
      window.dispatchEvent(new Event(responsesUpdated));
      await reload(ownerThread);
    } catch (error) {
      setError(
        ownerThread,
        error instanceof Error
          ? error.message
          : t("Assistant unavailable. Try again."),
      );
    } finally {
      setActionBusy(false);
    }
  }
  function submit(event: FormEvent) {
    event.preventDefault();
    void ask(text);
  }
  function preview(item: ResponseIntent, actionable: boolean) {
    return (
      <article key={item.id} className="assistant-action">
        <h3>{t("Response preview")}</h3>
        <ResponseLifecycle
          item={item}
          language={language}
          thread={selected}
          telegram={actionable}
          canRecord={actionable && !!item.lease}
          refresh={() => reload(selected)}
        />
        <details>
          <summary>{t("Response evidence")}</summary>
          <p>
            {t("Stored verdict")} · {t(item.original_judge_verdict)}
          </p>
          <p>
            {t("Evidence citations")} {item.evidence_ids.join(", ")}
          </p>
          {item.evidence_gaps.length > 0 && (
            <p>{item.evidence_gaps.join(" · ")}</p>
          )}
          {item.justification && <p>{item.justification}</p>}
          {item.firewall_identity && (
            <p>
              {t("Firewall")} <code>{item.firewall_identity}</code>
            </p>
          )}
        </details>
        {actionable &&
          item.status === "prepared" &&
          item.expires > Date.now() / 1000 && (
            <div className="assistant-controls">
              <button
                aria-pressed={selectedIntent === item.id}
                onClick={() =>
                  setSelectedIntents((previous) => ({
                    ...previous,
                    [selected]: selectedIntent === item.id ? "" : item.id,
                  }))
                }
              >
                {label("Select for chat", "Chọn để trò chuyện")}
              </button>
              <button
                disabled={actionBusy}
                onClick={() => void action(item.id, "approve")}
              >
                {t("Approve")}
              </button>
              <button
                disabled={actionBusy}
                onClick={() => void action(item.id, "reject")}
              >
                {t("Reject")}
              </button>
            </div>
          )}
      </article>
    );
  }

  if (!open) return null;
  return (
    <section
      id="assistant-workspace"
      ref={panel}
      tabIndex={-1}
      className="assistant-panel"
      aria-label={t("AI Assistant")}
    >
      <header className="assistant-header">
        <div className="assistant-heading">
          <h2>{t("AI Assistant")}</h2>
          <div className="assistant-controls">
            <button
              className="assistant-expand"
              type="button"
              onClick={onExpand}
            >
              {t(expanded ? "Restore split view" : "Expand Assistant")}
            </button>
            <button
              className="assistant-collapse"
              type="button"
              aria-label={t("Close assistant")}
              onClick={onClose}
            >
              {t("Collapse")}
            </button>
            <button
              className="assistant-return"
              type="button"
              onClick={onClose}
            >
              {t(incidentId ? "Return to incident" : "Return to workspace")}
            </button>
          </div>
        </div>
        <div className="assistant-threads">
          <select
            aria-label={label("Conversation history", "Lịch sử hội thoại")}
            value={selected}
            onChange={(event) => {
              select(event.target.value);
              setJustification("");
            }}
          >
            <option value="">
              {label("Select conversation", "Chọn hội thoại")}
            </option>
            {threads.map((thread) => (
              <option key={thread.id} value={thread.id}>
                {thread.title}
                {thread.archived ? " · " + label("Archived", "Đã lưu trữ") : ""}
              </option>
            ))}
          </select>
          <button
            disabled={creating}
            onClick={() =>
              void createThread().catch((error) =>
                setError(selected, error.message),
              )
            }
          >
            {label("New Chat", "Hội thoại mới")}
          </button>
          {more && (
            <button
              onClick={() =>
                void api<{ items: Thread[]; more: boolean }>(
                  path + "?offset=" + offset,
                )
                  .then((result) => {
                    setThreads((previous) => [
                      ...previous,
                      ...result.items.filter(
                        (thread) =>
                          !previous.some((item) => item.id === thread.id),
                      ),
                    ]);
                    setOffset((value) => value + result.items.length);
                    setMore(result.more);
                  })
                  .catch((error) => setError(selected, error.message))
              }
            >
              {label("More", "Xem thêm")}
            </button>
          )}
        </div>
        {selected && (
          <div className="assistant-threads">
            <button
              onClick={() => {
                const title = window.prompt(
                  label("Conversation title", "Tên hội thoại"),
                  current?.thread.title,
                );
                if (title?.trim())
                  void update({ title }).catch((error) =>
                    setError(selected, error.message),
                  );
              }}
            >
              {label("Rename", "Đổi tên")}
            </button>
            <button
              onClick={() =>
                void update({ archived: !current?.thread.archived }).catch(
                  (error) => setError(selected, error.message),
                )
              }
            >
              {current?.thread.archived
                ? label("Restore", "Khôi phục")
                : label("Archive", "Lưu trữ")}
            </button>
            <button
              disabled={!!current?.thread.archived}
              onClick={() =>
                void api<{ code: string }>(
                  path + "/" + selected + "/telegram-link",
                  { method: "POST" },
                )
                  .then((result) =>
                    setLink({ thread: selected, code: result.code }),
                  )
                  .catch((error) => setError(selected, error.message))
              }
            >
              {label("Link Telegram", "Liên kết Telegram")}
            </button>
          </div>
        )}
        {link?.thread === selected && (
          <p className="mono">
            {label(
              "Send in a private bot chat within 5 minutes",
              "Gửi trong chat riêng với bot trong 5 phút",
            )}{" "}
            <code>/link {link.code}</code>{" "}
            <CopyValue
              value={"/link " + link.code}
              label={t("Copy Telegram link command")}
              compact
            />
          </p>
        )}
        {contextId && (
          <div className="assistant-context identifier-value">
            <span>{t("Incident context")}</span>
            <Link to={"/console/incidents/" + encodeURIComponent(contextId)}>
              <code>{contextId}</code>
            </Link>
            <CopyValue
              value={contextId}
              label={t("Copy Incident ID")}
              compact
            />
          </div>
        )}
      </header>
      <div className="assistant-body" ref={scrollPane}>
        <div className="assistant-suggestions">
          {[
            "Review the last 24 hours",
            "Are any proposals pending approval?",
            "Why was this action recommended?",
          ].map((key) => (
            <button
              key={key}
              disabled={creating || busy || !!current?.thread.archived}
              onClick={() => void ask(t(key))}
            >
              {t(key)}
            </button>
          ))}
        </div>
        <div className="assistant-messages" role="log" aria-live="polite">
          {before && (
            <button onClick={() => void loadOlder(selected, before)}>
              {label("Older messages", "Tin nhắn cũ hơn")}
            </button>
          )}
          {!messages.length && (
            <p>
              {t("Ask about stored incidents or open an incident for context.")}
            </p>
          )}
          {messages.map((message) => {
            const chat = message.answer?.response_kind === "conversation";
            const isResponse = message.answer?.response_kind === "response";
            const requested = message.answer?.confirmation;
            const intent = currentActions.find(
              (item) => item.id === requested?.intent_id,
            );
            return (
              <article key={message.id}>
                <strong>{message.question}</strong>
                {message.error && <p role="alert">{message.error}</p>}
                {!message.answer && (
                  <p>
                    {message.status === "failed"
                      ? label(
                          "Request failed. Resend to retry.",
                          "Yêu cầu lỗi. Gửi lại để thử tiếp.",
                        )
                      : label("Processing", "Đang xử lý")}
                  </p>
                )}
                {chat && (
                  <div data-testid="copilot-conversation-reply">
                    <Markdown text={message.answer?.summary ?? ""} />
                  </div>
                )}
                {message.answer && !chat && (
                  <>
                    <p>{message.answer.summary}</p>
                    <p className="small muted">{message.answer.notice}</p>
                    {requested && intent && (
                      <section className="assistant-action">
                        <p>
                          {label("Selected intent", "Đề xuất đã chọn")}{" "}
                          <code>{intent.id}</code>{" "}
                          <CopyValue
                            value={intent.id}
                            label={t("Copy Intent ID")}
                            compact
                          />
                        </p>
                        <p>
                          {intent.case_id} / {intent.run_id} · {intent.target} ·{" "}
                          {intent.mode} · {intent.status}
                        </p>
                        {canDecide &&
                          message.id === latestMessageId &&
                          intent.status === "prepared" &&
                          intent.expires > Date.now() / 1000 &&
                          (!incidentId || incidentId === intent.case_id) &&
                          !current?.thread.archived && (
                            <button
                              disabled={actionBusy}
                              onClick={() =>
                                void action(intent.id, requested.decision)
                              }
                            >
                              {requested.decision === "approve"
                                ? label("Confirm approval", "Xác nhận duyệt")
                                : label(
                                    "Confirm rejection",
                                    "Xác nhận từ chối",
                                  )}
                            </button>
                          )}
                      </section>
                    )}
                    {message.answer.model_status === "unavailable" && (
                      <p>{t("Model unavailable; evidence is still shown.")}</p>
                    )}
                    {message.answer.fallback && (
                      <section aria-label={message.answer.fallback.label}>
                        <h3>{message.answer.fallback.label}</h3>
                        <Markdown text={message.answer.fallback.text} />
                      </section>
                    )}
                    {message.answer.truncated && (
                      <p>
                        {t(
                          "Results limited. Use the incident queue for all records.",
                        )}
                      </p>
                    )}
                    {!isResponse && <h3>{t("Evidence-based facts")}</h3>}
                    {message.answer.facts.map((fact) => (
                      <p key={fact.incident_id}>
                        <Link
                          to={
                            "/console/incidents/" +
                            encodeURIComponent(fact.incident_id)
                          }
                        >
                          {fact.incident_id}
                        </Link>
                        {" · "}
                        {t(fact.status)}
                        {" · "}
                        {t(fact.priority)}
                        {" · Wazuh "}
                        {fact.wazuh_level}
                        {fact.proposal.source_ip && (
                          <span className="mono">
                            {" · "}
                            {fact.proposal.source_ip}
                          </span>
                        )}
                        <br />
                        {t("Stored verdict")}:{" "}
                        {fact.verdict ?? t("Data unavailable")}
                        {" · "}
                        {t("Confidence")}:{" "}
                        {fact.confidence ?? t("Data unavailable")}
                        {" · grounded="}
                        {fact.grounded ?? "?"}
                        {!!(
                          fact.source_ips.length || fact.destination_ips.length
                        ) && (
                          <span className="mono">
                            <br />
                            {fact.source_ips.join(", ") || "?"} →{" "}
                            {fact.destination_ips.join(", ") || "?"}
                          </span>
                        )}
                        {fact.rules.map((rule) => (
                          <span key={rule.evidence_id}>
                            <br />
                            Wazuh {rule.rule_id || "?"} · level{" "}
                            {rule.level ?? "?"} · [{rule.evidence_id}]
                          </span>
                        ))}
                        <br />
                        {fact.policy_explanation}
                        {fact.missing_evidence && (
                          <span>
                            {" · "}
                            {t("Missing evidence")}
                          </span>
                        )}
                        <br />
                        <Link
                          to={
                            "/console/incidents/" +
                            encodeURIComponent(fact.incident_id)
                          }
                        >
                          {t("Open evidence and review proposal")}
                        </Link>
                      </p>
                    ))}
                    <details hidden={isResponse}>
                      <summary>{t("Evidence citations")}</summary>
                      {message.answer.citations.map((citation) => (
                        <div key={citation.incident_id + citation.id}>
                          <Link
                            to={
                              "/console/alerts/" +
                              encodeURIComponent(citation.id)
                            }
                          >
                            [{citation.source}:{citation.id}]
                          </Link>
                        </div>
                      ))}
                    </details>
                    {message.answer.related && (
                      <details>
                        <summary>
                          {label(
                            "Related investigations (historical)",
                            "Điều tra liên quan (lịch sử)",
                          )}
                        </summary>
                        {message.answer.related.map((item) => (
                          <p key={item.run_id}>
                            <Link
                              to={
                                "/console/incidents/" +
                                encodeURIComponent(item.incident_id)
                              }
                            >
                              {item.incident_id}
                            </Link>{" "}
                            · {item.status}
                          </p>
                        ))}
                      </details>
                    )}
                    <details hidden={isResponse}>
                      <summary>{t("Stored AI analysis")}</summary>
                      <pre className="json">
                        {JSON.stringify(message.answer.analysis, null, 2)}
                      </pre>
                    </details>
                    {message.answer.interpretation && (
                      <>
                        <h3>{t("AI interpretation")}</h3>
                        <Markdown text={message.answer.interpretation} />
                      </>
                    )}
                  </>
                )}
              </article>
            );
          })}
          <div ref={messagesEnd} />
          {busy && <p role="status">{t("Reading evidence…")}</p>}
        </div>
        {!!currentActions.length && (
          <section
            aria-label={t("Current responses")}
            className="assistant-responses"
          >
            <h3>{t("Current responses")}</h3>
            {currentActions.map((item) => preview(item, canDecide))}
          </section>
        )}
        {!!history.length && (
          <details className="assistant-responses response-disclosure">
            <summary>
              {t("Historical responses")} ({history.length})
            </summary>
            {history.map((item) => (
              <details className="response-disclosure" key={item.id}>
                <summary>
                  {lifecycleLabel(item.status, language)} · {item.case_id}
                </summary>
                {preview(item, false)}
              </details>
            ))}
          </details>
        )}
        {(errors[selected] || errors[""]) && (
          <p role="alert">
            {errors[selected] || errors[""]}{" "}
            {pending[selected] && (
              <button
                onClick={() =>
                  void ask(pending[selected].message, pending[selected])
                }
              >
                {label("Retry", "Thử lại")}
              </button>
            )}
          </p>
        )}
        {canDecide &&
          selected &&
          !current?.thread.archived &&
          (incidentId || current?.thread.incident_id) && (
            <details className="assistant-action">
              <summary>
                {label("Prepare response", "Chuẩn bị phản ứng")}
              </summary>
              <select
                aria-label={label("Approval policy", "Chính sách duyệt")}
                value={policy}
                onChange={(event) => setPolicy(event.target.value)}
              >
                <option value="standard">
                  {label("Standard", "Tiêu chuẩn")}
                </option>
                <option value="manual_analyst">
                  {label("Manual analyst", "Chuyên viên xác nhận")}
                </option>
              </select>
              {policy === "manual_analyst" && (
                <textarea
                  aria-label={label("Justification", "Lý do")}
                  maxLength={1000}
                  value={justification}
                  onChange={(event) => setJustification(event.target.value)}
                />
              )}
              <button
                disabled={
                  actionBusy ||
                  (policy === "manual_analyst" &&
                    justification.trim().length < 8)
                }
                onClick={() => void action()}
              >
                {label("Preview", "Xem trước")}
              </button>
            </details>
          )}
      </div>
      <div className="assistant-composer">
        <form onSubmit={submit}>
          <label className="sr-only" htmlFor="assistant-question">
            {t("Ask the assistant")}
          </label>
          <textarea
            id="assistant-question"
            value={text}
            disabled={creating || !current || !!current.thread.archived}
            maxLength={2000}
            required
            placeholder={t("Ask the assistant")}
            onChange={(event) => saveDraft(selected, event.target.value)}
            onBlur={() => void flushDraft(selected)}
            rows={3}
            onKeyDown={(event) => {
              if (
                event.key === "Enter" &&
                (event.ctrlKey || event.metaKey) &&
                !busy &&
                text.trim()
              ) {
                event.preventDefault();
                void ask(text);
              }
            }}
          />
          <button
            disabled={
              creating || busy || !text.trim() || !!current?.thread.archived
            }
          >
            {t("Send")}
          </button>
        </form>
        {selected && !!drafts[selected]?.revision && (
          <small role="status" className="muted">
            {savingDrafts[selected]
              ? label("Draft not yet saved", "Bản nháp chưa được lưu")
              : label("Draft saved", "Đã lưu bản nháp")}
          </small>
        )}
      </div>
    </section>
  );
}
