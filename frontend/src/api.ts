import { useCallback, useEffect, useState } from "react";

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}
export const responsesUpdated = "agentsoc:responses-updated";
let csrf = "";
export function setCsrf(value: string) {
  csrf = value;
}
export async function api<T>(
  path: string,
  options: RequestInit = {},
): Promise<T> {
  const response = await fetch("/api/v1" + path, {
    ...options,
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      ...(csrf ? { "X-CSRF-Token": csrf } : {}),
      ...options.headers,
    },
  });
  const body = await response
    .json()
    .catch(() => ({ detail: "Server returned an unreadable response" }));
  if (!response.ok) {
    if (response.status === 401 && !path.startsWith("/auth/"))
      window.dispatchEvent(new Event("agentsoc:unauthorized"));
    throw new ApiError(
      response.status,
      body.error?.message ?? body.detail ?? "Request failed",
    );
  }
  return body as T;
}
export function useData<T>(path: string, interval = 15000) {
  const [result, setResult] = useState<{ path: string; data?: T }>();
  const [errorPath, setErrorPath] = useState(path);
  const [error, setError] = useState<string>();
  const [loading, setLoading] = useState(true);
  const [updated, setUpdated] = useState<number>();
  const [version, setVersion] = useState(0);
  useEffect(() => {
    const controller = new AbortController();
    setLoading(true);
    setError(undefined);
    api<T>(path, { signal: controller.signal })
      .then((value) => {
        if (controller.signal.aborted) return;
        setResult({ path, data: value });
        setError(undefined);
        setUpdated(Date.now());
      })
      .catch((e: unknown) => {
        if (!controller.signal.aborted && e instanceof Error) {
          setErrorPath(path);
          setError(e.message);
        }
      })
      .finally(() => {
        if (!controller.signal.aborted) setLoading(false);
      });
    return () => controller.abort();
  }, [path, version]);
  useEffect(() => {
    const timer = setInterval(() => setVersion((v) => v + 1), interval);
    return () => clearInterval(timer);
  }, [interval]);
  const refresh = useCallback(() => setVersion((v) => v + 1), []);
  return {
    data: result?.path === path ? result.data : undefined,
    error: errorPath === path ? error : undefined,
    loading: result?.path !== path && errorPath !== path ? true : loading,
    updated,
    refresh,
  };
}
