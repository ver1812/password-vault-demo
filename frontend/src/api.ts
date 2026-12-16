import { useEffect, useRef } from "react";
import type { EncryptedEntry, Envelopes } from "./crypto";

export type Session = { username: string | null; csrf_token: string; expires_at: string | null };
export type Vault = Envelopes & { id: string; revision: number };
export type StoredEntry = EncryptedEntry & { id: string; revision: number };

export class ApiError extends Error {
  constructor(public status: number, message: string) { super(message); }
}

let csrfToken = "";
export function acceptSession(session: Session) {
  csrfToken = session.csrf_token;
}

export async function api<T>(path: string, method = "GET", data?: object, signal?: AbortSignal): Promise<T> {
  const timeout = AbortSignal.timeout(60000);
  const response = await fetch("/api/" + path, {
    method,
    signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
    credentials: "same-origin",
    mode: "same-origin",
    redirect: "error",
    cache: "no-store",
    headers: method === "GET" ? {} : { "X-CSRFToken": csrfToken, "Content-Type": "application/json" },
    body: data === undefined ? undefined : JSON.stringify(data),
  });
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    throw new ApiError(response.status, typeof body.error === "string" ? body.error : "The request could not be completed.");
  }
  return response.status === 204 ? undefined as T : await response.json();
}


// Cancel reads and writes when their unlocked view or recovery flow disappears.
// A write may already have reached the server; revisions govern the next retry.
export function useScopedApi() {
  const lifetime = useRef<AbortController | null>(null);
  useEffect(() => {
    const controller = new AbortController();
    lifetime.current = controller;
    return () => controller.abort();
  }, []);
  return function request<T>(path: string, method = "GET", data?: object) {
    return api<T>(path, method, data, lifetime.current?.signal);
  };
}
