/** Thin fetch wrapper: same-origin cookies, CSRF double-submit header, typed errors. */
import { getActing } from "../auth/acting";

function contextHeaders(): Record<string, string> {
  const a = getActing();
  return a ? { "X-Emprit-Tenant": a.id } : {};
}
export class ApiError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
    public fields?: { field: string; message: string }[],
    public correlationId?: string,
  ) {
    super(message);
  }
}

let csrfToken: string | null = null;

async function ensureCsrf(): Promise<string> {
  if (csrfToken) return csrfToken;
  const r = await fetch("/api/v1/auth/csrf", { credentials: "same-origin" });
  const body = await r.json();
  csrfToken = body.csrf_token as string;
  return csrfToken;
}

type Opts = { method?: string; body?: unknown; signal?: AbortSignal };

export async function api<T = unknown>(path: string, opts: Opts = {}): Promise<T> {
  const method = opts.method ?? "GET";
  const headers: Record<string, string> = { Accept: "application/json", ...contextHeaders() };
  if (method !== "GET") {
    headers["X-CSRF-Token"] = await ensureCsrf();
    headers["Content-Type"] = "application/json";
  }
  const r = await fetch(path, {
    method,
    headers,
    credentials: "same-origin",
    body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
    signal: opts.signal,
  });
  if (r.status === 204) return undefined as T;
  const isJson = r.headers.get("content-type")?.includes("application/json");
  const data = isJson ? await r.json() : null;
  if (!r.ok) {
    const d = data?.detail ?? {};
    if (d.code === "csrf_failed") csrfToken = null;
    throw new ApiError(r.status, d.code ?? "error", d.message ?? `Request failed (${r.status})`, d.fields, d.correlation_id);
  }
  return data as T;
}

/** Download a file response (audit exports) through the same auth path. */
export async function download(path: string): Promise<void> {
  const r = await fetch(path, { credentials: "same-origin", headers: contextHeaders() });
  if (!r.ok) {
    const d = (await r.json().catch(() => ({})))?.detail ?? {};
    throw new ApiError(r.status, d.code ?? "error", d.message ?? "Download failed");
  }
  const blob = await r.blob();
  const name = /filename="([^"]+)"/.exec(r.headers.get("content-disposition") ?? "")?.[1] ?? "export";
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  URL.revokeObjectURL(url);
}

export function resetCsrf() {
  csrfToken = null;
}

/** Multipart upload (logos, report verification) with the CSRF header. */
export async function upload<T = unknown>(path: string, file: File): Promise<T> {
  const fd = new FormData();
  fd.append("file", file);
  const r = await fetch(path, { method: "POST", body: fd, credentials: "same-origin", headers: { "X-CSRF-Token": await ensureCsrf(), Accept: "application/json", ...contextHeaders() } });
  const data = r.headers.get("content-type")?.includes("application/json") ? await r.json() : null;
  if (!r.ok) {
    const d = data?.detail ?? {};
    throw new ApiError(r.status, d.code ?? "error", d.message ?? `Upload failed (${r.status})`);
  }
  return data as T;
}
