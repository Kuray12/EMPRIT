/** Superadmin organization context. While set, every API request carries X-Emprit-Tenant and the backend
 * runs it inside that organization (tenant-scoped, audited). Persisted per browser tab session. */
import { useSyncExternalStore } from "react";
import { useAuth } from "./AuthProvider";

export interface Acting { id: string; name: string }
const KEY = "emprit.actingTenant";
let current: Acting | null = (() => {
  try { return JSON.parse(sessionStorage.getItem(KEY) ?? "null"); } catch { return null; }
})();
const listeners = new Set<() => void>();

export function getActing(): Acting | null {
  return current;
}

export function setActing(a: Acting | null): void {
  current = a;
  if (a) sessionStorage.setItem(KEY, JSON.stringify(a)); else sessionStorage.removeItem(KEY);
  listeners.forEach((l) => l());
}

export function useActing(): Acting | null {
  return useSyncExternalStore((l) => { listeners.add(l); return () => listeners.delete(l); }, () => current);
}

/** True for a superadmin looking at the whole platform (not inside an organization). */
export function useIsPlatformView(): boolean {
  const { me } = useAuth();
  const acting = useActing();
  return me?.user.role === "superadmin" && !acting;
}

/** Enter (or leave, with null) an organization: audited server-side, cache cleared so nothing from the
 * previous context is shown. */
export function useSwitchOrg() {
  return async (org: Acting | null, qc: { clear: () => void }, go: (path: string) => void) => {
    const { api } = await import("../api/client");
    setActing(null);   // the context call itself is a platform request
    await api("/api/v1/platform/context", { method: "POST", body: { tenant_id: org?.id ?? null } });
    setActing(org);
    qc.clear();
    go("/");
  };
}
