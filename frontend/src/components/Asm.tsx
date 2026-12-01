import { useQuery } from "@tanstack/react-query";
import { api } from "../api/client";
import type { Tenant } from "../api/types";
import { useAuth } from "../auth/AuthProvider";
import { useIsPlatformView } from "../auth/acting";

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];
export const SEV_LABEL: Record<Severity, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };

/** Severity is always text + colour mark (never colour alone). */
export function Sev({ s }: { s: string }) {
  const sev = (SEVERITIES.includes(s as Severity) ? s : "info") as Severity;
  return <span className={`sev sev--${sev}`}>{SEV_LABEL[sev]}</span>;
}

export const FINDING_STATUS: Record<string, string> = {
  open: "Open", in_progress: "In progress", pending_validation: "Pending validation", resolved: "Resolved",
  reopened: "Reopened", unable_to_verify: "Unable to verify", accepted_risk: "Accepted risk", false_positive: "False positive",
};

export function FindingStatus({ s }: { s: string }) {
  return <span className={`fstatus fstatus--${s}`}>{FINDING_STATUS[s] ?? s}</span>;
}

export const SCAN_STATUS: Record<string, string> = { queued: "Queued", running: "Running", completed: "Completed", failed: "Failed", cancelled: "Stopped" };

export function ScanStatus({ s }: { s: string }) {
  return <span className={`scanstatus scanstatus--${s}`}>{SCAN_STATUS[s] ?? s}</span>;
}

/** Superadmins act on a chosen tenant; tenant users always act on their own (enforced server-side). */
export function useTenantChoice() {
  const { me } = useAuth();
  const isSuper = useIsPlatformView() && me?.user.role === "superadmin";
  const tenants = useQuery({ queryKey: ["tenants"], queryFn: () => api<{ items: Tenant[] }>("/api/v1/tenants"), enabled: isSuper });
  return { isSuper, tenants: tenants.data?.items.filter((t) => t.status === "active") ?? [] };
}

export function TenantSelect({ value, onChange, id = "tenant" }: { value: string; onChange: (v: string) => void; id?: string }) {
  const { isSuper, tenants } = useTenantChoice();
  if (!isSuper) return null;
  return (
    <div className="field">
      <label htmlFor={id}>Organization</label>
      <select id={id} className="input" value={value} onChange={(e) => onChange(e.target.value)} required>
        <option value="">Select organization…</option>
        {tenants.map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
      </select>
    </div>
  );
}

export function KindLabel({ k }: { k: string }) {
  const map: Record<string, string> = { domain: "Domain", subdomain: "Subdomain", ip: "IP address", service: "Service", web: "Web endpoint", cidr: "IP range" };
  return <span className="kind">{map[k] ?? k}</span>;
}
