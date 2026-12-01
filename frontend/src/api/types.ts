export type Role = "superadmin" | "company_admin" | "security_analyst";

export interface Me {
  user: { id: string; email: string; full_name: string; role: Role; tenant_id: string | null; tenant_name: string | null };
  permissions: string[];
  mfa_enrolled: boolean;
  password_change_required: boolean;
  dev_mfa_bypass: boolean;
  session: { id: string; reauth_at: string | null; idle_timeout_minutes: number };
}

export interface UserRow {
  id: string;
  email: string;
  full_name: string;
  role: Role;
  status: "pending_activation" | "active" | "suspended";
  tenant_id: string | null;
  tenant_name: string | null;
  mfa_enrolled: boolean;
  locked: boolean;
  last_login_at: string | null;
  created_at: string | null;
}

export interface Tenant {
  id: string;
  name: string;
  slug: string;
  industry: string | null;
  country: string | null;
  timezone: string;
  status: "active" | "suspended";
  created_at: string | null;
  user_count: number | null;
}

export interface AuditEvent {
  id: number;
  event_id: string;
  occurred_at: string;
  actor_email: string | null;
  actor_role: string | null;
  tenant_id: string | null;
  action: string;
  target_type: string | null;
  target_id: string | null;
  result: "success" | "failure" | "denied";
  source_ip: string | null;
  user_agent: string | null;
  correlation_id: string | null;
  before: Record<string, unknown> | null;
  after: Record<string, unknown> | null;
  metadata: Record<string, unknown>;
  hash: string;
  prev_hash: string;
}

export interface ModuleInfo {
  section: string;
  key: string;
  name: string;
  status: "available" | "planned";
  phase: number;
  permission?: string;
  allowed?: boolean;
  rating_weight?: number;
  coverage?: string;
}

export interface Delivery {
  delivery: "email" | "manual";
  url: string | null;
  expires_at: string;
}

export const ROLE_LABEL: Record<Role, string> = {
  superadmin: "Superadmin",
  company_admin: "Company Administrator",
  security_analyst: "Security Analyst",
};
