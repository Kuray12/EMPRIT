import { useState, type FormEvent } from "react";
import { useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Copy, MoreHorizontal, UserPlus, Users as UsersIcon } from "lucide-react";
import { api, ApiError } from "../api/client";
import { ROLE_LABEL, type Delivery, type Role, type Tenant, type UserRow } from "../api/types";
import { useAuth } from "../auth/AuthProvider";
import { useIsPlatformView } from "../auth/acting";
import { useReauth } from "../auth/ReauthProvider";
import { EmblemLoader } from "../components/Brand";
import { Alert, Badge, EmptyState, Field, Modal, PageHeader, Panel, fmtDate, relTime } from "../components/Ui";

const STATUS_TONE = { active: "success", pending_activation: "warning", suspended: "danger" } as const;
const STATUS_LABEL = { active: "Active", pending_activation: "Pending activation", suspended: "Suspended" };

function LinkDelivery({ d, label }: { d: Delivery; label: string }) {
  if (d.delivery === "email") return <Alert tone="success">{label} sent by email. Valid until {fmtDate(d.expires_at)}.</Alert>;
  return (
    <>
      <Alert tone="warning">Email delivery is not configured. Share this single-use link with the user over a trusted channel. It is shown only once and expires {fmtDate(d.expires_at)}.</Alert>
      <div className="secret-box" style={{ marginBottom: 10 }}>{d.url}</div>
      <button className="btn" onClick={() => navigator.clipboard.writeText(d.url ?? "")}><Copy size={14} /> Copy link</button>
    </>
  );
}

function CreateUserModal({ onClose }: { onClose: () => void }) {
  
  const qc = useQueryClient();
  const isSuper = useIsPlatformView();
  const tenants = useQuery({ queryKey: ["tenants"], queryFn: () => api<{ items: Tenant[] }>("/api/v1/tenants"), enabled: isSuper });
  const [form, setForm] = useState({ email: "", full_name: "", role: "security_analyst" as Role, tenant_id: "" });
  const [result, setResult] = useState<{ activation: Delivery } | null>(null);
  const [error, setError] = useState<ApiError | null>(null);

  const m = useMutation({
    mutationFn: () => api<{ activation: Delivery }>("/api/v1/users", {
      method: "POST",
      body: { email: form.email, full_name: form.full_name, role: form.role, ...(isSuper && form.role !== "superadmin" ? { tenant_id: form.tenant_id } : {}) },
    }),
    onSuccess: (r) => { setResult(r); qc.invalidateQueries({ queryKey: ["users"] }); },
    onError: (e) => setError(e as ApiError),
  });
  const fieldErr = (f: string) => error?.fields?.find((x) => x.field === f)?.message;

  return (
    <Modal title={result ? "Invitation created" : "Invite user"} onClose={onClose}>
      {result ? (
        <>
          <div className="modal__body">
            <p className="muted" style={{ marginBottom: 12 }}>The account is in <strong>Pending Activation</strong>. The user sets their own password and must enrol MFA before first access.</p>
            <LinkDelivery d={result.activation} label="Invitation" />
          </div>
          <div className="modal__foot"><button className="btn btn--primary" onClick={onClose}>Done</button></div>
        </>
      ) : (
        <form onSubmit={(e: FormEvent) => { e.preventDefault(); setError(null); m.mutate(); }}>
          <div className="modal__body">
            {error && !error.fields && <Alert tone="danger">{error.message}</Alert>}
            <Field id="u-name" label="Full name" error={fieldErr("full_name")}>
              <input id="u-name" className="input" value={form.full_name} onChange={(e) => setForm({ ...form, full_name: e.target.value })} required autoFocus />
            </Field>
            <Field id="u-email" label="Email" error={fieldErr("email")}>
              <input id="u-email" className="input" type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} required />
            </Field>
            <Field id="u-role" label="Role" help={form.role === "company_admin" ? "Manages users, scope, schedules and integrations for the organization." : form.role === "superadmin" ? "Global platform administrator with access to every organization." : "Runs approved scans, investigates findings and threat intelligence."}>
              <select id="u-role" className="input" value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value as Role })}>
                <option value="security_analyst">Security Analyst</option>
                <option value="company_admin">Company Administrator</option>
                {isSuper && <option value="superadmin">Superadmin</option>}
              </select>
            </Field>
            {isSuper && form.role !== "superadmin" && (
              <Field id="u-tenant" label="Organization">
                <select id="u-tenant" className="input" value={form.tenant_id} onChange={(e) => setForm({ ...form, tenant_id: e.target.value })} required>
                  <option value="">Select organization…</option>
                  {tenants.data?.items.filter((t) => t.status === "active").map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}
                </select>
              </Field>
            )}
          </div>
          <div className="modal__foot">
            <button type="button" className="btn btn--ghost" onClick={onClose}>Cancel</button>
            <button className="btn btn--primary" disabled={m.isPending}>{m.isPending ? "Creating…" : "Create and invite"}</button>
          </div>
        </form>
      )}
    </Modal>
  );
}

type Action = { key: string; label: string; danger?: boolean; when: (u: UserRow) => boolean };
const ACTIONS: Action[] = [
  { key: "resend-invitation", label: "Resend invitation", when: (u) => u.status === "pending_activation" },
  { key: "unlock", label: "Unlock sign-in", when: (u) => u.locked },
  { key: "password-reset", label: "Issue password reset link", when: (u) => u.status === "active" },
  { key: "reset-mfa", label: "Reset MFA", danger: true, when: (u) => u.mfa_enrolled },
  { key: "suspend", label: "Suspend", danger: true, when: (u) => u.status !== "suspended" },
  { key: "reactivate", label: "Reactivate", when: (u) => u.status === "suspended" },
  { key: "delete", label: "Delete user", danger: true, when: () => true },
];

function UserDrawer({ user, onClose }: { user: UserRow; onClose: () => void }) {
  const { me, can } = useAuth();
  const qc = useQueryClient();
  const withReauth = useReauth();
  const [error, setError] = useState<string | null>(null);
  const [delivery, setDelivery] = useState<{ d: Delivery; label: string } | null>(null);
  const [role, setRole] = useState<Role>(user.role);
  const self = me?.user.id === user.id;
  const manage = can("tenant.users.manage");

  async function run(a: Action) {
    if (a.danger && !window.confirm(`${a.label} for ${user.email}?`)) return;
    setError(null);
    try {
      const r = await withReauth(() =>
        a.key === "delete" ? api<Record<string, unknown>>(`/api/v1/users/${user.id}`, { method: "DELETE" })
          : api<Record<string, unknown>>(`/api/v1/users/${user.id}/${a.key}`, { method: "POST" }));
      if (r && "activation" in r) setDelivery({ d: r.activation as Delivery, label: "Invitation" });
      if (r && "reset" in r) setDelivery({ d: r.reset as Delivery, label: "Password reset link" });
      await qc.invalidateQueries({ queryKey: ["users"] });
      if (a.key === "delete") onClose();
    } catch (e) {
      if (!(e instanceof ApiError && e.code === "reauth_cancelled")) setError(e instanceof ApiError ? e.message : "Action failed.");
    }
  }

  async function saveRole() {
    setError(null);
    try {
      await api(`/api/v1/users/${user.id}`, { method: "PATCH", body: { role } });
      await qc.invalidateQueries({ queryKey: ["users"] });
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Update failed.");
    }
  }

  return (
    <div className="drawer" role="dialog" aria-label={`User ${user.email}`}>
      <div className="drawer__head">
        <div><h2>{user.full_name}</h2><div className="cell-secondary">{user.email}</div></div>
        <button className="btn btn--ghost" onClick={onClose}>Close</button>
      </div>
      <div className="drawer__body stack">
        {error && <Alert tone="danger">{error}</Alert>}
        {delivery && <LinkDelivery d={delivery.d} label={delivery.label} />}
        <dl className="kv">
          <dt>Status</dt><dd><Badge tone={STATUS_TONE[user.status]}>{STATUS_LABEL[user.status]}</Badge>{user.locked && <> <Badge tone="danger">Locked</Badge></>}</dd>
          <dt>Role</dt><dd>{ROLE_LABEL[user.role]}</dd>
          <dt>Organization</dt><dd>{user.tenant_name ?? "Platform"}</dd>
          <dt>MFA</dt><dd>{user.mfa_enrolled ? <Badge tone="success">Enrolled</Badge> : <Badge tone="warning">Not enrolled</Badge>}</dd>
          <dt>Last sign-in</dt><dd>{fmtDate(user.last_login_at)}</dd>
          <dt>Created</dt><dd>{fmtDate(user.created_at)}</dd>
          <dt>User ID</dt><dd className="mono">{user.id}</dd>
        </dl>
        {manage && !self && user.role !== "superadmin" && (
          <Panel title="Role">
            <div className="row">
              <select className="input" value={role} onChange={(e) => setRole(e.target.value as Role)} aria-label="Role">
                <option value="security_analyst">Security Analyst</option>
                <option value="company_admin">Company Administrator</option>
              </select>
              <button className="btn" disabled={role === user.role} onClick={saveRole}>Save</button>
            </div>
            <p className="subtle" style={{ fontSize: 12, marginTop: 8 }}>Changing a role signs the user out of all sessions.</p>
          </Panel>
        )}
        {manage && !self && (
          <Panel title="Actions">
            <div className="row" style={{ flexWrap: "wrap" }}>
              {ACTIONS.filter((a) => a.when(user)).map((a) => (
                <button key={a.key} className={a.danger ? "btn btn--danger" : "btn"} onClick={() => run(a)}>{a.label}</button>
              ))}
            </div>
            <p className="subtle" style={{ fontSize: 12, marginTop: 8 }}>Reset MFA, password reset and deletion require identity confirmation. Every action is audited.</p>
          </Panel>
        )}
        {self && <Alert tone="info">This is your account. Manage your own credentials under Account security.</Alert>}
      </div>
    </div>
  );
}

export function UsersPage() {
  const { can } = useAuth();
  const [params, setParams] = useSearchParams();
  const [creating, setCreating] = useState(false);
  const [selected, setSelected] = useState<UserRow | null>(null);
  const [q, setQ] = useState(params.get("q") ?? "");
  const status = params.get("status") ?? "";
  const role = params.get("role") ?? "";
  const page = Number(params.get("page") ?? "0");
  const limit = 50;
  const qs = new URLSearchParams({ limit: String(limit), offset: String(page * limit) });
  if (params.get("q")) qs.set("q", params.get("q")!);
  if (status) qs.set("status", status);
  if (role) qs.set("role", role);

  const users = useQuery({ queryKey: ["users", qs.toString()], queryFn: () => api<{ items: UserRow[]; total: number }>(`/api/v1/users?${qs}`) });
  const setParam = (k: string, v: string) => { const n = new URLSearchParams(params); if (v) n.set(k, v); else n.delete(k); n.delete("page"); setParams(n); };
  const fresh = selected && users.data?.items.find((u) => u.id === selected.id);

  return (
    <>
      <PageHeader crumbs={["Administration", "User Management"]} title="User Management" description="Accounts, roles and access for your organization. MFA is mandatory for every role."
        actions={can("tenant.users.manage") && <button className="btn btn--primary" onClick={() => setCreating(true)}><UserPlus size={15} /> Invite user</button>} />
      <Panel flush>
        <form className="table-toolbar" onSubmit={(e) => { e.preventDefault(); setParam("q", q); }}>
          <input className="input input--sm" placeholder="Search name or email" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search users" />
          <select className="input input--sm" value={status} onChange={(e) => setParam("status", e.target.value)} aria-label="Filter by status">
            <option value="">All statuses</option><option value="active">Active</option><option value="pending_activation">Pending activation</option><option value="suspended">Suspended</option>
          </select>
          <select className="input input--sm" value={role} onChange={(e) => setParam("role", e.target.value)} aria-label="Filter by role">
            <option value="">All roles</option><option value="company_admin">Company Administrator</option><option value="security_analyst">Security Analyst</option><option value="superadmin">Superadmin</option>
          </select>
        </form>
        {users.isLoading ? <EmblemLoader /> : users.error ? <div className="panel__body"><Alert tone="danger">{(users.error as Error).message}</Alert></div> :
          users.data!.items.length === 0 ? <EmptyState icon={<UsersIcon size={22} />} title="No users match these filters" /> : (
            <div className="table-wrap">
              <table className="data">
                <thead><tr><th>User</th><th>Role</th><th>Organization</th><th>Status</th><th>MFA</th><th>Last sign-in</th><th><span className="sr-only">Actions</span></th></tr></thead>
                <tbody>
                  {users.data!.items.map((u) => (
                    <tr key={u.id} className="clickable" onClick={() => setSelected(u)}>
                      <td><div className="cell-primary">{u.full_name}</div><div className="cell-secondary">{u.email}</div></td>
                      <td className="role-tag">{ROLE_LABEL[u.role]}</td>
                      <td className="cell-secondary">{u.tenant_name ?? "Platform"}</td>
                      <td><Badge tone={STATUS_TONE[u.status]}>{STATUS_LABEL[u.status]}</Badge>{u.locked && <> <Badge tone="danger">Locked</Badge></>}</td>
                      <td>{u.mfa_enrolled ? <Badge tone="success" plain>Enrolled</Badge> : <Badge tone="neutral" plain>—</Badge>}</td>
                      <td className="cell-secondary nowrap">{relTime(u.last_login_at)}</td>
                      <td><button className="btn btn--ghost btn--icon" aria-label={`Open ${u.email}`} onClick={(e) => { e.stopPropagation(); setSelected(u); }}><MoreHorizontal size={16} /></button></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        {users.data && (
          <div className="table-footer">
            <span>{users.data.total} user{users.data.total === 1 ? "" : "s"}</span>
            <div className="row">
              <button className="btn" disabled={page === 0} onClick={() => setParams((p) => { p.set("page", String(page - 1)); return p; })}>Previous</button>
              <button className="btn" disabled={(page + 1) * limit >= users.data.total} onClick={() => setParams((p) => { p.set("page", String(page + 1)); return p; })}>Next</button>
            </div>
          </div>
        )}
      </Panel>
      {creating && <CreateUserModal onClose={() => setCreating(false)} />}
      {selected && <UserDrawer key={selected.id} user={fresh ?? selected} onClose={() => setSelected(null)} />}
    </>
  );
}
