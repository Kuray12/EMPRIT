import { useState, type FormEvent } from "react";
import { useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Building2, Plus } from "lucide-react";
import { api, ApiError } from "../api/client";
import type { Tenant } from "../api/types";
import { useAuth } from "../auth/AuthProvider";
import { useIsPlatformView } from "../auth/acting";
import { useReauth } from "../auth/ReauthProvider";
import { EmblemLoader } from "../components/Brand";
import { Alert, Badge, EmptyState, Field, Modal, PageHeader, Panel, fmtDate } from "../components/Ui";

type Form = { name: string; slug: string; industry: string; country: string; timezone: string };

function ProfileFields({ form, set, withSlug, errors }: { form: Form; set: (f: Form) => void; withSlug?: boolean; errors?: ApiError | null }) {
  const fe = (f: string) => errors?.fields?.find((x) => x.field === f)?.message;
  return (
    <>
      <Field id="t-name" label="Organization name" error={fe("name")}>
        <input id="t-name" className="input" value={form.name} onChange={(e) => set({ ...form, name: e.target.value })} required minLength={2} />
      </Field>
      {withSlug && (
        <Field id="t-slug" label="Identifier" help="Lowercase letters, digits and hyphens. Cannot be changed later." error={fe("slug")}>
          <input id="t-slug" className="input mono" value={form.slug} onChange={(e) => set({ ...form, slug: e.target.value.toLowerCase() })} required pattern="[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?" />
        </Field>
      )}
      <Field id="t-industry" label="Industry" help="Used to correlate sector-targeted threat intelligence (Phase 5).">
        <input id="t-industry" className="input" value={form.industry} onChange={(e) => set({ ...form, industry: e.target.value })} placeholder="e.g. Banking, Government, Healthcare" />
      </Field>
      <div className="row" style={{ alignItems: "flex-start" }}>
        <div style={{ flex: 1 }}>
          <Field id="t-country" label="Country (ISO code)" error={fe("country")}>
            <input id="t-country" className="input" value={form.country} onChange={(e) => set({ ...form, country: e.target.value.toUpperCase().slice(0, 2) })} placeholder="ID" />
          </Field>
        </div>
        <div style={{ flex: 2 }}>
          <Field id="t-tz" label="Time zone">
            <input id="t-tz" className="input" value={form.timezone} onChange={(e) => set({ ...form, timezone: e.target.value })} placeholder="Asia/Jakarta" />
          </Field>
        </div>
      </div>
    </>
  );
}

const toBody = (f: Form) => ({ name: f.name, industry: f.industry || null, country: f.country || null, timezone: f.timezone || "UTC" });
const fromTenant = (t: Tenant): Form => ({ name: t.name, slug: t.slug, industry: t.industry ?? "", country: t.country ?? "", timezone: t.timezone });

function OwnOrganization() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const org = useQuery({ queryKey: ["organization"], queryFn: () => api<Tenant>("/api/v1/organization") });
  const [form, setForm] = useState<Form | null>(null);
  const [error, setError] = useState<ApiError | null>(null);
  const [saved, setSaved] = useState(false);
  const save = useMutation({
    mutationFn: (f: Form) => api<Tenant>("/api/v1/organization", { method: "PATCH", body: toBody(f) }),
    onSuccess: () => { setSaved(true); setForm(null); qc.invalidateQueries({ queryKey: ["organization"] }); qc.invalidateQueries({ queryKey: ["me"] }); },
    onError: (e) => setError(e as ApiError),
  });
  if (org.isLoading) return <EmblemLoader />;
  if (org.error) return <Alert tone="danger">{(org.error as Error).message}</Alert>;
  const t = org.data!;
  const editable = can("tenant.org.manage");
  const f = form ?? fromTenant(t);
  return (
    <div className="grid grid-12">
      <div className="span-7">
        <Panel title="Organization profile">
          {saved && <Alert tone="success">Profile updated.</Alert>}
          {error && !error.fields && <Alert tone="danger">{error.message}</Alert>}
          {editable ? (
            <form onSubmit={(e: FormEvent) => { e.preventDefault(); setError(null); setSaved(false); save.mutate(f); }}>
              <ProfileFields form={f} set={setForm} errors={error} />
              <button className="btn btn--primary" disabled={!form || save.isPending}>Save changes</button>
            </form>
          ) : (
            <dl className="kv"><dt>Name</dt><dd>{t.name}</dd><dt>Industry</dt><dd>{t.industry ?? "—"}</dd><dt>Country</dt><dd>{t.country ?? "—"}</dd><dt>Time zone</dt><dd>{t.timezone}</dd></dl>
          )}
        </Panel>
      </div>
      <div className="span-5">
        <Panel title="Tenant details">
          <dl className="kv">
            <dt>Identifier</dt><dd className="mono">{t.slug}</dd>
            <dt>Status</dt><dd><Badge tone={t.status === "active" ? "success" : "danger"}>{t.status}</Badge></dd>
            <dt>Created</dt><dd>{fmtDate(t.created_at, false)}</dd>
            <dt>Tenant ID</dt><dd className="mono">{t.id}</dd>
          </dl>
          <p className="subtle" style={{ fontSize: 12, marginTop: 12 }}>Authorized domains, IP ranges and scan scope are managed under Scope Management (Phase 2).</p>
        </Panel>
      </div>
    </div>
  );
}

function TenantAdmin() {
  const qc = useQueryClient();
  const withReauth = useReauth();
  const [params, setParams] = useSearchParams();
  const status = params.get("status") ?? "";
  const tenants = useQuery({ queryKey: ["tenants", status], queryFn: () => api<{ items: Tenant[] }>(`/api/v1/tenants${status ? `?status=${status}` : ""}`) });
  const [creating, setCreating] = useState(false);
  const [editing, setEditing] = useState<Tenant | null>(null);
  const [form, setForm] = useState<Form>({ name: "", slug: "", industry: "", country: "", timezone: "UTC" });
  const [error, setError] = useState<ApiError | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const create = useMutation({
    mutationFn: () => api<Tenant>("/api/v1/tenants", { method: "POST", body: { ...toBody(form), slug: form.slug } }),
    onSuccess: () => { setCreating(false); qc.invalidateQueries({ queryKey: ["tenants"] }); },
    onError: (e) => setError(e as ApiError),
  });
  const update = useMutation({
    mutationFn: () => api<Tenant>(`/api/v1/tenants/${editing!.id}`, { method: "PATCH", body: toBody(form) }),
    onSuccess: () => { setEditing(null); qc.invalidateQueries({ queryKey: ["tenants"] }); },
    onError: (e) => setError(e as ApiError),
  });

  async function act(t: Tenant, action: "suspend" | "reactivate" | "delete") {
    setActionError(null);
    let body: unknown;
    if (action === "delete") {
      const typed = window.prompt(`Deleting ${t.name} permanently removes its users and data. Audit history is retained.\n\nType the identifier "${t.slug}" to confirm:`);
      if (typed === null) return;
      body = { confirm_slug: typed };
    } else if (action === "suspend" && !window.confirm(`Suspend ${t.name}? All of its users are signed out immediately.`)) return;
    try {
      await withReauth(() => api(`/api/v1/tenants/${t.id}${action === "delete" ? "" : `/${action}`}`, { method: action === "delete" ? "DELETE" : "POST", body }));
      qc.invalidateQueries({ queryKey: ["tenants"] });
    } catch (e) {
      if (!(e instanceof ApiError && e.code === "reauth_cancelled")) setActionError(e instanceof ApiError ? e.message : "Action failed.");
    }
  }

  return (
    <>
      {actionError && <Alert tone="danger">{actionError}</Alert>}
      <Panel flush actions={<button className="btn btn--primary" onClick={() => { setForm({ name: "", slug: "", industry: "", country: "", timezone: "UTC" }); setError(null); setCreating(true); }}><Plus size={15} /> New organization</button>}
        title={<select className="input input--sm" value={status} onChange={(e) => setParams(e.target.value ? { status: e.target.value } : {})} aria-label="Filter by status"><option value="">All organizations</option><option value="active">Active</option><option value="suspended">Suspended</option></select>}>
        {tenants.isLoading ? <EmblemLoader /> : tenants.data!.items.length === 0 ? (
          <EmptyState icon={<Building2 size={22} />} title="No organizations yet">Create the first organization, then invite its Company Administrator from User Management.</EmptyState>
        ) : (
          <div className="table-wrap">
            <table className="data">
              <thead><tr><th>Organization</th><th>Industry</th><th>Country</th><th>Users</th><th>Status</th><th>Created</th><th><span className="sr-only">Actions</span></th></tr></thead>
              <tbody>
                {tenants.data!.items.map((t) => (
                  <tr key={t.id}>
                    <td><div className="cell-primary">{t.name}</div><div className="cell-secondary mono">{t.slug}</div></td>
                    <td className="cell-secondary">{t.industry ?? "—"}</td>
                    <td className="cell-secondary">{t.country ?? "—"}</td>
                    <td>{t.user_count}</td>
                    <td><Badge tone={t.status === "active" ? "success" : "danger"}>{t.status}</Badge></td>
                    <td className="cell-secondary nowrap">{fmtDate(t.created_at, false)}</td>
                    <td className="nowrap">
                      <button className="btn btn--ghost" onClick={() => { setForm(fromTenant(t)); setError(null); setEditing(t); }}>Edit</button>
                      {t.status === "active" ? <button className="btn btn--ghost" onClick={() => act(t, "suspend")}>Suspend</button>
                        : <button className="btn btn--ghost" onClick={() => act(t, "reactivate")}>Reactivate</button>}
                      <button className="btn btn--ghost" style={{ color: "var(--danger)" }} onClick={() => act(t, "delete")}>Delete</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Panel>
      {(creating || editing) && (
        <Modal title={creating ? "New organization" : `Edit ${editing!.name}`} onClose={() => { setCreating(false); setEditing(null); }}>
          <form onSubmit={(e: FormEvent) => { e.preventDefault(); setError(null); (creating ? create : update).mutate(); }}>
            <div className="modal__body">
              {error && !error.fields && <Alert tone="danger">{error.message}</Alert>}
              <ProfileFields form={form} set={setForm} withSlug={creating} errors={error} />
            </div>
            <div className="modal__foot">
              <button type="button" className="btn btn--ghost" onClick={() => { setCreating(false); setEditing(null); }}>Cancel</button>
              <button className="btn btn--primary" disabled={create.isPending || update.isPending}>{creating ? "Create organization" : "Save"}</button>
            </div>
          </form>
        </Modal>
      )}
    </>
  );
}

export function OrganizationPage() {
  
  const isSuper = useIsPlatformView();
  return (
    <>
      <PageHeader crumbs={["Administration", "Organization Management"]} title="Organization Management"
        description={isSuper ? "Tenants hosted on this installation. Every access to a tenant's data is recorded in the audit log." : "Your organization's profile."} />
      {isSuper ? <TenantAdmin /> : <OwnOrganization />}
    </>
  );
}
