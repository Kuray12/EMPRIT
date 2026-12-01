import { useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { RefreshCw, ShieldCheck } from "lucide-react";
import { api, ApiError } from "../api/client";
import { useAuth } from "../auth/AuthProvider";
import { FINDING_STATUS, FindingStatus, Sev, TenantSelect, useTenantChoice } from "../components/Asm";
import { EmblemLoader } from "../components/Brand";
import { Alert, EmptyState, Modal, PageHeader, fmtDate, relTime } from "../components/Ui";

/* ------------------------------------------------------------------ shared types */
export interface ValidationRow {
  id: string; ref: string; trigger: string; validator: string | null; validator_description: string | null;
  status: "queued" | "running" | "fixed" | "present" | "inconclusive" | "cancelled";
  previous_status: string | null; resulting_status: string | null; detail: string | null; requested_by: string | null;
  comparison: { changed: { field: string; before: unknown; after: unknown }[]; unchanged_fields: number } | null;
  created_at: string; started_at: string | null; finished_at: string | null;
  before?: { captured_at: string; outcome: string; data: Record<string, unknown>; sha256: string } | null;
  after?: { captured_at: string; outcome: string; data: Record<string, unknown>; sha256: string } | null;
}

export const VALIDATION_LABEL: Record<string, string> = {
  queued: "Queued", running: "Running", fixed: "Verified fixed", present: "Still present", inconclusive: "Unable to verify", cancelled: "Cancelled",
};

export function ValidationStatus({ s }: { s: string }) {
  return <span className={`vstatus vstatus--${s}`}>{VALIDATION_LABEL[s] ?? s}</span>;
}

const REVALIDATABLE = new Set(["open", "in_progress", "reopened", "pending_validation", "unable_to_verify", "resolved"]);

/* ------------------------------------------------------------------ finding detail: Resolve & Revalidate */
export function RevalidateButton({ findingId, status, validator }: { findingId: string; status: string; validator: string | null }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  if (!can("tenant.findings.revalidate") || !validator || !REVALIDATABLE.has(status)) return null;
  async function go() {
    setBusy(true); setError(null);
    try {
      await api(`/api/v1/findings/${findingId}/revalidate`, { method: "POST" });
      qc.invalidateQueries({ queryKey: ["finding", findingId] });
      qc.invalidateQueries({ queryKey: ["validations", findingId] });
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Could not queue the revalidation.");
    } finally { setBusy(false); }
  }
  return (
    <span className="row">
      {error && <span className="field-error">{error}</span>}
      <button className="btn btn--primary" onClick={go} disabled={busy || status === "pending_validation"}>
        <RefreshCw size={14} aria-hidden /> {status === "resolved" ? "Re-check" : "Resolve & Revalidate"}
      </button>
    </span>
  );
}

function fmtVal(v: unknown): string {
  if (v === null || v === undefined) return "—";
  return typeof v === "object" ? JSON.stringify(v) : String(v);
}

export function ValidationPanel({ findingId, findingStatus }: { findingId: string; findingStatus: string }) {
  const qc = useQueryClient();
  const q = useQuery({
    queryKey: ["validations", findingId],
    queryFn: () => api<{ items: ValidationRow[] }>(`/api/v1/findings/${findingId}/validations`),
    refetchInterval: (query) => (query.state.data?.items.some((v) => v.status === "queued" || v.status === "running") ? 2000 : false),
  });
  const running = q.data?.items.some((v) => v.status === "queued" || v.status === "running");
  useEffect(() => {
    if (!running) qc.invalidateQueries({ queryKey: ["finding", findingId] });
  }, [running, findingId, qc]);
  const [open, setOpen] = useState<string | null>(null);
  const items = q.data?.items ?? [];
  return (
    <section className="ov-section">
      <header className="ov-section__head"><h2>Validation</h2>{items[0] && <span className="ov-muted">last {relTime(items[0].created_at)}</span>}</header>
      {items.length === 0 ? (
        <p className="ov-muted">
          {findingStatus === "resolved" ? "Resolved by a scan re-check." : "Not validated yet. After remediation, run Resolve & Revalidate: only the check for this finding is repeated, and the finding is resolved only if it completes and the issue is absent."}
        </p>
      ) : (
        <ol className="val-list">
          {items.map((v) => (
            <li key={v.id} className="val-item">
              <button className="val-item__head" onClick={() => setOpen(open === v.id ? null : v.id)} aria-expanded={open === v.id}>
                <ValidationStatus s={v.status} />
                <span className="mono cell-secondary">{v.ref}</span>
                <span className="cell-secondary">{v.trigger}{v.requested_by ? ` · ${v.requested_by}` : ""}</span>
                <span className="ov-muted nowrap" style={{ marginLeft: "auto" }}>{fmtDate(v.finished_at ?? v.created_at)}</span>
              </button>
              {(open === v.id || (v === items[0] && open === null)) && (
                <div className="val-item__body">
                  {v.status === "queued" || v.status === "running" ? (
                    <p className="ov-muted">Running <code>{v.validator}</code>: {v.validator_description}</p>
                  ) : (
                    <>
                      <p>{v.detail}</p>
                      <p className="ov-muted">Validator <code>{v.validator}</code>{v.previous_status && v.resulting_status ? ` · ${FINDING_STATUS[v.previous_status] ?? v.previous_status} → ${FINDING_STATUS[v.resulting_status] ?? v.resulting_status}` : ""}</p>
                      {v.comparison && v.comparison.changed.length > 0 && (
                        <table className="ov-table ov-table--compact val-diff">
                          <thead><tr><th>Evidence field</th><th>Before</th><th>After</th></tr></thead>
                          <tbody>{v.comparison.changed.map((c) => (
                            <tr key={c.field}><td className="mono">{c.field}</td><td className="mono val-diff__before">{fmtVal(c.before)}</td><td className="mono val-diff__after">{fmtVal(c.after)}</td></tr>
                          ))}</tbody>
                        </table>
                      )}
                      {v.comparison && v.comparison.changed.length === 0 && <p className="ov-muted">Evidence identical to the detection ({v.comparison.unchanged_fields} fields).</p>}
                      {v.after && <p className="ov-muted mono">after-evidence sha256 {v.after.sha256.slice(0, 24)}… · {v.after.outcome}</p>}
                      {v.status === "inconclusive" && <p className="ov-muted">An inconclusive check never resolves a finding. Fix connectivity or verify on the host, then revalidate.</p>}
                    </>
                  )}
                </div>
              )}
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}

/* ------------------------------------------------------------------ ownership */
interface Assignees { users: { id: string; name: string; email: string }[]; teams: string[] }

export function OwnerPanel({ f }: { f: { id: string; tenant_id: string; owner_user_id: string | null; owner_team: string | null; due_at: string | null; sla_state: string | null; status: string } }) {
  const { can, me } = useAuth();
  const qc = useQueryClient();
  const [edit, setEdit] = useState(false);
  const isSuper = me?.user.role === "superadmin";
  const people = useQuery({ queryKey: ["assignees", f.tenant_id], queryFn: () => api<Assignees>(`/api/v1/remediation/assignees${isSuper ? `?tenant_id=${f.tenant_id}` : ""}`) });
  const owner = people.data?.users.find((u) => u.id === f.owner_user_id);
  return (
    <section className="ov-section">
      <header className="ov-section__head"><h2>Remediation</h2>{can("tenant.findings.manage") && <button className="btn btn--ghost btn--sm" onClick={() => setEdit(true)}>Assign</button>}</header>
      <dl className="kv">
        <dt>Owner</dt><dd>{owner ? owner.name : f.owner_user_id ? "Assigned user" : "—"}</dd>
        <dt>Team</dt><dd>{f.owner_team ?? "—"}</dd>
        <dt>Due</dt><dd>{f.due_at ? <>{fmtDate(f.due_at, false)} <SlaBadge s={f.sla_state} due={f.due_at} /></> : "No SLA (informational)"}</dd>
      </dl>
      {edit && <OwnerModal f={f} people={people.data} onClose={() => { setEdit(false); qc.invalidateQueries({ queryKey: ["finding", f.id] }); }} />}
    </section>
  );
}

function OwnerModal({ f, people, onClose }: { f: { id: string; owner_user_id: string | null; owner_team: string | null; due_at: string | null }; people?: Assignees; onClose: () => void }) {
  const [user, setUser] = useState(f.owner_user_id ?? "");
  const [team, setTeam] = useState(f.owner_team ?? "");
  const [due, setDue] = useState(f.due_at ? f.due_at.slice(0, 10) : "");
  const [error, setError] = useState<string | null>(null);
  async function save() {
    try {
      await api(`/api/v1/findings/${f.id}/owner`, { method: "PATCH", body: { owner_user_id: user || null, owner_team: team || null, due_at: due ? new Date(`${due}T23:59:00`).toISOString() : null } });
      onClose();
    } catch (e) { setError(e instanceof ApiError ? e.message : "Update failed."); }
  }
  return (
    <Modal title="Assign remediation" onClose={onClose}>
      <div className="modal__body">
        {error && <Alert tone="danger">{error}</Alert>}
        <div className="field"><label htmlFor="ow">Owner</label>
          <select id="ow" className="input" value={user} onChange={(e) => setUser(e.target.value)}>
            <option value="">Unassigned</option>{people?.users.map((u) => <option key={u.id} value={u.id}>{u.name} · {u.email}</option>)}
          </select></div>
        <div className="field"><label htmlFor="tm">Team</label>
          <input id="tm" className="input" list="teams" maxLength={120} value={team} onChange={(e) => setTeam(e.target.value)} placeholder="e.g. Infrastructure" />
          <datalist id="teams">{people?.teams.map((t) => <option key={t} value={t} />)}</datalist></div>
        <div className="field"><label htmlFor="due">Due date</label><input id="due" type="date" className="input" value={due} onChange={(e) => setDue(e.target.value)} />
          <p className="help">Defaults from the organization's SLA policy when the finding is detected.</p></div>
      </div>
      <div className="modal__foot"><button className="btn btn--ghost" onClick={onClose}>Cancel</button><button className="btn btn--primary" onClick={save}>Save</button></div>
    </Modal>
  );
}

export function SlaBadge({ s, due }: { s: string | null; due: string | null }) {
  if (!s || !due) return null;
  const days = Math.round((new Date(due).getTime() - Date.now()) / 86400000);
  const text = s === "overdue" ? `${Math.abs(days)}d overdue` : days === 0 ? "due today" : `${days}d left`;
  return <span className={`sla sla--${s}`}>{text}</span>;
}

/* ------------------------------------------------------------------ remediation management page */
interface RemRow {
  id: string; ref: string; title: string; severity: string; status: string; priority: number | null; risk_score: number; location: string;
  asset: { value: string } | null; owner: { name: string; email: string } | null; owner_team: string | null;
  due_at: string | null; sla_state: string | null; last_validated_at: string | null; status_reason: string | null;
}
interface RemData {
  stats: { open: number; overdue: number; due_soon: number; unassigned: number; pending_validation: number; unable_to_verify: number;
           resolved_30d: number; resolved_within_sla_30d: number; mttr_days_30d: number | null };
  items: RemRow[];
}

const VIEWS: [string, string][] = [["all", "All open"], ["overdue", "Overdue"], ["due_soon", "Due in 7 days"], ["unassigned", "Unassigned"],
  ["mine", "Assigned to me"], ["pending_validation", "Validating"], ["unable_to_verify", "Unable to verify"]];

export function RemediationPage() {
  const { can } = useAuth();
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [params, setParams] = useSearchParams();
  const view = params.get("view") ?? "all";
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [msg, setMsg] = useState<string | null>(null);
  const [sla, setSla] = useState(false);
  const q = useQuery({ queryKey: ["remediation", view], queryFn: () => api<RemData>(`/api/v1/remediation?view=${view}`),
    refetchInterval: (query) => ((query.state.data?.stats.pending_validation ?? 0) > 0 ? 4000 : false) });
  const s = q.data?.stats;
  const toggle = (id: string) => setSelected((p) => { const n = new Set(p); if (n.has(id)) n.delete(id); else n.add(id); return n; });

  async function bulk() {
    setMsg(null);
    try {
      const r = await api<{ queued: number; skipped: unknown[] }>("/api/v1/findings/revalidate", { method: "POST", body: { finding_ids: [...selected] } });
      setMsg(`${r.queued} revalidation(s) queued${r.skipped.length ? `, ${r.skipped.length} skipped` : ""}.`);
      setSelected(new Set());
      qc.invalidateQueries({ queryKey: ["remediation"] });
    } catch (e) { setMsg(e instanceof ApiError ? e.message : "Bulk revalidation failed."); }
  }

  const tile = (label: string, value: number | string | null | undefined, v?: string, tone?: string) => (
    <button className={`ov-stat rem-stat${view === v ? " is-active" : ""}`} onClick={() => v && setParams({ view: v })} disabled={!v}>
      <span className={`ov-stat__value${tone ? ` rem-stat--${tone}` : ""}`}>{value ?? "—"}</span><span className="ov-stat__label">{label}</span>
    </button>
  );

  return (
    <>
      <PageHeader title="Remediation" description="Ownership, SLA and verified resolution for every open finding."
        actions={can("tenant.findings.manage") && <button className="btn" onClick={() => setSla(true)}>SLA policy</button>} />
      {q.isLoading ? <EmblemLoader /> : (
        <>
          <div className="ov-stats rem-stats">
            {tile("Open", s?.open, "all")}
            {tile("Overdue", s?.overdue, "overdue", s?.overdue ? "danger" : undefined)}
            {tile("Due in 7 days", s?.due_soon, "due_soon", s?.due_soon ? "warn" : undefined)}
            {tile("Unassigned", s?.unassigned, "unassigned")}
            {tile("Unable to verify", s?.unable_to_verify, "unable_to_verify")}
            {tile("Resolved · 30 days", s?.resolved_30d)}
            {tile("Within SLA · 30 days", s && s.resolved_30d ? `${Math.round((100 * s.resolved_within_sla_30d) / s.resolved_30d)}%` : "—")}
            {tile("Mean time to remediate", s?.mttr_days_30d != null ? `${s.mttr_days_30d}d` : "—")}
          </div>
          <div className="table-toolbar table-toolbar--flat">
            <nav className="pill-tabs rem-views" aria-label="View">
              {VIEWS.map(([k, l]) => <button key={k} className={view === k ? "pill-tab is-active" : "pill-tab"} onClick={() => setParams({ view: k })}>{l}</button>)}
            </nav>
            {can("tenant.findings.revalidate") && (
              <button className="btn btn--primary btn--sm" style={{ marginLeft: "auto" }} disabled={selected.size === 0} onClick={bulk}>
                <RefreshCw size={14} aria-hidden /> Revalidate {selected.size || ""}
              </button>
            )}
          </div>
          {msg && <Alert tone="info">{msg}</Alert>}
          {q.data!.items.length === 0 ? (
            <EmptyState icon={<ShieldCheck size={22} />} title="Nothing here">No open findings match this view.</EmptyState>
          ) : (
            <table className="data">
              <thead><tr>
                {can("tenant.findings.revalidate") && <th style={{ width: 28 }}><input type="checkbox" aria-label="Select all"
                  checked={selected.size > 0 && selected.size === q.data!.items.length}
                  onChange={(e) => setSelected(e.target.checked ? new Set(q.data!.items.map((i) => i.id)) : new Set())} /></th>}
                <th>Finding</th><th>Severity</th><th>Owner</th><th>Due</th><th>Status</th><th>Last validated</th>
              </tr></thead>
              <tbody>
                {q.data!.items.map((f) => (
                  <tr key={f.id} className="clickable" onClick={() => navigate(`/findings/${f.id}`)}>
                    {can("tenant.findings.revalidate") && <td onClick={(e) => e.stopPropagation()}><input type="checkbox" aria-label={`Select ${f.ref}`} checked={selected.has(f.id)} onChange={() => toggle(f.id)} /></td>}
                    <td><Link to={`/findings/${f.id}`} className="cell-primary plain-link" onClick={(e) => e.stopPropagation()}>{f.title}</Link>
                      <div className="cell-secondary mono ov-ellipsis" style={{ maxWidth: 420 }}>{f.ref} · {f.asset?.value ?? f.location}</div></td>
                    <td><Sev s={f.severity} /></td>
                    <td className="cell-secondary">{f.owner?.name ?? "—"}{f.owner_team ? <div className="cell-secondary">{f.owner_team}</div> : null}</td>
                    <td className="nowrap">{f.due_at ? <>{fmtDate(f.due_at, false)}<div><SlaBadge s={f.sla_state} due={f.due_at} /></div></> : <span className="cell-secondary">—</span>}</td>
                    <td><FindingStatus s={f.status} /></td>
                    <td className="cell-secondary nowrap">{f.last_validated_at ? relTime(f.last_validated_at) : "Never"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </>
      )}
      {sla && <SlaModal onClose={() => setSla(false)} />}
    </>
  );
}

interface Sla { sla_critical_days: number; sla_high_days: number; sla_medium_days: number; sla_low_days: number; kev_days: number; regression_check_days: number }

function SlaModal({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const { isSuper } = useTenantChoice();
  const [tenant, setTenant] = useState("");
  const tq = isSuper ? (tenant ? `?tenant_id=${tenant}` : null) : "";
  const cur = useQuery({ queryKey: ["sla", tenant], queryFn: () => api<Sla>(`/api/v1/remediation-settings${tq}`), enabled: tq !== null });
  const [form, setForm] = useState<Sla | null>(null);
  const [recalc, setRecalc] = useState(false);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => { if (cur.data) setForm(cur.data); }, [cur.data]);
  async function save() {
    try {
      await api(`/api/v1/remediation-settings${tq ?? ""}`, { method: "PUT", body: { ...form, recalculate_open: recalc } });
      qc.invalidateQueries({ queryKey: ["remediation"] });
      onClose();
    } catch (e) { setError(e instanceof ApiError ? e.message : "Save failed."); }
  }
  const num = (k: keyof Sla, label: string, help?: string) => (
    <div className="field"><label htmlFor={k}>{label}</label>
      <input id={k} type="number" className="input" min={k === "regression_check_days" ? 0 : 1} max={730} value={form?.[k] ?? ""}
        onChange={(e) => setForm((f) => f && { ...f, [k]: Number(e.target.value) })} />
      {help && <p className="help">{help}</p>}</div>
  );
  return (
    <Modal title="Remediation SLA policy" onClose={onClose}>
      <div className="modal__body">
        {error && <Alert tone="danger">{error}</Alert>}
        <TenantSelect value={tenant} onChange={setTenant} />
        {form && <>
          <div className="form-grid">
            {num("sla_critical_days", "Critical (days)")}{num("sla_high_days", "High (days)")}
            {num("sla_medium_days", "Medium (days)")}{num("sla_low_days", "Low (days)")}
          </div>
          {num("kev_days", "Known exploited — CISA KEV (days)", "Applies when shorter than the severity deadline.")}
          {num("regression_check_days", "Regression checks (days)", "Resolved findings are re-checked daily for this many days. 0 disables scheduled checks.")}
          <label className="choice__item"><input type="checkbox" checked={recalc} onChange={(e) => setRecalc(e.target.checked)} /> <span>Recalculate due dates of open findings from their first detection</span></label>
        </>}
      </div>
      <div className="modal__foot"><button className="btn btn--ghost" onClick={onClose}>Cancel</button><button className="btn btn--primary" disabled={!form} onClick={save}>Save</button></div>
    </Modal>
  );
}
