import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, FileCheck2, FileText, Image, Plus, Trash2 } from "lucide-react";
import { api, ApiError, download, upload } from "../api/client";
import { useAuth } from "../auth/AuthProvider";
import { useActing } from "../auth/acting";
import { TenantSelect, useTenantChoice } from "../components/Asm";
import { EmblemLoader } from "../components/Brand";
import { Alert, EmptyState, Modal, PageHeader, fmtDate, relTime } from "../components/Ui";

interface Catalog { categories: { key: string; name: string; default_sections: string[] }[]; sections: { key: string; name: string }[] }
interface ReportRow {
  id: string; ref: string; tenant_name: string | null; category: string; category_name: string; title: string; period_start: string; period_end: string;
  compare: boolean; status: string; error: string | null; size_bytes: number | null; pages: number | null; sha256: string | null; scheduled: boolean;
  delivery: { status: string; sent: number; recipients: number } | null; created_at: string; finished_at: string | null;
}
interface Template { id: string; name: string; category: string; sections: string[] }
interface Schedule { id: string; name: string; category_name: string; period_days: number; frequency: string; recipients: string[]; enabled: boolean; next_run_at: string; last_run_at: string | null }
interface Branding { display_name: string | null; accent_color: string | null; footer_text: string | null; has_logo: boolean }

const STATUS: Record<string, string> = { queued: "Queued", running: "Generating", ready: "Ready", failed: "Failed" };
const kb = (n: number | null) => (n == null ? "—" : n > 1048576 ? `${(n / 1048576).toFixed(1)} MB` : `${Math.round(n / 1024)} KB`);

function useTenantQuery() {
  const { isSuper } = useTenantChoice();
  const [tenant, setTenant] = useState("");
  return { isSuper, tenant, setTenant, tq: isSuper ? (tenant ? `tenant_id=${tenant}` : null) : "" };
}

function GenerateModal({ catalog, templates, tq, onClose }: { catalog: Catalog; templates: Template[]; tq: string; onClose: () => void }) {
  const qc = useQueryClient();
  const [category, setCategory] = useState("executive");
  const [period, setPeriod] = useState("30");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [compare, setCompare] = useState(true);
  const [template, setTemplate] = useState("");
  const [sections, setSections] = useState<string[]>([]);
  const [saveAs, setSaveAs] = useState("");
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => { setSections(catalog.categories.find((c) => c.key === category)?.default_sections ?? []); }, [category, catalog]);
  const toggle = (k: string) => setSections((s) => (s.includes(k) ? s.filter((x) => x !== k) : [...s, k]));
  async function go() {
    setErr(null);
    try {
      if (saveAs.trim()) await api(`/api/v1/report-templates${tq ? `?${tq}` : ""}`, { method: "POST", body: { name: saveAs.trim(), category, sections } });
      await api(`/api/v1/reports${tq ? `?${tq}` : ""}`, { method: "POST", body: {
        category, compare, template_id: template || null, sections: template ? null : sections,
        ...(period === "custom" ? { start: `${from}T00:00:00Z`, end: `${to}T23:59:59Z` } : { period_days: Number(period) }) } });
      qc.invalidateQueries({ queryKey: ["reports"] }); qc.invalidateQueries({ queryKey: ["report-templates"] });
      onClose();
    } catch (e) { setErr(e instanceof ApiError ? e.message : "Request failed."); }
  }
  return (
    <Modal title="Generate report" onClose={onClose} wide>
      <div className="modal__body">
        {err && <Alert tone="danger">{err}</Alert>}
        <div className="form-grid">
          <div className="field"><label htmlFor="cat">Report</label>
            <select id="cat" className="input" value={category} onChange={(e) => { setCategory(e.target.value); setTemplate(""); }}>
              {catalog.categories.map((c) => <option key={c.key} value={c.key}>{c.name}</option>)}</select></div>
          <div className="field"><label htmlFor="tpl">Template</label>
            <select id="tpl" className="input" value={template} onChange={(e) => setTemplate(e.target.value)}>
              <option value="">Default sections</option>{templates.filter((t) => t.category === category).map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}</select></div>
          <div className="field"><label htmlFor="per">Reporting period</label>
            <select id="per" className="input" value={period} onChange={(e) => setPeriod(e.target.value)}>
              <option value="7">Last 7 days</option><option value="30">Last 30 days</option><option value="90">Last 90 days</option><option value="custom">Custom date range</option></select></div>
          {period === "custom" ? <div className="field"><label>From – to</label><div className="row">
            <input type="date" className="input" value={from} onChange={(e) => setFrom(e.target.value)} aria-label="From" />
            <input type="date" className="input" value={to} onChange={(e) => setTo(e.target.value)} aria-label="To" /></div></div>
            : <div className="field"><label>&nbsp;</label><label className="choice__item"><input type="checkbox" checked={compare} onChange={(e) => setCompare(e.target.checked)} /> <span>Compare with the previous period</span></label></div>}
        </div>
        {!template && <>
          <div className="ov-label">Sections</div>
          <div className="section-picks">{catalog.sections.map((s) => (
            <label key={s.key} className="choice__item"><input type="checkbox" checked={sections.includes(s.key)} onChange={() => toggle(s.key)} /> <span>{s.name}</span></label>))}</div>
          <div className="field"><label htmlFor="save">Save these sections as a template (optional)</label><input id="save" className="input" maxLength={120} value={saveAs} onChange={(e) => setSaveAs(e.target.value)} placeholder="e.g. Monthly board pack" /></div>
        </>}
        <p className="help">Reports are generated in the background (usually under a minute), stored for this organization only, and every download is audited.</p>
      </div>
      <div className="modal__foot"><button className="btn btn--ghost" onClick={onClose}>Cancel</button>
        <button className="btn btn--primary" disabled={(period === "custom" && (!from || !to)) || (!template && sections.length === 0)} onClick={go}>Generate</button></div>
    </Modal>
  );
}

function ScheduleModal({ catalog, templates, tq, onClose }: { catalog: Catalog; templates: Template[]; tq: string; onClose: () => void }) {
  const qc = useQueryClient();
  const [f, setF] = useState({ name: "", category: "executive", template_id: "", period_days: 30, frequency: "monthly", compare: true, recipients: "" });
  const [err, setErr] = useState<string | null>(null);
  async function save() {
    try {
      await api(`/api/v1/report-schedules${tq ? `?${tq}` : ""}`, { method: "POST", body: { ...f, template_id: f.template_id || null,
        recipients: f.recipients.split(/[,\s]+/).filter(Boolean) } });
      qc.invalidateQueries({ queryKey: ["report-schedules"] }); onClose();
    } catch (e) { setErr(e instanceof ApiError ? e.message : "Save failed."); }
  }
  return (
    <Modal title="Schedule a report" onClose={onClose}>
      <div className="modal__body">
        {err && <Alert tone="danger">{err}</Alert>}
        <div className="field"><label htmlFor="sn">Name</label><input id="sn" className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></div>
        <div className="form-grid">
          <div className="field"><label htmlFor="sc">Report</label><select id="sc" className="input" value={f.category} onChange={(e) => setF({ ...f, category: e.target.value, template_id: "" })}>
            {catalog.categories.map((c) => <option key={c.key} value={c.key}>{c.name}</option>)}</select></div>
          <div className="field"><label htmlFor="st">Template</label><select id="st" className="input" value={f.template_id} onChange={(e) => setF({ ...f, template_id: e.target.value })}>
            <option value="">Default sections</option>{templates.filter((t) => t.category === f.category).map((t) => <option key={t.id} value={t.id}>{t.name}</option>)}</select></div>
          <div className="field"><label htmlFor="sf">Frequency</label><select id="sf" className="input" value={f.frequency} onChange={(e) => setF({ ...f, frequency: e.target.value })}>
            <option value="weekly">Weekly (Monday 01:00 UTC)</option><option value="monthly">Monthly (1st, 01:00 UTC)</option></select></div>
          <div className="field"><label htmlFor="sp">Period</label><select id="sp" className="input" value={f.period_days} onChange={(e) => setF({ ...f, period_days: Number(e.target.value) })}>
            <option value={7}>Last 7 days</option><option value={30}>Last 30 days</option><option value={90}>Last 90 days</option></select></div>
        </div>
        <div className="field"><label htmlFor="sr">Email recipients</label><input id="sr" className="input" value={f.recipients} onChange={(e) => setF({ ...f, recipients: e.target.value })} placeholder="ciso@example.com, it@example.com" />
          <p className="help">The PDF is attached when SMTP is configured; otherwise reports are only stored in EMPRIT.</p></div>
        <label className="choice__item"><input type="checkbox" checked={f.compare} onChange={(e) => setF({ ...f, compare: e.target.checked })} /> <span>Compare with the previous period</span></label>
      </div>
      <div className="modal__foot"><button className="btn btn--ghost" onClick={onClose}>Cancel</button><button className="btn btn--primary" disabled={!f.name.trim()} onClick={save}>Save schedule</button></div>
    </Modal>
  );
}

function BrandingModal({ tq, onClose }: { tq: string; onClose: () => void }) {
  const acting = useActing();
  const imgQ = tq || (acting ? `tenant_id=${acting.id}` : "");   // <img> requests cannot carry the context header
  const q = useQuery({ queryKey: ["branding", tq], queryFn: () => api<Branding>(`/api/v1/report-branding${tq ? `?${tq}` : ""}`) });
  const [f, setF] = useState<Branding | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [logoV, setLogoV] = useState(0);
  useEffect(() => { if (q.data) setF(q.data); }, [q.data]);
  async function save() {
    try { await api(`/api/v1/report-branding${tq ? `?${tq}` : ""}`, { method: "PUT", body: { display_name: f?.display_name || null, accent_color: f?.accent_color || null, footer_text: f?.footer_text || null } }); onClose(); }
    catch (e) { setErr(e instanceof ApiError ? e.message : "Save failed."); }
  }
  async function onLogo(file: File | undefined) {
    if (!file) return;
    try { await upload(`/api/v1/report-branding/logo${tq ? `?${tq}` : ""}`, file); setLogoV((v) => v + 1); q.refetch(); }
    catch (e) { setErr(e instanceof ApiError ? e.message : "Upload failed."); }
  }
  return (
    <Modal title="Report branding" onClose={onClose}>
      <div className="modal__body">
        {err && <Alert tone="danger">{err}</Alert>}
        {f && <>
          <div className="field"><label htmlFor="bn">Organization name on reports</label><input id="bn" className="input" value={f.display_name ?? ""} onChange={(e) => setF({ ...f, display_name: e.target.value })} /></div>
          <div className="field"><label htmlFor="ba">Accent colour</label><div className="row">
            <input id="ba" type="color" value={f.accent_color ?? "#127d98"} onChange={(e) => setF({ ...f, accent_color: e.target.value })} />
            <span className="mono">{f.accent_color ?? "#127d98 (default)"}</span></div></div>
          <div className="field"><label htmlFor="bf">Footer text</label><input id="bf" className="input" maxLength={300} value={f.footer_text ?? ""} onChange={(e) => setF({ ...f, footer_text: e.target.value })} placeholder="e.g. Internal — Security Committee" /></div>
          <div className="field"><label>Logo (PNG or JPEG, max 512 KB)</label>
            {f.has_logo && <img key={logoV} className="brand-logo-preview" src={`/api/v1/report-branding/logo?${imgQ ? `${imgQ}&` : ""}v=${logoV}`} alt="Current logo" />}
            <div className="row"><label className="btn btn--sm"><Image size={13} aria-hidden /> Upload<input type="file" accept="image/png,image/jpeg" hidden onChange={(e) => onLogo(e.target.files?.[0])} /></label>
              {f.has_logo && <button className="btn btn--ghost btn--sm" onClick={async () => { await api(`/api/v1/report-branding/logo${tq ? `?${tq}` : ""}`, { method: "DELETE" }); q.refetch(); }}>Remove</button>}</div>
            <p className="help">Images are re-encoded to PNG; metadata is removed.</p></div>
        </>}
      </div>
      <div className="modal__foot"><button className="btn btn--ghost" onClick={onClose}>Cancel</button><button className="btn btn--primary" disabled={!f} onClick={save}>Save</button></div>
    </Modal>
  );
}

export function ReportsPage() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const { isSuper, tenant, setTenant, tq } = useTenantQuery();
  const [modal, setModal] = useState<"generate" | "schedule" | "branding" | null>(null);
  const [verify, setVerify] = useState<{ valid: boolean; message: string; report?: string; sha256: string } | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const catalog = useQuery({ queryKey: ["report-catalog"], queryFn: () => api<Catalog>("/api/v1/reports/catalog") });
  const list = useQuery({ queryKey: ["reports", tenant], queryFn: () => api<{ items: ReportRow[] }>(`/api/v1/reports${tenant ? `?tenant_id=${tenant}` : ""}`),
    refetchInterval: (q) => (q.state.data?.items.some((r) => r.status === "queued" || r.status === "running") ? 3000 : false) });
  const enabled = tq !== null;
  const templates = useQuery({ queryKey: ["report-templates", tq], queryFn: () => api<{ items: Template[] }>(`/api/v1/report-templates${tq ? `?${tq}` : ""}`), enabled });
  const schedules = useQuery({ queryKey: ["report-schedules", tq], queryFn: () => api<{ items: Schedule[] }>(`/api/v1/report-schedules${tq ? `?${tq}` : ""}`), enabled });
  async function onVerify(file: File | undefined) {
    if (!file) return;
    setErr(null); setVerify(null);
    try { setVerify(await upload(`/api/v1/reports/verify${tq ? `?${tq}` : ""}`, file)); }
    catch (e) { setErr(e instanceof ApiError ? e.message : "Verification failed."); }
  }
  return (
    <>
      <PageHeader title="Reports" description="Professional PDF reports from your own assessment data, with history, schedules, branding and integrity verification."
        actions={<span className="row">
          {can("tenant.scope.manage") && <button className="btn" disabled={!enabled} onClick={() => setModal("branding")}><Image size={14} aria-hidden /> Branding</button>}
          <label className={`btn${enabled ? "" : " is-disabled"}`}><FileCheck2 size={14} aria-hidden /> Verify a PDF<input type="file" accept="application/pdf" hidden disabled={!enabled} onChange={(e) => onVerify(e.target.files?.[0])} /></label>
          <button className="btn btn--primary" disabled={!enabled || !catalog.data} onClick={() => setModal("generate")}><Plus size={14} aria-hidden /> Generate report</button></span>} />
      {isSuper && <div className="narrow"><TenantSelect value={tenant} onChange={setTenant} /></div>}
      {err && <Alert tone="danger">{err}</Alert>}
      {verify && <Alert tone={verify.valid ? "success" : "danger"}>{verify.valid ? `${verify.report}: ` : ""}{verify.message} <span className="mono">sha256 {verify.sha256.slice(0, 16)}…</span></Alert>}
      <section className="ov-section"><header className="ov-section__head"><h2>Report history</h2></header>
        {list.isLoading ? <EmblemLoader /> : (list.data?.items.length ?? 0) === 0 ? (
          <EmptyState icon={<FileText size={22} />} title="No reports yet">Generate an executive summary or a full assessment report for any period.</EmptyState>
        ) : (
          <table className="data"><thead><tr><th>ID</th><th>Report</th>{isSuper && <th>Organization</th>}<th>Period</th><th>Status</th><th>Pages</th><th>Generated</th><th /></tr></thead>
            <tbody>{list.data!.items.map((r) => (
              <tr key={r.id}>
                <td className="mono cell-secondary nowrap">{r.ref}</td>
                <td><span className="cell-primary">{r.category_name}</span>{(r.scheduled || r.compare) && <div className="cell-secondary">{r.scheduled ? "scheduled" : ""}{r.scheduled && r.compare ? " · " : ""}{r.compare ? "with comparison" : ""}{r.delivery ? ` · email ${r.delivery.status}` : ""}</div>}</td>
                {isSuper && <td className="cell-secondary">{r.tenant_name}</td>}
                <td className="cell-secondary nowrap">{fmtDate(r.period_start, false)} – {fmtDate(r.period_end, false)}</td>
                <td className={r.status === "failed" ? "sev-text--critical" : r.status === "ready" ? "" : "cell-secondary"} title={r.error ?? undefined}>{STATUS[r.status]}</td>
                <td className="mono cell-secondary">{r.pages ?? "—"} · {kb(r.size_bytes)}</td>
                <td className="cell-secondary nowrap">{relTime(r.finished_at ?? r.created_at)}</td>
                <td>{r.status === "ready" && <button className="btn btn--sm" onClick={() => download(`/api/v1/reports/${r.id}/download`).catch((e) => setErr(e.message))}><Download size={13} aria-hidden /> PDF</button>}</td>
              </tr>))}</tbody></table>
        )}
      </section>
      <div className="ov-split ov-split--even">
        <section className="ov-section"><header className="ov-section__head"><h2>Scheduled reports</h2>
          {can("tenant.scans.schedule") && <button className="btn btn--ghost btn--sm" disabled={!enabled || !catalog.data} onClick={() => setModal("schedule")}><Plus size={13} aria-hidden /> Schedule</button>}</header>
          {(schedules.data?.items.length ?? 0) === 0 ? <p className="ov-muted">No schedules. Schedules generate a report for their period and email it to recipients.</p> :
            <table className="ov-table"><tbody>{schedules.data!.items.map((s) => (
              <tr key={s.id}><td><span className="cell-primary">{s.name}</span><div className="cell-secondary">{s.category_name} · {s.frequency} · last {s.period_days} days · {s.recipients.length} recipient(s)</div></td>
                <td className="cell-secondary nowrap">next {fmtDate(s.next_run_at, false)}</td>
                <td>{can("tenant.scans.schedule") && <button className="btn btn--ghost btn--icon" aria-label="Delete schedule" onClick={async () => { await api(`/api/v1/report-schedules/${s.id}`, { method: "DELETE" }); qc.invalidateQueries({ queryKey: ["report-schedules"] }); }}><Trash2 size={14} /></button>}</td></tr>))}</tbody></table>}
        </section>
        <section className="ov-section"><header className="ov-section__head"><h2>Templates</h2></header>
          {(templates.data?.items.length ?? 0) === 0 ? <p className="ov-muted">Save a section selection as a template while generating a report.</p> :
            <table className="ov-table"><tbody>{templates.data!.items.map((t) => (
              <tr key={t.id}><td><span className="cell-primary">{t.name}</span><div className="cell-secondary">{catalog.data?.categories.find((c) => c.key === t.category)?.name} · {t.sections.length} sections</div></td>
                <td><button className="btn btn--ghost btn--icon" aria-label="Delete template" onClick={async () => { await api(`/api/v1/report-templates/${t.id}`, { method: "DELETE" }); qc.invalidateQueries({ queryKey: ["report-templates"] }); }}><Trash2 size={14} /></button></td></tr>))}</tbody></table>}
        </section>
      </div>
      {modal === "generate" && catalog.data && <GenerateModal catalog={catalog.data} templates={templates.data?.items ?? []} tq={tq ?? ""} onClose={() => setModal(null)} />}
      {modal === "schedule" && catalog.data && <ScheduleModal catalog={catalog.data} templates={templates.data?.items ?? []} tq={tq ?? ""} onClose={() => setModal(null)} />}
      {modal === "branding" && <BrandingModal tq={tq ?? ""} onClose={() => setModal(null)} />}
    </>
  );
}
