import { useEffect, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Copy, KeyRound, Plus, RefreshCw, RotateCcw, Send, Trash2, Webhook as WebhookIcon } from "lucide-react";
import { api, ApiError, upload } from "../api/client";
import { BRANDING_KEY, type Branding } from "../api/branding";
import { TenantSelect, useTenantChoice } from "../components/Asm";
import { Emblem, EmblemLoader, Wordmark } from "../components/Brand";
import { Alert, EmptyState, Modal, PageHeader, fmtDate, relTime } from "../components/Ui";

/* ================================================================== integrations (tenant) */
interface IntOverview {
  events: { key: string; description: string }[]; scopes: { key: string; description: string }[];
  health: { smtp: string; webhooks: { total: number; enabled: number; failing: number; disabled_by_failures: number };
    deliveries_24h: Record<string, number>; api_keys: { active: number; used_24h: number }; email_notifications: boolean };
}
interface Key { id: string; name: string; prefix: string; scopes: string[]; created_at: string; expires_at: string | null; last_used_at: string | null; last_used_ip: string | null; status: string }
interface Hook { id: string; name: string; url: string; format: string; events: string[]; enabled: boolean; consecutive_failures: number; last_status: string | null; last_delivery_at: string | null; health: string }
interface Delivery { id: number; kind: string; status: string; attempts: number; http_status: number | null; error: string | null; created_at: string; next_attempt_at: string | null }

function Secret({ label, value, notice }: { label: string; value: string; notice: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <Alert tone="warning">
      <div className="stack"><strong>{label}</strong><span>{notice}</span>
        <div className="row"><code className="secret">{value}</code>
          <button className="btn btn--sm" onClick={() => { navigator.clipboard.writeText(value); setCopied(true); }}><Copy size={13} aria-hidden /> {copied ? "Copied" : "Copy"}</button></div></div>
    </Alert>
  );
}

function KeyModal({ ov, tq, onDone }: { ov: IntOverview; tq: string; onDone: (secret?: { label: string; value: string; notice: string }) => void }) {
  const [name, setName] = useState("");
  const [scopes, setScopes] = useState<string[]>(["read"]);
  const [days, setDays] = useState(365);
  const [err, setErr] = useState<string | null>(null);
  async function save() {
    try {
      const r = await api<{ key: string; notice: string }>(`/api/v1/integrations/api-keys${tq ? `?${tq}` : ""}`, { method: "POST", body: { name, scopes, expires_in_days: days } });
      onDone({ label: `API key “${name}”`, value: r.key, notice: r.notice });
    } catch (e) { setErr(e instanceof ApiError ? e.message : "Failed."); }
  }
  return (
    <Modal title="Create API key" onClose={() => onDone()}>
      <div className="modal__body">
        {err && <Alert tone="danger">{err}</Alert>}
        <div className="field"><label htmlFor="kn">Name</label><input id="kn" className="input" value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. SIEM read-only" /></div>
        <fieldset className="choice">{ov.scopes.map((s) => (
          <label key={s.key} className="choice__item"><input type="checkbox" checked={scopes.includes(s.key)} onChange={() => setScopes((x) => (x.includes(s.key) ? x.filter((y) => y !== s.key) : [...x, s.key]))} />
            <span><strong className="mono">{s.key}</strong><br /><span className="cell-secondary">{s.description}</span></span></label>))}</fieldset>
        <div className="field"><label htmlFor="kd">Expires after (days)</label><input id="kd" type="number" min={1} max={730} className="input" value={days} onChange={(e) => setDays(Number(e.target.value))} /></div>
        <p className="help">Use <code>Authorization: Bearer emp_…</code>. Keys are bound to this organization, rate-limited (600/min) and cannot reach administration endpoints.</p>
      </div>
      <div className="modal__foot"><button className="btn btn--ghost" onClick={() => onDone()}>Cancel</button><button className="btn btn--primary" disabled={!name.trim() || !scopes.length} onClick={save}>Create</button></div>
    </Modal>
  );
}

function HookModal({ ov, tq, hook, onDone }: { ov: IntOverview; tq: string; hook?: Hook; onDone: (secret?: { label: string; value: string; notice: string }) => void }) {
  const [f, setF] = useState({ name: hook?.name ?? "", url: hook?.url ?? "https://", format: hook?.format ?? "json", events: hook?.events ?? ["finding.created", "finding.reopened"], enabled: hook?.enabled ?? true });
  const [err, setErr] = useState<string | null>(null);
  async function save() {
    try {
      if (hook) { await api(`/api/v1/integrations/webhooks/${hook.id}`, { method: "PUT", body: f }); onDone(); return; }
      const r = await api<{ secret: string; notice: string }>(`/api/v1/integrations/webhooks${tq ? `?${tq}` : ""}`, { method: "POST", body: f });
      onDone({ label: `Signing secret for “${f.name}”`, value: r.secret, notice: r.notice });
    } catch (e) { setErr(e instanceof ApiError ? e.message : "Failed."); }
  }
  return (
    <Modal title={hook ? "Edit webhook" : "Add webhook"} onClose={() => onDone()} wide>
      <div className="modal__body">
        {err && <Alert tone="danger">{err}</Alert>}
        <div className="form-grid">
          <div className="field"><label htmlFor="hn">Name</label><input id="hn" className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></div>
          <div className="field"><label htmlFor="hf">Format</label><select id="hf" className="input" value={f.format} onChange={(e) => setF({ ...f, format: e.target.value })}>
            <option value="json">Generic JSON (SIEM / SOAR / ticketing)</option><option value="slack">Slack incoming webhook</option><option value="teams">Microsoft Teams connector</option></select></div>
        </div>
        <div className="field"><label htmlFor="hu">URL</label><input id="hu" className="input mono" value={f.url} onChange={(e) => setF({ ...f, url: e.target.value })} />
          <p className="help">HTTPS only, public addresses only, no redirects. Requests carry <code>X-Emprit-Signature: t=…,v1=HMAC-SHA256</code>.</p></div>
        <div className="ov-label">Events</div>
        <div className="section-picks">{ov.events.map((e) => (
          <label key={e.key} className="choice__item"><input type="checkbox" checked={f.events.includes(e.key)} onChange={() => setF({ ...f, events: f.events.includes(e.key) ? f.events.filter((x) => x !== e.key) : [...f.events, e.key] })} />
            <span><span className="mono">{e.key}</span><br /><span className="cell-secondary">{e.description}</span></span></label>))}</div>
        <label className="choice__item"><input type="checkbox" checked={f.enabled} onChange={(e) => setF({ ...f, enabled: e.target.checked })} /> <span>Enabled</span></label>
      </div>
      <div className="modal__foot"><button className="btn btn--ghost" onClick={() => onDone()}>Cancel</button><button className="btn btn--primary" disabled={!f.name.trim() || !f.events.length} onClick={save}>Save</button></div>
    </Modal>
  );
}

function Deliveries({ hook, onClose }: { hook: Hook; onClose: () => void }) {
  const q = useQuery({ queryKey: ["deliveries", hook.id], queryFn: () => api<{ items: Delivery[] }>(`/api/v1/integrations/webhooks/${hook.id}/deliveries`), refetchInterval: 5000 });
  return (
    <div className="drawer drawer--wide" role="dialog" aria-label="Deliveries">
      <div className="drawer__head"><div><h2>{hook.name}</h2><div className="cell-secondary mono">{hook.url}</div></div><button className="btn btn--ghost" onClick={onClose}>Close</button></div>
      <div className="drawer__body">
        {!q.data ? <EmblemLoader /> : q.data.items.length === 0 ? <p className="ov-muted">No deliveries yet.</p> :
          <table className="data"><thead><tr><th>Event</th><th>Status</th><th>Attempts</th><th>HTTP</th><th>Error</th><th>Created</th></tr></thead>
            <tbody>{q.data.items.map((d) => <tr key={d.id}><td className="mono">{d.kind}</td><td className={d.status === "delivered" ? "" : "sev-text--critical"}>{d.status}{d.next_attempt_at ? ` · retry ${relTime(d.next_attempt_at)}` : ""}</td>
              <td className="mono">{d.attempts}</td><td className="mono">{d.http_status ?? "—"}</td><td className="cell-secondary">{d.error ?? ""}</td><td className="cell-secondary nowrap">{fmtDate(d.created_at)}</td></tr>)}</tbody></table>}
      </div>
    </div>
  );
}

export function IntegrationsPage() {
  const qc = useQueryClient();
  const { isSuper } = useTenantChoice();
  const [tenant, setTenant] = useState("");
  const tq = isSuper ? (tenant ? `tenant_id=${tenant}` : null) : "";
  const enabled = tq !== null;
  const sfx = tq ? `?${tq}` : "";
  const ov = useQuery({ queryKey: ["integrations", tq], queryFn: () => api<IntOverview>(`/api/v1/integrations${sfx}`), enabled });
  const keys = useQuery({ queryKey: ["api-keys", tq], queryFn: () => api<{ items: Key[] }>(`/api/v1/integrations/api-keys${sfx}`), enabled });
  const hooks = useQuery({ queryKey: ["webhooks", tq], queryFn: () => api<{ items: Hook[] }>(`/api/v1/integrations/webhooks${sfx}`), enabled });
  const notif = useQuery({ queryKey: ["notifications", tq], queryFn: () => api<{ recipients: string[]; events: string[]; smtp: boolean }>(`/api/v1/integrations/notifications${sfx}`), enabled });
  const [modal, setModal] = useState<"key" | "hook" | null>(null);
  const [editHook, setEditHook] = useState<Hook | undefined>();
  const [deliv, setDeliv] = useState<Hook | null>(null);
  const [secret, setSecret] = useState<{ label: string; value: string; notice: string } | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [n, setN] = useState<{ recipients: string; events: string[] } | null>(null);
  useEffect(() => { if (notif.data) setN({ recipients: notif.data.recipients.join(", "), events: notif.data.events }); }, [notif.data]);
  const refresh = () => ["integrations", "api-keys", "webhooks"].forEach((k) => qc.invalidateQueries({ queryKey: [k] }));
  const done = (s?: { label: string; value: string; notice: string }) => { setModal(null); setEditHook(undefined); if (s) setSecret(s); refresh(); };
  const h = ov.data?.health;
  return (
    <>
      <PageHeader title="Integrations" description="API keys for the REST API, signed webhooks for SIEM / SOAR / ticketing / chat, and email notifications." />
      {isSuper && <div className="narrow"><TenantSelect value={tenant} onChange={setTenant} /></div>}
      {secret && <Secret {...secret} />}
      {msg && <Alert tone="info">{msg}</Alert>}
      {enabled && h && (
        <div className="ov-stats rem-stats">
          <div className="ov-stat"><span className="ov-stat__value">{h.api_keys.active}</span><span className="ov-stat__label">Active API keys · {h.api_keys.used_24h} used in 24 h</span></div>
          <div className="ov-stat"><span className="ov-stat__value">{h.webhooks.enabled}/{h.webhooks.total}</span><span className="ov-stat__label">Webhooks enabled</span></div>
          <div className="ov-stat"><span className={`ov-stat__value${h.webhooks.failing ? " rem-stat--danger" : ""}`}>{h.webhooks.failing}</span><span className="ov-stat__label">Webhooks failing</span></div>
          <div className="ov-stat"><span className="ov-stat__value">{h.deliveries_24h.delivered ?? 0}</span><span className="ov-stat__label">Delivered · 24 h ({(h.deliveries_24h.failed ?? 0) + (h.deliveries_24h.gave_up ?? 0)} failed)</span></div>
          <div className="ov-stat"><span className="ov-stat__value">{h.smtp === "configured" ? "Yes" : "No"}</span><span className="ov-stat__label">SMTP configured</span></div>
        </div>
      )}
      {enabled && ov.data && <>
        <section className="ov-section"><header className="ov-section__head"><h2>Webhooks</h2><button className="btn btn--sm" onClick={() => setModal("hook")}><Plus size={13} aria-hidden /> Add webhook</button></header>
          {(hooks.data?.items.length ?? 0) === 0 ? <EmptyState icon={<WebhookIcon size={22} />} title="No webhooks">Send findings, regressions, rating changes and alerts to your SIEM, SOAR, ticketing or chat.</EmptyState> :
            <table className="data"><thead><tr><th>Name</th><th>Destination</th><th>Events</th><th>Health</th><th>Last delivery</th><th /></tr></thead>
              <tbody>{hooks.data!.items.map((w) => (
                <tr key={w.id}><td className="cell-primary">{w.name}<div className="cell-secondary">{w.format}</div></td><td className="mono cell-secondary ov-ellipsis" style={{ maxWidth: 260 }}>{w.url}</td>
                  <td className="cell-secondary">{w.events.length} event(s)</td>
                  <td className={w.health === "failing" || w.health === "disabled" ? "sev-text--critical" : w.health === "healthy" ? "" : "cell-secondary"}>{w.health}{w.consecutive_failures ? ` (${w.consecutive_failures} failures)` : ""}</td>
                  <td className="cell-secondary nowrap">{w.last_delivery_at ? relTime(w.last_delivery_at) : "—"}</td>
                  <td className="nowrap"><button className="btn btn--ghost btn--sm" onClick={async () => { const r = await api<{ ok: boolean; http_status: number | null; error: string | null }>(`/api/v1/integrations/webhooks/${w.id}/test`, { method: "POST" }); setMsg(r.ok ? `Test delivered to ${w.name} (HTTP ${r.http_status}).` : `Test to ${w.name} failed: ${r.error ?? r.http_status}.`); refresh(); }}><Send size={13} aria-hidden /> Test</button>
                    <button className="btn btn--ghost btn--sm" onClick={() => setDeliv(w)}>Deliveries</button>
                    <button className="btn btn--ghost btn--sm" onClick={() => { setEditHook(w); setModal("hook"); }}>Edit</button>
                    <button className="btn btn--ghost btn--icon" aria-label="Delete webhook" onClick={async () => { await api(`/api/v1/integrations/webhooks/${w.id}`, { method: "DELETE" }); refresh(); }}><Trash2 size={14} /></button></td></tr>))}</tbody></table>}
        </section>
        <section className="ov-section"><header className="ov-section__head"><h2>API keys</h2><button className="btn btn--sm" onClick={() => setModal("key")}><KeyRound size={13} aria-hidden /> Create API key</button></header>
          {(keys.data?.items.length ?? 0) === 0 ? <p className="ov-muted">No API keys.</p> :
            <table className="data"><thead><tr><th>Name</th><th>Key</th><th>Scopes</th><th>Status</th><th>Last used</th><th>Expires</th><th /></tr></thead>
              <tbody>{keys.data!.items.map((k) => (
                <tr key={k.id}><td className="cell-primary">{k.name}</td><td className="mono cell-secondary">{k.prefix}</td><td className="mono cell-secondary">{k.scopes.join(", ")}</td>
                  <td className={k.status === "active" ? "" : "cell-secondary"}>{k.status}</td><td className="cell-secondary nowrap">{k.last_used_at ? `${relTime(k.last_used_at)}${k.last_used_ip ? ` · ${k.last_used_ip}` : ""}` : "never"}</td>
                  <td className="cell-secondary nowrap">{k.expires_at ? fmtDate(k.expires_at, false) : "never"}</td>
                  <td>{k.status === "active" && <button className="btn btn--ghost btn--sm" onClick={async () => { await api(`/api/v1/integrations/api-keys/${k.id}/revoke`, { method: "POST" }); refresh(); }}>Revoke</button>}</td></tr>))}</tbody></table>}
        </section>
        <section className="ov-section"><header className="ov-section__head"><h2>Email notifications</h2></header>
          {!notif.data?.smtp && <Alert tone="info">SMTP is not configured on this installation; notification settings are saved but emails are not sent until it is.</Alert>}
          {n && <div className="stack">
            <div className="field"><label htmlFor="nr">Recipients</label><input id="nr" className="input" value={n.recipients} onChange={(e) => setN({ ...n, recipients: e.target.value })} placeholder="security@example.com" /></div>
            <div className="section-picks">{ov.data.events.map((e) => (
              <label key={e.key} className="choice__item"><input type="checkbox" checked={n.events.includes(e.key)} onChange={() => setN({ ...n, events: n.events.includes(e.key) ? n.events.filter((x) => x !== e.key) : [...n.events, e.key] })} /> <span>{e.description}</span></label>))}</div>
            <div><button className="btn btn--primary btn--sm" onClick={async () => {
              try { await api(`/api/v1/integrations/notifications${sfx}`, { method: "PUT", body: { recipients: n.recipients.split(/[,\s]+/).filter(Boolean), events: n.events } }); setMsg("Notification settings saved."); refresh(); }
              catch (e) { setMsg(e instanceof ApiError ? e.message : "Save failed."); } }}>Save notifications</button></div></div>}
        </section>
      </>}
      {modal === "key" && ov.data && <KeyModal ov={ov.data} tq={tq ?? ""} onDone={done} />}
      {modal === "hook" && ov.data && <HookModal ov={ov.data} tq={tq ?? ""} hook={editHook} onDone={done} />}
      {deliv && <Deliveries hook={deliv} onClose={() => setDeliv(null)} />}
    </>
  );
}

/* ================================================================== engines & updates (platform) */
interface EngineRow {
  name: string; package?: string | null; installed_version: string | null; status: string; managed: boolean; checked_at: string | null; latest_version: string | null; latest_published: string | null;
  release_url: string | null; release_notes: string | null; latest_checked_at: string | null; update_available: boolean; policy: string;
  installs: { version: string; status: string; installed_at: string; activated_at: string | null; sha256: string }[];
}
interface Updates {
  platform: { components: { name: string; version: string; heartbeat?: string | null }[]; release_channel: string | null; procedure: string[] };
  engines: EngineRow[]; builtin: { name: string; status: string; version: string; detail: string }[];
  templates: { name: string; version: string | null; note: string }; not_bundled: { name: string; reason: string }[];
  intel: { name: string; label: string; status: string; last_success: string | null; detail: string | null; records_total: number | null; interval_hours: number | null }[];
  jobs: { id: number; engine: string; action: string; version: string | null; status: string; detail: string | null; created_at: string; finished_at: string | null }[];
  history: { at: string; category: string; component: string; action: string; from: string | null; to: string | null; status: string; detail: string | null; actor: string | null }[];
}

function useUpdates() {
  return useQuery({ queryKey: ["updates"], queryFn: () => api<Updates>("/api/v1/platform/updates"),
    refetchInterval: (q) => (q.state.data?.jobs.some((j) => ["queued", "waiting", "running"].includes(j.status)) ? 3000 : 30000) });
}

function History({ rows, category }: { rows: Updates["history"]; category?: string }) {
  const r = rows.filter((x) => !category || x.category === category);
  if (!r.length) return <p className="ov-muted">No update history yet.</p>;
  return <table className="data"><thead><tr><th>When</th><th>Component</th><th>Action</th><th>Version</th><th>Status</th><th>Detail</th></tr></thead>
    <tbody>{r.slice(0, 40).map((h, i) => <tr key={i}><td className="cell-secondary nowrap">{fmtDate(h.at)}</td><td className="mono">{h.component}</td><td>{h.action}</td>
      <td className="mono cell-secondary">{h.from || h.to ? `${h.from ?? "—"} → ${h.to ?? "—"}` : ""}</td><td className={h.status === "failed" ? "sev-text--critical" : ""}>{h.status}</td>
      <td className="cell-secondary ov-ellipsis" style={{ maxWidth: 420 }} title={h.detail ?? ""}>{h.detail}</td></tr>)}</tbody></table>;
}

export function EnginesPage() {
  const qc = useQueryClient();
  const q = useUpdates();
  const [msg, setMsg] = useState<string | null>(null);
  const [notes, setNotes] = useState<EngineRow | null>(null);
  const [ver, setVer] = useState<Record<string, string>>({});
  if (q.isLoading) return <EmblemLoader />;
  if (q.error) return <Alert tone="danger">{(q.error as Error).message}</Alert>;
  const d = q.data!;
  const act = async (fn: () => Promise<unknown>, ok: string) => {
    setMsg(null);
    try { await fn(); setMsg(ok); qc.invalidateQueries({ queryKey: ["updates"] }); } catch (e) { setMsg(e instanceof ApiError ? e.message : "Request failed."); }
  };
  const pending = (e: string) => d.jobs.find((j) => j.engine === e && ["queued", "waiting", "running"].includes(j.status));
  return (
    <>
      <PageHeader title="Engine Management" description="Bundled security engines: installed and latest versions, health, verified installation, activation and rollback."
        actions={<span className="row">
          <button className="btn" onClick={() => act(() => api("/api/v1/platform/engines/check", { method: "POST" }), "Checked the official release pages.")}><RefreshCw size={14} aria-hidden /> Check for updates</button>
          <button className="btn btn--primary" disabled={!d.engines.some((e) => e.update_available)} onClick={() => act(() => api("/api/v1/platform/engines/update-all", { method: "POST" }), "Updates queued for all engines with a newer release.")}>Update all</button></span>} />
      {msg && <Alert tone="info">{msg}</Alert>}
      <Alert tone="info">Updates are downloaded from the engine's official GitHub release, verified against the published SHA-256 checksums, checked for version and flag compatibility, and activated only while no scan is running. The image's own binary always remains available for rollback.</Alert>
      <table className="data"><thead><tr><th>Engine</th><th>Installed</th><th>Latest</th><th>Health</th><th>Auto-update</th><th /></tr></thead>
        <tbody>{d.engines.map((e) => {
          const p = pending(e.name);
          return (
            <tr key={e.name}>
              <td className="cell-primary mono">{e.name}<div className="cell-secondary">{e.managed ? "managed version" : "image built-in"}</div></td>
              <td className="mono">{e.installed_version ?? "—"}</td>
              <td className="mono">{e.latest_version ?? <span className="cell-secondary">not checked</span>}{e.update_available && <span className="tag tag--hot" style={{ marginLeft: 6 }}>update</span>}
                {e.release_notes && <div><button className="plain-link btn--link" onClick={() => setNotes(e)}>release notes</button></div>}</td>
              <td className={e.status === "healthy" ? "" : "sev-text--critical"}>{e.status}<div className="cell-secondary">{e.checked_at ? relTime(e.checked_at) : ""}</div></td>
              {e.package ? <td colSpan={2} className="cell-secondary">Installed from the {e.package} package; updated with the scanner image.</td> : <>
              <td><select className="input input--sm" value={e.policy} onChange={(ev) => act(() => api("/api/v1/platform/engines/policy", { method: "PUT", body: { policy: { [e.name]: ev.target.value } } }), "Auto-update policy saved.")} aria-label={`${e.name} policy`}>
                <option value="manual">Manual</option><option value="check">Check daily</option><option value="auto">Install verified updates</option></select></td>
              <td className="nowrap">{p ? <span className="cell-secondary">{p.action} {p.version ?? ""} · {p.status}</span> : <span className="row">
                <input className="input input--sm mono" style={{ width: 90 }} placeholder={e.latest_version ?? "x.y.z"} value={ver[e.name] ?? ""} onChange={(ev) => setVer({ ...ver, [e.name]: ev.target.value })} aria-label="Version" />
                <button className="btn btn--sm" disabled={!e.latest_version && !ver[e.name]} onClick={() => act(() => api(`/api/v1/platform/engines/${e.name}/jobs`, { method: "POST", body: { action: "install", version: ver[e.name] || null } }), `Install of ${e.name} queued.`)}>Install</button>
                <button className="btn btn--ghost btn--sm" disabled={!e.managed} onClick={() => act(() => api(`/api/v1/platform/engines/${e.name}/jobs`, { method: "POST", body: { action: "rollback" } }), `Rollback of ${e.name} queued.`)}><RotateCcw size={13} aria-hidden /> Rollback</button></span>}</td></>}
            </tr>);
        })}</tbody></table>
      <div className="ov-split ov-split--even">
        <section className="ov-section"><header className="ov-section__head"><h2>Built-in validators and templates</h2></header>
          <table className="ov-table"><tbody>
            {d.builtin.map((b) => <tr key={b.name}><td className="mono">{b.name}</td><td className="cell-secondary">{b.detail}</td><td className="mono">{b.version}</td></tr>)}
            <tr><td className="mono">{d.templates.name}</td><td className="cell-secondary">{d.templates.note}</td><td className="mono">{d.templates.version}</td></tr>
            {d.not_bundled.map((b) => <tr key={b.name}><td className="mono">{b.name}</td><td className="cell-secondary" colSpan={2}>{b.reason}</td></tr>)}
          </tbody></table></section>
        <section className="ov-section"><header className="ov-section__head"><h2>Recent engine jobs</h2></header>
          {d.jobs.length === 0 ? <p className="ov-muted">No jobs.</p> : <table className="ov-table"><tbody>{d.jobs.slice(0, 10).map((j) => (
            <tr key={j.id}><td className="mono">{j.engine}</td><td>{j.action} {j.version ?? ""}</td><td className={j.status === "failed" ? "sev-text--critical" : ""}>{j.status}</td><td className="cell-secondary">{j.detail}</td></tr>))}</tbody></table>}</section>
      </div>
      <section className="ov-section"><header className="ov-section__head"><h2>Engine update history</h2></header><History rows={d.history} category="engine" /></section>
      {notes && <Modal title={`${notes.name} ${notes.latest_version} — release notes`} onClose={() => setNotes(null)} wide>
        <div className="modal__body"><p className="ov-muted">Published {fmtDate(notes.latest_published)} · <a href={notes.release_url ?? "#"} target="_blank" rel="noreferrer noopener">GitHub release</a></p>
          <pre className="code release-notes">{notes.release_notes}</pre></div></Modal>}
    </>
  );
}

export function UpdatesPage() {
  const qc = useQueryClient();
  const q = useUpdates();
  const [msg, setMsg] = useState<string | null>(null);
  const [intervals, setIntervals] = useState<Record<string, number>>({});
  if (q.isLoading) return <EmblemLoader />;
  if (q.error) return <Alert tone="danger">{(q.error as Error).message}</Alert>;
  const d = q.data!;
  const act = async (fn: () => Promise<unknown>, ok: string) => {
    try { await fn(); setMsg(ok); qc.invalidateQueries({ queryKey: ["updates"] }); } catch (e) { setMsg(e instanceof ApiError ? e.message : "Request failed."); }
  };
  const engineUpdates = d.engines.filter((e) => e.update_available).length;
  return (
    <>
      <PageHeader title="Update Manager" description="Platform, security engine and threat-intelligence updates, kept separate so one scanner or feed never requires reinstalling the platform." />
      {msg && <Alert tone="info">{msg}</Alert>}
      <section className="ov-section"><header className="ov-section__head"><h2>Platform</h2><span className="ov-muted">{d.platform.release_channel ? `Release channel: ${d.platform.release_channel}` : "No release channel configured"}</span></header>
        <div className="ov-split ov-split--even">
          <table className="ov-table"><tbody>{d.platform.components.map((c) => <tr key={c.name}><td>{c.name}</td><td className="mono">{c.version}</td><td className="cell-secondary">{c.heartbeat ? `alive ${relTime(c.heartbeat)}` : ""}</td></tr>)}
            <tr><td>Web interface</td><td className="mono">{__APP_VERSION__}</td><td /></tr></tbody></table>
          <div><div className="ov-label">Updating the platform</div><ol className="finding__steps">{d.platform.procedure.map((s) => <li key={s}>{s}</li>)}</ol>
            <p className="help">Container images are replaced by the operator; the platform never updates itself through the Docker socket.</p></div>
        </div></section>
      <section className="ov-section"><header className="ov-section__head"><h2>Security engines</h2><span className="ov-muted">{engineUpdates ? `${engineUpdates} update(s) available` : "Up to date or not checked"} · managed in Engine Management</span></header>
        <table className="ov-table"><tbody>{d.engines.map((e) => <tr key={e.name}><td className="mono">{e.name}</td><td className="mono">{e.installed_version ?? "—"}</td><td className="mono cell-secondary">latest {e.latest_version ?? "not checked"}</td><td className={e.status === "healthy" ? "" : "sev-text--critical"}>{e.status}</td></tr>)}</tbody></table></section>
      <section className="ov-section"><header className="ov-section__head"><h2>Threat-intelligence feeds</h2>
        <button className="btn btn--sm" disabled={!Object.keys(intervals).length} onClick={() => act(() => api("/api/v1/platform/intel/intervals", { method: "PUT", body: { intervals } }), "Refresh intervals saved.")}>Save intervals</button></header>
        <table className="data"><thead><tr><th>Feed</th><th>Status</th><th>Records</th><th>Last update</th><th>Refresh every (hours)</th><th /></tr></thead>
          <tbody>{d.intel.map((f) => (
            <tr key={f.name}><td className="cell-primary">{f.label}</td><td className={f.status === "error" ? "sev-text--critical" : f.status === "ok" ? "" : "cell-secondary"} title={f.detail ?? ""}>{f.status}</td>
              <td className="mono">{f.records_total?.toLocaleString() ?? "—"}</td><td className="cell-secondary nowrap">{f.last_success ? relTime(f.last_success) : "never"}</td>
              <td><input type="number" step="0.25" min={0.25} max={720} className="input input--sm" style={{ width: 90 }} value={intervals[f.name] ?? f.interval_hours ?? ""} onChange={(e) => setIntervals({ ...intervals, [f.name]: Number(e.target.value) })} aria-label={`${f.label} interval`} /></td>
              <td><button className="btn btn--ghost btn--sm" onClick={() => act(() => api(`/api/v1/platform/intel/${f.name}/sync`, { method: "POST" }), `${f.label}: synchronisation requested.`)}><RefreshCw size={13} aria-hidden /> Sync now</button></td></tr>))}</tbody></table></section>
      <section className="ov-section"><header className="ov-section__head"><h2>Update history</h2></header><History rows={d.history} /></section>
    </>
  );
}

/* ================================================================== platform settings */
interface PSettings {
  audit_retention_days: number; audit: { oldest_event: string | null; anchors: { pruned_through_id: number; pruned: number; cutoff: string; at: string }[] };
  environment: { env: string; public_url: string; smtp_configured: boolean; api_docs: boolean; dev_skip_mfa: boolean; release_channel: string | null; nvd_api_key: boolean; github_token: boolean };
}

export function PlatformSettingsPage() {
  const q = useQuery({ queryKey: ["platform-settings"], queryFn: () => api<PSettings>("/api/v1/platform/settings") });
  const [days, setDays] = useState<number | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  useEffect(() => { if (q.data) setDays(q.data.audit_retention_days); }, [q.data]);
  if (q.isLoading) return <EmblemLoader />;
  const s = q.data!;
  const yn = (b: boolean) => (b ? "Yes" : "No");
  return (
    <>
      <PageHeader title="Platform Settings" description="Installation-wide configuration. Secrets are set in the environment (.env) and are never shown here." />
      {msg && <Alert tone="info">{msg}</Alert>}
      {s.environment.dev_skip_mfa && <Alert tone="danger">EMPRIT_DEV_SKIP_MFA is enabled. Never run production with MFA bypassed.</Alert>}
      <div className="ov-split ov-split--even">
        <section className="ov-section"><header className="ov-section__head"><h2>Audit log retention</h2></header>
          <div className="field"><label htmlFor="ret">Keep audit events for (days)</label>
            <div className="row"><input id="ret" type="number" min={0} max={3650} className="input" style={{ width: 120 }} value={days ?? ""} onChange={(e) => setDays(Number(e.target.value))} />
              <button className="btn btn--primary btn--sm" onClick={async () => { try { await api("/api/v1/platform/settings", { method: "PUT", body: { audit_retention_days: days } }); setMsg("Retention saved."); q.refetch(); } catch (e) { setMsg(e instanceof ApiError ? e.message : "Save failed."); } }}>Save</button></div>
            <p className="help">Minimum 90 days; 0 keeps events forever. Pruning runs daily and records a chain anchor, so the remaining log stays verifiable. Export the log first if you must keep older events.</p></div>
          <dl className="kv"><dt>Oldest event</dt><dd>{s.audit.oldest_event ? fmtDate(s.audit.oldest_event) : "—"}</dd></dl>
          {s.audit.anchors.length > 0 && <table className="ov-table ov-table--compact"><tbody>{s.audit.anchors.map((a) => <tr key={a.at}><td>Pruned {a.pruned} events before {fmtDate(a.cutoff, false)}</td><td className="cell-secondary">{fmtDate(a.at)}</td></tr>)}</tbody></table>}
        </section>
        <section className="ov-section"><header className="ov-section__head"><h2>Environment</h2></header>
          <dl className="kv">
            <dt>Mode</dt><dd>{s.environment.env}</dd><dt>Public URL</dt><dd className="mono">{s.environment.public_url}</dd>
            <dt>SMTP configured</dt><dd>{yn(s.environment.smtp_configured)}</dd><dt>Interactive API docs</dt><dd>{yn(s.environment.api_docs)}</dd>
            <dt>NVD API key</dt><dd>{yn(s.environment.nvd_api_key)}</dd><dt>GitHub token</dt><dd>{yn(s.environment.github_token)}</dd>
            <dt>Release channel</dt><dd>{s.environment.release_channel ?? "not configured"}</dd>
          </dl>
          <p className="help">Rating weights are under Security Posture → Rating; engine and feed schedules under Update Manager.</p></section>
      </div>
      <WhiteLabelSection />
    </>
  );
}


/* ================================================================== white-label branding (MSSP) */
interface BrandingAdmin extends Branding { default_name: string; default_tagline: string }

/** Superadmin only (this page and the API require platform.settings.manage): rename the product and
 *  replace the logo for every organization, the sign-in page, emails, authenticator labels and PDFs. */
function WhiteLabelSection() {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["platform-branding"], queryFn: () => api<BrandingAdmin>("/api/v1/platform/branding") });
  const [name, setName] = useState("");
  const [tagline, setTagline] = useState("");
  const [msg, setMsg] = useState<{ tone: "info" | "danger"; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (q.data) { setName(q.data.custom && q.data.product_name !== q.data.default_name ? q.data.product_name : ""); setTagline(q.data.tagline); }
  }, [q.data]);
  if (q.isLoading || !q.data) return null;
  const d = q.data;
  async function run(fn: () => Promise<unknown>, ok: string) {
    setBusy(true); setMsg(null);
    try { await fn(); await qc.invalidateQueries({ queryKey: BRANDING_KEY }); await q.refetch(); setMsg({ tone: "info", text: ok }); }
    catch (e) { setMsg({ tone: "danger", text: e instanceof ApiError ? e.message : "The change could not be saved." }); }
    finally { setBusy(false); }
  }
  return (
    <section className="ov-section">
      <header className="ov-section__head"><h2>White-label branding</h2><span className="ov-muted">MSSP · visible to every organization</span></header>
      {msg && <Alert tone={msg.tone}>{msg.text}</Alert>}
      <div className="ov-split ov-split--even">
        <form onSubmit={(e) => { e.preventDefault(); run(() => api("/api/v1/platform/branding", { method: "PUT", body: { product_name: name || null, tagline } }), "Branding saved."); }}>
          <div className="field"><label htmlFor="wl-name">Product name</label>
            <input id="wl-name" className="input" maxLength={40} placeholder={d.default_name} value={name} onChange={(e) => setName(e.target.value)} />
            <span className="help">Shown in the sidebar, sign-in page, browser title, emails, authenticator apps and reports. Leave empty for {d.default_name}. Letters, digits, spaces and . , &amp; &apos; ( ) + -</span></div>
          <div className="field"><label htmlFor="wl-tag">Tagline</label>
            <input id="wl-tag" className="input" maxLength={80} value={tagline} onChange={(e) => setTagline(e.target.value)} />
            <span className="help">Shown under the name on the sign-in page. Can be empty.</span></div>
          <div className="row"><button className="btn btn--primary btn--sm" disabled={busy}>Save</button>
            {d.custom && <button type="button" className="btn btn--ghost btn--sm" disabled={busy}
              onClick={() => run(async () => { await api("/api/v1/platform/branding", { method: "PUT", body: { product_name: null, tagline: d.default_tagline } });
                if (d.logo_url) await api("/api/v1/platform/branding/logo", { method: "DELETE" }); }, "Default branding restored.")}>Restore default</button>}</div>
        </form>
        <div>
          <div className="field"><label htmlFor="wl-logo">Logo</label>
            <input id="wl-logo" type="file" accept="image/png,image/jpeg" className="input" disabled={busy}
              onChange={(e) => { const f = e.target.files?.[0]; e.target.value = ""; if (f) run(() => upload("/api/v1/platform/branding/logo", f), "Logo uploaded."); }} />
            <span className="help">PNG or JPEG, up to 512 KB. It is re-encoded as PNG (at most 512×512) and replaces the emblem everywhere. A square mark works best.</span></div>
          {d.logo_url && <button className="btn btn--ghost btn--sm" disabled={busy} onClick={() => run(() => api("/api/v1/platform/branding/logo", { method: "DELETE" }), "Logo removed.")}>Remove logo</button>}
          <div className="ov-label" style={{ marginTop: 12 }}>Preview</div>
          <div className="brand-preview"><Emblem size={28} /><Wordmark height={14} /></div>
        </div>
      </div>
    </section>
  );
}
