import { useState, type FormEvent } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Play, Square } from "lucide-react";
import { api, ApiError } from "../api/client";
import { useAuth } from "../auth/AuthProvider";
import { useIsPlatformView } from "../auth/acting";
import { ScanStatus, TenantSelect } from "../components/Asm";
import { EmblemLoader } from "../components/Brand";
import { Alert, EmptyState, Field, Modal, PageHeader, fmtDate, relTime } from "../components/Ui";
import { useScope } from "./Scope";

interface Profile { key: string; name: string; description: string; available: boolean; phase: number; active?: boolean }
export interface ScanRow {
  id: string; number: number; tenant_name: string | null; profile: string; profile_name: string;
  targets: { id: string; value: string | null }[]; status: string; phase: string | null; stats: Record<string, unknown>;
  error: string | null; cancel_requested: boolean; schedule_id: string | null; created_at: string; started_at: string | null; finished_at: string | null;
  waiting_reason: string | null; options: Record<string, unknown>;
}
interface Settings {
  window_enabled: boolean; window_days: number[]; window_start: string; window_end: string; timezone: string;
  port_rate: number; http_rps: number; max_concurrent: number; window_open_now: boolean; window_description: string;
  active_testing: boolean;
}
const DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
const STAGES: [string, string][] = [["subdomains", "Subdomain discovery"], ["intel", "RDAP & Certificate Transparency"], ["web", "Web checks"],
  ["exposure", "Web exposure (sensitive files, CORS, portals)"], ["tls", "TLS checks"], ["dns", "DNS & email security"], ["udp", "Scoped UDP (DNS, NTP, SNMP)"], ["services", "Service & version detection (Nmap)"],
  ["software", "Software & CVE correlation"], ["api", "API discovery & assessment"], ["nuclei", "Active verification (Nuclei) — requires active testing"]];
interface Schedule { id: string; name: string; profile_name: string; interval_hours: number; enabled: boolean; next_run_at: string; target_ids: string[] }

const PHASES = ["discovery", "audit", "risk_analysis", "findings", "remediation", "evidence"];
const PHASE_LABEL: Record<string, string> = { discovery: "Discovery", audit: "Security audit", risk_analysis: "Risk analysis", findings: "Findings", remediation: "Remediation", evidence: "Evidence" };

function duration(a: string | null, b: string | null): string {
  if (!a) return "—";
  const s = Math.round(((b ? new Date(b) : new Date()).getTime() - new Date(a).getTime()) / 1000);
  return s < 60 ? `${s}s` : `${Math.floor(s / 60)}m ${s % 60}s`;
}

function NewScan({ onClose, schedule = false }: { onClose: () => void; schedule?: boolean }) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const scope = useScope();
  const profiles = useQuery({ queryKey: ["scan-profiles"], queryFn: () => api<{ items: Profile[] }>("/api/v1/scan-profiles") });
  const [tenant, setTenant] = useState("");
  const [profile, setProfile] = useState("full");
  const [targets, setTargets] = useState<string[]>([]);
  const [name, setName] = useState("");
  const [hours, setHours] = useState(168);
  const [opts, setOpts] = useState<Record<string, boolean>>({ subdomains: false, intel: false, web: true, exposure: false, tls: true, dns: false, udp: false, software: true, api: false, nuclei: false });
  const [ports, setPorts] = useState("quick");
  const [customPorts, setCustomPorts] = useState("");
  const [error, setError] = useState<string | null>(null);
  const verified = (scope.data?.targets ?? []).filter((t) => t.status === "verified" && (!tenant || t.tenant_id === tenant));

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      const options = profile === "custom" ? { ...opts, ports: ports === "list" ? customPorts.split(/[\s,]+/).filter(Boolean).map(Number) : ports } : undefined;
      if (schedule) {
        await api("/api/v1/scan-schedules", { method: "POST", body: { name, profile, target_ids: targets, interval_hours: hours, tenant_id: tenant || null, options } });
        await qc.invalidateQueries({ queryKey: ["schedules"] });
        onClose();
      } else {
        const s = await api<ScanRow>("/api/v1/scans", { method: "POST", body: { profile, target_ids: targets, tenant_id: tenant || null, options } });
        await qc.invalidateQueries({ queryKey: ["scans"] });
        navigate(`/scans/${s.id}`);
      }
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not start the scan.");
    }
  }

  return (
    <Modal title={schedule ? "New scan schedule" : "New scan"} onClose={onClose} wide>
      <form onSubmit={submit}>
        <div className="modal__body">
          {error && <Alert tone="danger">{error}</Alert>}
          <TenantSelect value={tenant} onChange={(v) => { setTenant(v); setTargets([]); }} />
          {schedule && <Field id="sname" label="Schedule name"><input id="sname" className="input" value={name} onChange={(e) => setName(e.target.value)} required /></Field>}
          <fieldset className="choice">
            <legend>Profile</legend>
            {(profiles.data?.items ?? []).map((p) => (
              <label key={p.key} className={p.available ? "choice__item" : "choice__item is-disabled"}>
                <input type="radio" name="profile" value={p.key} checked={profile === p.key} disabled={!p.available} onChange={() => setProfile(p.key)} />
                <span><strong>{p.name}</strong>{p.active && <span className="active-tag"> · active testing</span>}{!p.available && <span className="subtle"> · Phase {p.phase}</span>}<br /><span className="ov-muted">{p.description}</span></span>
              </label>
            ))}
          </fieldset>
          {profile === "custom" && (
            <fieldset className="choice">
              <legend>Stages</legend>
              <div className="choice-grid">
                {STAGES.map(([k, l]) => (
                  <label key={k} className="choice__item"><input type="checkbox" checked={!!opts[k]} onChange={(e) => setOpts({ ...opts, [k]: e.target.checked })} /> <span>{l}</span></label>
                ))}
              </div>
              <div className="row" style={{ marginTop: 8 }}>
                <select className="input" value={ports} onChange={(e) => setPorts(e.target.value)} aria-label="Ports" style={{ maxWidth: 260 }}>
                  <option value="none">No port scan</option><option value="quick">Common risky ports (32)</option><option value="full">Extended list (115)</option><option value="list">Custom port list</option>
                </select>
                {ports === "list" && <input className="input mono" placeholder="22, 443, 8443" value={customPorts} onChange={(e) => setCustomPorts(e.target.value)} aria-label="Port list" />}
              </div>
            </fieldset>
          )}
          <fieldset className="choice">
            <legend>Targets</legend>
            {verified.length === 0 ? <p className="ov-muted">No verified targets{tenant ? " for this organization" : ""}. Verify ownership under Attack Surface → Scope first.</p> :
              verified.map((t) => (
                <label key={t.id} className="choice__item">
                  <input type="checkbox" checked={targets.includes(t.id)} onChange={(e) => setTargets(e.target.checked ? [...targets, t.id] : targets.filter((x) => x !== t.id))} />
                  <span className="mono">{t.value}{t.kind === "domain" && t.include_subdomains ? <span className="subtle"> + subdomains</span> : null}</span>
                </label>
              ))}
          </fieldset>
          {schedule && (
            <Field id="every" label="Run every">
              <select id="every" className="input" value={hours} onChange={(e) => setHours(Number(e.target.value))}>
                <option value={24}>Day</option><option value={168}>Week</option><option value={336}>Two weeks</option><option value={720}>30 days</option>
              </select>
            </Field>
          )}
          <p className="ov-muted">Non-destructive: passive subdomain sources, DNS queries, TCP connect checks on a fixed port list, ordinary HTTPS requests and TLS handshakes. Rate-limited.</p>
        </div>
        <div className="modal__foot">
          <button type="button" className="btn btn--ghost" onClick={onClose}>Cancel</button>
          <button className="btn btn--primary" disabled={targets.length === 0 || (schedule && !name)}>{schedule ? "Create schedule" : <><Play size={14} /> Start scan</>}</button>
        </div>
      </form>
    </Modal>
  );
}

export function ScansPage() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [creating, setCreating] = useState<false | "scan" | "schedule">(false);
  const scans = useQuery({ queryKey: ["scans"], queryFn: () => api<{ items: ScanRow[]; total: number }>("/api/v1/scans"),
    refetchInterval: (q) => (q.state.data?.items.some((s) => s.status === "queued" || s.status === "running") ? 3000 : false) });
  const schedules = useQuery({ queryKey: ["schedules"], queryFn: () => api<{ items: Schedule[] }>("/api/v1/scan-schedules") });
  const isSuper = useIsPlatformView();

  return (
    <>
      <PageHeader title="Scans" description="Discovery and security audit runs against verified scope."
        actions={can("tenant.scans.run") && <button className="btn btn--primary" onClick={() => setCreating("scan")}><Play size={15} /> New scan</button>} />
      <section className="ov-section">
        <header className="ov-section__head"><h2>Runs</h2></header>
        {scans.isLoading ? <EmblemLoader /> : scans.data!.items.length === 0 ? (
          <EmptyState title="No scans yet">Start a scan once at least one target is verified. Results populate assets, findings and the overview.</EmptyState>
        ) : (
          <table className="data">
            <thead><tr><th>Scan</th><th>Profile</th><th>Targets</th>{isSuper && <th>Organization</th>}<th>Status</th><th>Findings</th><th>Started</th><th>Duration</th></tr></thead>
            <tbody>
              {scans.data!.items.map((s) => (
                <tr key={s.id} className="clickable" onClick={() => navigate(`/scans/${s.id}`)}>
                  <td className="mono"><Link to={`/scans/${s.id}`} onClick={(e) => e.stopPropagation()}>S-{String(s.number).padStart(5, "0")}</Link>{s.schedule_id && <span className="subtle"> · scheduled</span>}</td>
                  <td>{s.profile_name}</td>
                  <td className="mono cell-secondary ov-ellipsis">{s.targets.map((t) => t.value).join(", ")}</td>
                  {isSuper && <td className="cell-secondary">{s.tenant_name}</td>}
                  <td><ScanStatus s={s.status} />{s.status === "running" && s.phase && <span className="subtle"> · {PHASE_LABEL[s.phase] ?? s.phase}</span>}{s.status === "queued" && s.waiting_reason && <div className="cell-secondary">{s.waiting_reason}</div>}</td>
                  <td className="cell-secondary">{s.status === "completed" ? `${s.stats.findings_new ?? 0} new · ${s.stats.findings_resolved ?? 0} fixed` : "—"}</td>
                  <td className="cell-secondary nowrap">{relTime(s.started_at ?? s.created_at)}</td>
                  <td className="cell-secondary nowrap">{duration(s.started_at, s.finished_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
      <section className="ov-section">
        <header className="ov-section__head"><h2>Schedules</h2>{can("tenant.scans.schedule") && <button className="ov-link linklike" onClick={() => setCreating("schedule")}>New schedule</button>}</header>
        {(schedules.data?.items ?? []).length === 0 ? <p className="ov-muted">No recurring scans. Schedules provide continuous monitoring of the attack surface.</p> : (
          <table className="ov-table">
            <tbody>
              {schedules.data!.items.map((x) => (
                <tr key={x.id}>
                  <td>{x.name}</td><td className="ov-muted">{x.profile_name} · every {x.interval_hours >= 24 ? `${x.interval_hours / 24} day(s)` : `${x.interval_hours} h`}</td>
                  <td className="ov-muted nowrap">{x.enabled ? `next ${fmtDate(x.next_run_at)}` : "paused"}</td>
                  <td className="num nowrap">{can("tenant.scans.schedule") && <>
                    <button className="linklike" onClick={async () => { await api(`/api/v1/scan-schedules/${x.id}`, { method: "PATCH", body: { enabled: !x.enabled } }); qc.invalidateQueries({ queryKey: ["schedules"] }); }}>{x.enabled ? "Pause" : "Resume"}</button>
                    {" · "}
                    <button className="linklike" onClick={async () => { if (window.confirm(`Delete schedule "${x.name}"?`)) { await api(`/api/v1/scan-schedules/${x.id}`, { method: "DELETE" }); qc.invalidateQueries({ queryKey: ["schedules"] }); } }}>Delete</button>
                  </>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
      <ScanSettingsSection />
      {creating && <NewScan schedule={creating === "schedule"} onClose={() => setCreating(false)} />}
    </>
  );
}

function ScanSettingsSection() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const isSuper = useIsPlatformView();
  const q = useQuery({ queryKey: ["scan-settings"], queryFn: () => api<Settings>("/api/v1/scan-settings"), enabled: !isSuper });
  const [edit, setEdit] = useState<Settings | null>(null);
  const [error, setError] = useState<string | null>(null);
  if (isSuper) return <section className="ov-section"><header className="ov-section__head"><h2>Scan controls</h2></header><p className="ov-muted">Scan windows, rate limits and concurrency are configured per organization by its Company Administrator.</p></section>;
  if (!q.data) return null;
  const s = edit ?? q.data;
  const manage = can("tenant.scans.schedule");
  async function save() {
    setError(null);
    try {
      const { window_open_now: _a, window_description: _b, ...body } = s;
      await api("/api/v1/scan-settings", { method: "PUT", body });
      setEdit(null);
      qc.invalidateQueries({ queryKey: ["scan-settings"] });
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Could not save settings.");
    }
  }
  return (
    <section className="ov-section">
      <header className="ov-section__head"><h2>Scan controls</h2>
        <span className="ov-muted">{q.data.window_enabled ? `Window: ${q.data.window_description} · ${q.data.window_open_now ? "open now" : "closed now"}` : "Scans may run at any time"}</span></header>
      {error && <Alert tone="danger">{error}</Alert>}
      {!edit ? (
        <div className="row" style={{ gap: 32, flexWrap: "wrap" }}>
          <div><div className="ov-label">Port check rate</div>{q.data.port_rate} packets/s</div>
          <div><div className="ov-label">HTTP request rate</div>{q.data.http_rps} requests/s</div>
          <div><div className="ov-label">Concurrent scans</div>{q.data.max_concurrent}</div>
          <div><div className="ov-label">Active vulnerability verification</div>{q.data.active_testing ? "Enabled" : "Disabled"}</div>
          {manage && <button className="btn" onClick={() => setEdit(q.data!)}>Edit</button>}
        </div>
      ) : (
        <div className="settings-form">
          <label className="row check"><input type="checkbox" checked={s.window_enabled} onChange={(e) => setEdit({ ...s, window_enabled: e.target.checked })} /> Only scan inside a time window</label>
          {s.window_enabled && (
            <div className="row" style={{ flexWrap: "wrap", gap: 12 }}>
              <div className="day-toggle" role="group" aria-label="Days">
                {DAYS.map((d, i) => (
                  <button key={d} type="button" className={s.window_days.includes(i) ? "pill-tab is-active" : "pill-tab"}
                    onClick={() => setEdit({ ...s, window_days: s.window_days.includes(i) ? s.window_days.filter((x) => x !== i) : [...s.window_days, i].sort() })}>{d}</button>
                ))}
              </div>
              <input type="time" className="input input--sm" value={s.window_start} onChange={(e) => setEdit({ ...s, window_start: e.target.value })} aria-label="Start" />
              <span className="ov-muted">to</span>
              <input type="time" className="input input--sm" value={s.window_end} onChange={(e) => setEdit({ ...s, window_end: e.target.value })} aria-label="End" />
              <input className="input input--sm" value={s.timezone} onChange={(e) => setEdit({ ...s, timezone: e.target.value })} aria-label="Time zone" placeholder="Asia/Jakarta" />
            </div>
          )}
          <div className="row" style={{ gap: 16, flexWrap: "wrap", marginTop: 12 }}>
            <label className="field-inline">Port rate <input type="number" min={10} max={1000} className="input input--sm" value={s.port_rate} onChange={(e) => setEdit({ ...s, port_rate: Number(e.target.value) })} /> pps</label>
            <label className="field-inline">HTTP rate <input type="number" min={1} max={50} className="input input--sm" value={s.http_rps} onChange={(e) => setEdit({ ...s, http_rps: Number(e.target.value) })} /> req/s</label>
            <label className="field-inline"><input type="checkbox" checked={s.active_testing} onChange={(e) => setEdit({ ...s, active_testing: e.target.checked })} /> Allow active vulnerability verification (Nuclei, non-destructive templates only)</label>
            <label className="field-inline">Concurrent scans <select className="input input--sm" value={s.max_concurrent} onChange={(e) => setEdit({ ...s, max_concurrent: Number(e.target.value) })}><option>1</option><option>2</option><option>3</option></select></label>
          </div>
          <div className="row" style={{ marginTop: 14 }}><button className="btn btn--primary" onClick={save}>Save</button><button className="btn btn--ghost" onClick={() => setEdit(null)}>Cancel</button></div>
        </div>
      )}
    </section>
  );
}

export function ScanDetailPage() {
  const { id } = useParams();
  const { can } = useAuth();
  const qc = useQueryClient();
  const [error, setError] = useState<string | null>(null);
  const q = useQuery({ queryKey: ["scan", id], queryFn: () => api<ScanRow & { events: { at: string; level: string; phase: string | null; message: string }[] }>(`/api/v1/scans/${id}`),
    refetchInterval: (qq) => (qq.state.data && ["queued", "running"].includes(qq.state.data.status) ? 2000 : false) });
  if (q.isLoading) return <EmblemLoader />;
  if (q.error) return <Alert tone="danger">{(q.error as Error).message}</Alert>;
  const s = q.data!;
  const active = s.status === "queued" || s.status === "running";
  const current = PHASES.indexOf(s.phase ?? "");
  const st = s.stats as Record<string, number>;

  async function stop() {
    if (!window.confirm("Stop this scan now? Running engines are terminated; results collected so far are kept only for completed phases.")) return;
    try {
      await api(`/api/v1/scans/${s.id}/cancel`, { method: "POST" });
      qc.invalidateQueries({ queryKey: ["scan", id] });
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Could not stop the scan.");
    }
  }

  return (
    <>
      <PageHeader title={`Scan S-${String(s.number).padStart(5, "0")}`} description={`${s.profile_name} · ${s.targets.map((t) => t.value).join(", ")}`}
        actions={active && can("tenant.scans.run") && <button className="btn btn--danger" onClick={stop} disabled={s.cancel_requested}><Square size={14} /> {s.cancel_requested ? "Stopping…" : "Emergency stop"}</button>} />
      {error && <Alert tone="danger">{error}</Alert>}
      {s.error && <Alert tone="danger">{s.error}</Alert>}
      <section className="ov-section">
        <header className="ov-section__head"><h2>Progress</h2><span className="ov-muted"><ScanStatus s={s.status} /> · {duration(s.started_at, s.finished_at)}</span></header>
        <ol className="phase-rail">
          {PHASES.map((p, i) => {
            const state = s.status === "completed" ? "done" : i < current ? "done" : i === current && active ? "current" : "todo";
            return <li key={p} className={`is-${state}`}><span className="phase-rail__no">{i + 1}</span>{PHASE_LABEL[p]}</li>;
          })}
        </ol>
      </section>
      {s.status === "completed" && (
        <section className="ov-section">
          <header className="ov-section__head"><h2>Results</h2><Link className="ov-link" to="/findings">View findings</Link></header>
          <div className="ov-stats">
            {[["Hosts", st.hosts], ["IP addresses", st.ips], ["Open ports", st.open_ports], ["Web endpoints", st.web_endpoints],
              ["New assets", st.assets_new], ["New findings", st.findings_new], ["Verified fixed", st.findings_resolved], ["Reopened", st.findings_reopened]]
              .map(([l, v]) => <div key={l as string} className="ov-stat"><span className="ov-stat__value">{(v as number | undefined) ?? 0}</span><span className="ov-stat__label">{l}</span></div>)}
          </div>
        </section>
      )}
      <section className="ov-section">
        <header className="ov-section__head"><h2>Event log</h2></header>
        <table className="ov-table">
          <tbody>
            {s.events.map((e, i) => (
              <tr key={i}>
                <td className="ov-muted nowrap mono">{new Date(e.at).toLocaleTimeString()}</td>
                <td className="ov-muted nowrap">{e.phase ? PHASE_LABEL[e.phase] ?? e.phase : ""}</td>
                <td className={e.level === "info" ? "" : `log--${e.level}`}>{e.message}</td>
              </tr>
            ))}
            {s.events.length === 0 && <tr><td className="ov-muted">{s.status === "queued" ? "Waiting for a scanner worker…" : "No events."}</td></tr>}
          </tbody>
        </table>
      </section>
    </>
  );
}
