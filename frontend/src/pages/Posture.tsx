import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { useSwitchOrg } from "../auth/acting";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowDownRight, ArrowUpRight, RefreshCw, SlidersHorizontal } from "lucide-react";
import { api, ApiError } from "../api/client";
import { useAuth } from "../auth/AuthProvider";
import { useIsPlatformView } from "../auth/acting";
import { EmblemLoader } from "../components/Brand";
import { Alert, EmptyState, Modal, PageHeader, fmtDate, relTime } from "../components/Ui";

/* ------------------------------------------------------------------ types */
export interface ModuleScore { key: string; name: string; weight: number; score: number | null; coverage_status: string; coverage: number; note: string }
export interface Reason { kind: string; text: string; impact: number | null; module?: string; finding_id?: string }
export interface RatingSummary {
  status: string; score: number | null; grade?: string | null; grade_label?: string | null; previous_score?: number | null; movement?: number | null;
  coverage_pct?: number; confidence?: string; calculated_at?: string; cap?: number | null; raw_score?: number | null;
  modules: ModuleScore[]; reasons: Reason[]; explanation?: string;
  organizations?: { id: string; name: string; score: number | null; grade: string | null; coverage_pct: number; calculated_at: string }[];
}
interface Snapshot {
  tenant_id: string; calculated_at: string; trigger: string; score: number | null; grade: string | null; grade_label: string | null;
  raw_score: number | null; cap: number | null; coverage_pct: number; confidence: string; weights: Record<string, number>;
  modules: Record<string, ModuleScore & { contributions: Contribution[]; factors: { factor: string; points: number }[]; last_data: string | null }>;
  reasons: Reason[]; breakdown: { by_severity: Record<string, number>; by_module: Record<string, number> };
  top_contributions: Contribution[]; previous?: { score: number | null; grade: string | null; calculated_at: string }; movement?: number | null;
}
interface Contribution { finding_id: string | null; title: string; severity: string | null; status: string | null; reason: string; points: number; impact?: number; module?: string }
interface HistoryPoint { at: string; score: number | null; coverage_pct: number; grade: string | null; modules: Record<string, number | null>; trigger: string; reasons: Reason[] }

export const GRADE_SCALE: [string, string, string][] = [["A", "90–100", "Excellent"], ["B", "80–89", "Good"], ["C", "70–79", "Moderate"], ["D", "60–69", "Poor"], ["F", "0–59", "Critical"]];
const COVERAGE_LABEL: Record<string, string> = { assessed: "Assessed", partial: "Partially assessed", stale: "Out of date", no_data: "No data" };

export function Movement({ m }: { m: number | null | undefined }) {
  if (m == null) return null;
  if (m === 0) return <span className="move move--flat">no change</span>;
  return <span className={m > 0 ? "move move--up" : "move move--down"}>{m > 0 ? <ArrowUpRight size={13} aria-hidden /> : <ArrowDownRight size={13} aria-hidden />}{m > 0 ? "+" : ""}{m}</span>;
}

export function ReasonList({ reasons, limit = 8 }: { reasons: Reason[]; limit?: number }) {
  if (!reasons.length) return <p className="ov-muted">No change since the previous calculation.</p>;
  return (
    <ul className="reasons">
      {reasons.slice(0, limit).map((r, i) => (
        <li key={i} className={`reason reason--${r.kind}`}>
          <span className="reason__impact mono">{r.impact == null ? "·" : `${r.impact > 0 ? "+" : ""}${r.impact.toFixed(1)}`}</span>
          <span>{r.finding_id ? <Link className="plain-link" to={`/findings/${r.finding_id}`}>{r.text}</Link> : r.text}</span>
        </li>
      ))}
    </ul>
  );
}

/** Dashboard card (spec 6.A). */
const withTenant = (path: string, tenantId?: string | null) => (tenantId ? `${path}${path.includes("?") ? "&" : "?"}tenant=${tenantId}` : path);

export function RatingCard({ r, tenantId }: { r: RatingSummary; tenantId?: string | null }) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const switchOrg = useSwitchOrg();
  const enter = (o: { id: string; name: string }, path: string) => switchOrg({ id: o.id, name: o.name }, qc, () => navigate(path));
  if (r.status === "platform") {
    return (
      <div>
        <p className="ov-muted">{r.explanation}</p>
        {r.organizations && r.organizations.length > 0 ? (
          <div className="org-ratings">{r.organizations.map((o) => {
            const label = GRADE_SCALE.find(([g]) => g === o.grade)?.[2];
            return (
              <div key={o.id} className="org-rating">
                <Link className="org-rating__link" to="/" onClick={(e) => { e.preventDefault(); enter(o, "/"); }} aria-label={`Open ${o.name}`}>
                  <div className="org-rating__name">{o.name} <ArrowUpRight size={13} aria-hidden /></div>
                  <div className="rating__line">
                    <span className={o.score == null ? "rating__value is-empty" : "rating__value"}>{o.score ?? "N/A"}</span>
                    {o.grade && <span className={`rating__grade grade--${o.grade}`}>{o.grade}<small>{label}</small></span>}
                  </div>
                  {o.score != null && <span className="meter"><span className={`meter__fill ${bandClass(o.score)}`} style={{ width: `${o.score}%` }} /></span>}
                </Link>
                <div className="rating__meta"><span>Coverage {o.coverage_pct}%</span><span>Calculated {relTime(o.calculated_at)}</span></div>
                <div className="org-rating__actions">
                  <button className="ov-link btn--link" onClick={() => enter(o, "/findings?status=active")}>Open issues <ArrowUpRight size={13} aria-hidden /></button>
                  <button className="ov-link btn--link" onClick={() => enter(o, "/rating")}>Rating details <ArrowUpRight size={13} aria-hidden /></button>
                  <button className="ov-link btn--link" onClick={() => enter(o, "/improvement-plan")}>Improvement plan <ArrowUpRight size={13} aria-hidden /></button>
                </div>
              </div>
            );
          })}</div>
        ) : <p className="ov-muted">No organization has a rating yet.</p>}
      </div>
    );
  }
  return (
    <div className="rating">
      <div className="rating__main">
        <div className="ov-label">Security rating</div>
        <div className="rating__line">
          <span className={r.score == null ? "rating__value is-empty" : "rating__value"}>{r.score ?? "N/A"}</span>
          {r.grade && <span className={`rating__grade grade--${r.grade}`}>{r.grade}<small>{r.grade_label}</small></span>}
        </div>
        <div className="rating__meta">
          {r.previous_score != null && <span>Previous {r.previous_score}</span>}
          <Movement m={r.movement} />
          <span>Coverage {r.coverage_pct ?? 0}%</span>
          {r.confidence && <span>Confidence {r.confidence}</span>}
        </div>
        <p className="ov-muted">{r.explanation}{r.calculated_at ? ` Calculated ${relTime(r.calculated_at)}.` : ""}</p>
        <Link className="ov-link" to={withTenant("/rating", tenantId)}>Rating details <ArrowUpRight size={13} aria-hidden /></Link>
      </div>
      <div className="rating__modules">
        <div className="ov-label">Modules</div>
        <table className="ov-table ov-table--compact"><tbody>{r.modules.map((m) => (
          <tr key={m.key}>
            <td><Link className="plain-link" to={withTenant(m.key === "hygiene" ? "/remediation" : `/findings?module=${m.key}&status=active`, tenantId)}>{m.name}</Link></td>
            <td style={{ width: "38%" }}>{m.score == null ? <span className="ov-muted">N/A</span> : <span className="meter"><span className={`meter__fill ${bandClass(m.score)}`} style={{ width: `${m.score}%` }} /></span>}</td>
            <td className="num mono">{m.score == null ? "" : Math.round(m.score)}</td>
            <td className="ov-muted num">{m.weight}%</td>
          </tr>))}</tbody></table>
      </div>
      <div className="rating__reasons">
        <div className="ov-label">Why it changed</div>
        <ReasonList reasons={r.reasons} limit={5} />
      </div>
    </div>
  );
}

const bandClass = (s: number) => (s >= 80 ? "band--good" : s >= 60 ? "band--mid" : "band--bad");

/* ------------------------------------------------------------------ trend chart */
function Trend({ points, start, end }: { points: HistoryPoint[]; start: string; end: string }) {
  const W = 860, H = 220, L = 34, R = 10, T = 10, B = 26;
  const t0 = new Date(start).getTime(), t1 = new Date(end).getTime();
  const x = (t: number) => L + ((t - t0) / Math.max(1, t1 - t0)) * (W - L - R);
  const y = (s: number) => T + (1 - s / 100) * (H - T - B);
  const segs: string[] = [];
  let cur = "";
  points.forEach((p, i) => {
    const t = new Date(p.at).getTime();
    if (p.score == null) { if (cur) segs.push(cur); cur = ""; return; }
    const nx = i + 1 < points.length ? new Date(points[i + 1].at).getTime() : t1;
    cur += `${cur ? "L" : "M"}${x(t).toFixed(1)},${y(p.score).toFixed(1)} L${x(nx).toFixed(1)},${y(p.score).toFixed(1)} `;
  });
  if (cur) segs.push(cur);
  const days = (t1 - t0) / 86400000;
  const ticks = Array.from({ length: 6 }, (_, i) => t0 + ((t1 - t0) * i) / 5);
  return (
    <svg className="trend" viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Security rating over time">
      {[60, 70, 80, 90].map((g) => <g key={g}><line x1={L} x2={W - R} y1={y(g)} y2={y(g)} className="trend__grid" /><text x={L - 6} y={y(g) + 4} className="trend__axis" textAnchor="end">{g}</text></g>)}
      <line x1={L} x2={W - R} y1={y(0)} y2={y(0)} className="trend__base" />
      {ticks.map((t) => <text key={t} x={x(t)} y={H - 6} className="trend__axis" textAnchor="middle">{new Date(t).toLocaleDateString(undefined, days > 60 ? { month: "short" } : { day: "numeric", month: "short" })}</text>)}
      {[0, 50].map((g) => <text key={g} x={L - 6} y={y(g) + 4} className="trend__axis" textAnchor="end">{g}</text>)}
      {segs.map((d, i) => <path key={i} d={d} className="trend__line" />)}
      {points.filter((p) => p.score != null).map((p) => (
        <circle key={p.at} cx={x(new Date(p.at).getTime())} cy={y(p.score!)} r={p.reasons.length ? 4 : 2.5} className={p.reasons.length ? "trend__dot" : "trend__dot trend__dot--quiet"}>
          <title>{`${fmtDate(p.at)}: ${p.score}${p.reasons.length ? "\n" + p.reasons.map((r) => r.text).join("\n") : ""}`}</title></circle>
      ))}
    </svg>
  );
}

/* ------------------------------------------------------------------ rating page */
function WeightsModal({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["rating-config"], queryFn: () => api<{ weights: Record<string, number>; modules: { key: string; name: string }[]; defaults: Record<string, number> }>("/api/v1/rating/config") });
  const [w, setW] = useState<Record<string, number> | null>(null);
  const [err, setErr] = useState<string | null>(null);
  useEffect(() => { if (q.data) setW(q.data.weights); }, [q.data]);
  const total = w ? Object.values(w).reduce((a, b) => a + b, 0) : 0;
  async function save() {
    try { await api("/api/v1/rating/config", { method: "PUT", body: { weights: w } }); qc.invalidateQueries(); onClose(); }
    catch (e) { setErr(e instanceof ApiError ? e.message : "Save failed."); }
  }
  return (
    <Modal title="Rating weights" onClose={onClose}>
      <div className="modal__body">
        {err && <Alert tone="danger">{err}</Alert>}
        <p className="ov-muted">Applies to every organization. Weights are relative; all ratings are recalculated and the change is recorded as a reason.</p>
        {w && q.data && <table className="ov-table"><tbody>{q.data.modules.map((m) => (
          <tr key={m.key}><td>{m.name}</td><td className="num" style={{ width: 110 }}>
            <input type="number" className="input input--sm" min={0} max={100} value={w[m.key] ?? 0} aria-label={`${m.name} weight`}
              onChange={(e) => setW({ ...w, [m.key]: Number(e.target.value) })} /></td>
            <td className="ov-muted num">default {q.data.defaults[m.key]}</td></tr>))}
          <tr><td><strong>Total</strong></td><td className="num mono">{total}</td><td /></tr></tbody></table>}
      </div>
      <div className="modal__foot"><button className="btn btn--ghost" onClick={() => setW(q.data?.defaults ?? null)}>Reset to defaults</button>
        <button className="btn btn--ghost" onClick={onClose}>Cancel</button><button className="btn btn--primary" disabled={!w || total <= 0} onClick={save}>Save</button></div>
    </Modal>
  );
}

function rangeStart(days: number) { return new Date(Date.now() - days * 86400000).toISOString().slice(0, 10); }

export function RatingPage() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [range, setRange] = useState<"7" | "30" | "90" | "custom">("30");
  const [from, setFrom] = useState(rangeStart(30));
  const [to, setTo] = useState(new Date().toISOString().slice(0, 10));
  const [open, setOpen] = useState<string | null>(null);
  const [weights, setWeights] = useState(false);
  const [busy, setBusy] = useState(false);
  const [params] = useSearchParams();
  const tenant = params.get("tenant");
  const isSuper = useIsPlatformView();
  const platformOnly = isSuper && !tenant;
  const tq = tenant ? `tenant_id=${tenant}` : "";
  const r = useQuery({ queryKey: ["rating", tenant], queryFn: () => api<Snapshot>(`/api/v1/rating${tq ? `?${tq}` : ""}`), enabled: !platformOnly });
  const hq = (range === "custom" ? `start=${from}T00:00:00Z&end=${to}T23:59:59Z` : `days=${range}`) + (tq ? `&${tq}` : "");
  const h = useQuery({ queryKey: ["rating-history", hq], queryFn: () => api<{ start: string; end: string; points: HistoryPoint[] }>(`/api/v1/rating/history?${hq}`), enabled: !platformOnly });
  const allReasons = useMemo(() => (h.data?.points ?? []).slice().reverse().flatMap((p) => p.reasons.map((x) => ({ ...x, at: p.at }))), [h.data]);
  if (platformOnly) {
    return <>
      <PageHeader title="Security Rating" description="Ratings are calculated per organization; open an organization from the Overview to see its rating."
        actions={<button className="btn" onClick={() => setWeights(true)}><SlidersHorizontal size={14} aria-hidden /> Weights</button>} />
      <EmptyState title="Platform view">Use Organizations → open an organization to inspect its rating. Module weights apply to every organization.</EmptyState>
      {weights && <WeightsModal onClose={() => setWeights(false)} />}
    </>;
  }
  if (r.isLoading) return <EmblemLoader />;
  if (r.error) return <Alert tone="danger">{(r.error as Error).message}</Alert>;
  const s = r.data!;
  async function recalc() {
    setBusy(true);
    try { await api(`/api/v1/rating/recalculate${tq ? `?${tq}` : ""}`, { method: "POST" }); qc.invalidateQueries({ queryKey: ["rating"] }); qc.invalidateQueries({ queryKey: ["rating-history"] }); }
    finally { setBusy(false); }
  }
  const ORDER = ["asm", "vulnerability-intel", "api-security", "dns-tls", "brand", "ransomware", "hygiene"];
  const mods = Object.values(s.modules).sort((a, b) => ORDER.indexOf(a.key) - ORDER.indexOf(b.key));
  return (
    <>
      <PageHeader title="Security Rating" description="Measured posture from current findings and validated outcomes. Every change is explained."
        actions={<span className="row">{can("platform.settings.manage") && <button className="btn" onClick={() => setWeights(true)}><SlidersHorizontal size={14} aria-hidden /> Weights</button>}
          {tenant && <Link className="btn" to={`/findings?tenant=${tenant}&status=active`}>Open issues</Link>}
          <button className="btn" onClick={recalc} disabled={busy}><RefreshCw size={14} aria-hidden /> Recalculate</button></span>} />
      <div className="rating rating--page">
        <div className="rating__main">
          <div className="rating__line">
            <span className={s.score == null ? "rating__value is-empty" : "rating__value"}>{s.score ?? "N/A"}</span>
            {s.grade && <span className={`rating__grade grade--${s.grade}`}>{s.grade}<small>{s.grade_label}</small></span>}
          </div>
          <div className="rating__meta">
            {s.previous && <span>Previous {s.previous.score ?? "N/A"} ({relTime(s.previous.calculated_at)})</span>}<Movement m={s.movement} />
          </div>
          <dl className="kv">
            <dt>Coverage</dt><dd>{s.coverage_pct}% of the rating weight has current assessment data</dd>
            <dt>Confidence</dt><dd>{s.confidence}</dd>
            {s.cap != null && <><dt>Cap</dt><dd>Measured {s.raw_score?.toFixed(1)}, capped at {s.cap} until coverage is complete</dd></>}
            <dt>Calculated</dt><dd>{fmtDate(s.calculated_at)} · {s.trigger}</dd>
          </dl>
        </div>
        <div>
          <div className="ov-label">Grade scale</div>
          <ol className="grade-scale">{GRADE_SCALE.map(([g, range_, l]) => <li key={g} className={s.grade === g ? "is-current" : undefined}><span className="grade-scale__letter">{g}</span><span className="grade-scale__range">{range_} · {l}</span></li>)}</ol>
        </div>
        <div>
          <div className="ov-label">Risk by severity (points lost)</div>
          <table className="ov-table ov-table--compact"><tbody>{Object.entries(s.breakdown.by_severity).sort((a, b) => b[1] - a[1]).map(([k, v]) => (
            <tr key={k}><td className={`sev-text--${k}`}>{k}</td><td className="num mono">−{v.toFixed(1)}</td></tr>))}
            {Object.keys(s.breakdown.by_severity).length === 0 && <tr><td className="ov-muted">No open risk.</td></tr>}</tbody></table>
        </div>
      </div>

      <section className="ov-section">
        <header className="ov-section__head"><h2>Rating over time</h2>
          <span className="row">
            <nav className="pill-tabs rem-views">{(["7", "30", "90"] as const).map((d) => <button key={d} className={range === d ? "pill-tab is-active" : "pill-tab"} onClick={() => setRange(d)}>{d} days</button>)}
              <button className={range === "custom" ? "pill-tab is-active" : "pill-tab"} onClick={() => setRange("custom")}>Custom</button></nav>
            {range === "custom" && <><input type="date" className="input input--sm" value={from} onChange={(e) => setFrom(e.target.value)} aria-label="From" />
              <input type="date" className="input input--sm" value={to} onChange={(e) => setTo(e.target.value)} aria-label="To" /></>}
          </span></header>
        {h.data && (h.data.points.length ? <Trend points={h.data.points} start={h.data.start} end={h.data.end} /> : <p className="ov-muted">No rating calculations in this period.</p>)}
      </section>

      <div className="ov-split ov-split--even">
        <section className="ov-section"><header className="ov-section__head"><h2>Latest change</h2><span className="ov-muted">{relTime(s.calculated_at)}</span></header>
          <ReasonList reasons={s.reasons} limit={12} /></section>
        <section className="ov-section"><header className="ov-section__head"><h2>Change history</h2><span className="ov-muted">selected period</span></header>
          {allReasons.length === 0 ? <p className="ov-muted">No scored changes in this period.</p> :
            <ul className="reasons">{allReasons.slice(0, 14).map((x, i) => (
              <li key={i} className="reason"><span className="reason__impact mono">{x.impact == null ? "·" : `${x.impact > 0 ? "+" : ""}${x.impact.toFixed(1)}`}</span>
                <span>{x.text} <span className="ov-muted">· {fmtDate(x.at)}</span></span></li>))}</ul>}</section>
      </div>

      <section className="ov-section"><header className="ov-section__head"><h2>Modules</h2><span className="ov-muted">click a module for its score breakdown</span></header>
        <table className="data"><thead><tr><th>Module</th><th>Weight</th><th>Score</th><th style={{ width: "26%" }} /><th>Coverage</th><th>Assessment data</th></tr></thead>
          <tbody>{mods.map((m) => (
            <>
              <tr key={m.key} className="clickable" onClick={() => setOpen(open === m.key ? null : m.key)} aria-expanded={open === m.key}>
                <td className="cell-primary">{m.name}</td><td className="mono">{m.weight}%</td>
                <td className="mono">{m.score == null ? "N/A" : m.score.toFixed(1)}</td>
                <td>{m.score != null && <span className="meter"><span className={`meter__fill ${bandClass(m.score)}`} style={{ width: `${m.score}%` }} /></span>}</td>
                <td className="cell-secondary">{COVERAGE_LABEL[m.coverage_status] ?? m.coverage_status}{m.coverage_status === "partial" ? ` (${Math.round(m.coverage * 100)}%)` : ""}</td>
                <td className="cell-secondary">{m.note}</td>
              </tr>
              {open === m.key && (
                <tr key={`${m.key}-d`} className="row-detail"><td colSpan={6}>
                  {m.score == null ? <p className="ov-muted">Not assessed: this module receives no points and is excluded from the rating. {m.note}</p> : (
                    <>
                      {m.factors.length > 0 && <table className="ov-table ov-table--compact"><tbody>{m.factors.map((f) => <tr key={f.factor}><td>{f.factor}</td><td className="num mono">−{f.points.toFixed(1)}</td></tr>)}</tbody></table>}
                      {m.contributions.length === 0 && m.factors.length === 0 && <p className="ov-muted">No open risk in this module.</p>}
                      {m.contributions.length > 0 && <table className="ov-table ov-table--compact"><thead><tr><th>Finding</th><th>Reason</th><th className="num">Points lost</th></tr></thead><tbody>
                        {m.contributions.map((c, i) => <tr key={i}><td>{c.finding_id ? <Link className="plain-link" to={`/findings/${c.finding_id}`}>{c.title}</Link> : c.title}</td>
                          <td className="cell-secondary">{c.reason}{c.status === "accepted_risk" ? " · accepted risk (still counted)" : ""}</td><td className="num mono">−{c.points.toFixed(2)}</td></tr>)}</tbody></table>}
                      <Link className="ov-link" to={withTenant(m.key === "hygiene" ? "/remediation" : `/findings?module=${m.key}&status=active`, tenant)}>Open findings <ArrowUpRight size={13} aria-hidden /></Link>
                    </>
                  )}
                </td></tr>
              )}
            </>
          ))}</tbody></table>
        <p className="ov-muted">Method: each open finding removes points by severity, confidence and evidence (CISA KEV raises, unverified versions lower, accepted risk still counts at 75%). Only verified fixes raise the score. Modules without current assessment data are N/A and the overall score is capped while coverage is incomplete.</p>
      </section>
      {weights && <WeightsModal onClose={() => setWeights(false)} />}
    </>
  );
}

/* ------------------------------------------------------------------ improvement plan */
interface Item {
  id: string; ref: string; kind: string; module: string; module_name: string; title: string; issue: string; horizon: string; horizon_label: string;
  priority: number; status: string; owner_team: string | null; owner_team_set: boolean; est_impact: number | null; created_at: string; due_at: string;
  completed_at: string | null; overdue: boolean; progress: { total: number | null; resolved: number | null; pct: number }; finding_count: number;
  details: { business_impact?: string; steps?: string[]; validation?: string; effort?: string; team?: string; severity?: string; locations?: string[]; location_count?: number;
    active_findings?: number; accepted_findings?: number; kev?: number; simulated_score?: number | null; simulated_coverage_pct?: number; current_coverage_pct?: number };
}
interface PlanData {
  summary: { open: number; overdue: number; completed_90d: number; progress_pct: number | null; by_horizon: Record<string, number>; estimated_opportunity: number; current_score: number | null; note: string };
  critical_gaps: { module: string; name: string; kind: string; text: string }[]; items: Item[];
}
const HORIZONS: [string, string][] = [["0-7", "0–7 days · Critical actions"], ["8-30", "8–30 days · High-priority remediation"], ["31-60", "31–60 days · Security hardening"], ["61-90", "61–90 days · Hygiene and optimisation"]];
const ITEM_STATUS: Record<string, string> = { open: "Open", in_progress: "In progress", done: "Done — validated", accepted: "Risk accepted" };

function ItemDrawer({ item, onClose }: { item: Item; onClose: () => void }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [team, setTeam] = useState(item.owner_team ?? "");
  const [msg, setMsg] = useState<string | null>(null);
  async function saveTeam() {
    try { await api(`/api/v1/improvement-plan/${item.id}`, { method: "PATCH", body: { owner_team: team || null } }); setMsg("Saved."); qc.invalidateQueries({ queryKey: ["plan"] }); }
    catch (e) { setMsg(e instanceof ApiError ? e.message : "Save failed."); }
  }
  async function revalidate() {
    try { const r = await api<{ queued: number; skipped: number }>(`/api/v1/improvement-plan/${item.id}/revalidate`, { method: "POST" }); setMsg(`${r.queued} revalidation(s) queued${r.skipped ? `, ${r.skipped} skipped` : ""}. Progress updates when they complete.`); }
    catch (e) { setMsg(e instanceof ApiError ? e.message : "Request failed."); }
  }
  const d = item.details;
  return (
    <div className="drawer drawer--wide" role="dialog" aria-label={item.title}>
      <div className="drawer__head"><div><h2>{item.title}</h2><div className="cell-secondary">{item.ref} · {item.module_name} · {item.horizon_label}</div></div>
        <button className="btn btn--ghost" onClick={onClose}>Close</button></div>
      <div className="drawer__body stack">
        {msg && <Alert tone="info">{msg}</Alert>}
        <div className="finding__meta">
          <div><span className="ov-label">Status</span><span>{ITEM_STATUS[item.status]}</span></div>
          <div><span className="ov-label">Due</span><span className={item.overdue ? "sev-text--critical" : undefined}>{fmtDate(item.due_at, false)}{item.overdue ? " · overdue" : ""}</span></div>
          <div><span className="ov-label">Progress</span><span>{item.progress.total != null ? `${item.progress.resolved}/${item.progress.total} verified fixed` : `${item.progress.pct}%`}</span></div>
          <div><span className="ov-label">Estimated rating impact</span><span>{item.est_impact != null ? `+${item.est_impact.toFixed(1)} (simulation)` : item.kind === "coverage" ? `coverage ${d.current_coverage_pct}% → ${d.simulated_coverage_pct}% (simulation)` : "—"}</span></div>
        </div>
        <section><h3 className="drawer-h">Issue</h3><p>{item.issue}</p>
          {d.locations && d.locations.length > 0 && <ul className="finding__refs mono">{d.locations.map((l) => <li key={l}>{l}</li>)}{(d.location_count ?? 0) > d.locations.length && <li>…</li>}</ul>}</section>
        {d.business_impact && <section><h3 className="drawer-h">Business impact</h3><p>{d.business_impact}</p></section>}
        <section><h3 className="drawer-h">Remediation steps</h3><ol className="finding__steps">{(d.steps ?? []).map((x) => <li key={x}>{x}</li>)}</ol></section>
        <dl className="kv"><dt>Estimated effort</dt><dd>{d.effort}</dd><dt>Current risk</dt><dd>{d.severity ?? "—"}{d.kev ? ` · ${d.kev} known exploited` : ""}{d.accepted_findings ? ` · ${d.accepted_findings} accepted` : ""}</dd></dl>
        <section><h3 className="drawer-h">Validation procedure</h3><p>{d.validation}</p>
          {item.kind === "finding" && can("tenant.findings.revalidate") && item.status !== "done" && <button className="btn btn--primary" onClick={revalidate}><RefreshCw size={14} aria-hidden /> Revalidate all findings</button>}
          {item.kind === "finding" && <p><Link className="ov-link" to={`/findings?module=${item.module}&status=active`}>{item.module_name} findings ({item.finding_count} linked)</Link></p>}</section>
        <section><h3 className="drawer-h">Responsible team</h3>
          {can("tenant.findings.manage") ? <div className="row"><input className="input input--sm" value={team} onChange={(e) => setTeam(e.target.value)} maxLength={120} aria-label="Responsible team" />
            <button className="btn btn--sm" onClick={saveTeam}>Save</button>{!item.owner_team_set && <span className="ov-muted">suggested</span>}</div> : <p>{item.owner_team}</p>}</section>
      </div>
    </div>
  );
}

export function ImprovementPlanPage() {
  
  const [done, setDone] = useState(false);
  const [open, setOpen] = useState<Item | null>(null);
  const [params] = useSearchParams();
  const tenant = params.get("tenant");
  const isSuper = useIsPlatformView();
  const qs = new URLSearchParams({ ...(done && { include_done: "true" }), ...(tenant && { tenant_id: tenant }) }).toString();
  const q = useQuery({ queryKey: ["plan", done, tenant], queryFn: () => api<PlanData>(`/api/v1/improvement-plan${qs ? `?${qs}` : ""}`), enabled: !(isSuper && !tenant) });
  if (isSuper && !tenant) return <><PageHeader title="Security Improvement Plan" /><EmptyState title="Platform view">Improvement plans are per organization.</EmptyState></>;
  if (q.isLoading) return <EmblemLoader />;
  const d = q.data!;
  const s = d.summary;
  return (
    <>
      <PageHeader title="Security Improvement Plan" description="Gap analysis → recommendation → prioritisation → remediation → validation → score improvement." />
      <div className="ov-stats rem-stats">
        <div className="ov-stat"><span className="ov-stat__value">{s.progress_pct == null ? "—" : `${s.progress_pct}%`}</span><span className="ov-stat__label">Progress · 90 days ({s.completed_90d} done)</span></div>
        <div className="ov-stat"><span className="ov-stat__value">{s.open}</span><span className="ov-stat__label">Open recommendations</span></div>
        <div className="ov-stat"><span className={`ov-stat__value${s.overdue ? " rem-stat--danger" : ""}`}>{s.overdue}</span><span className="ov-stat__label">Overdue</span></div>
        <div className="ov-stat"><span className="ov-stat__value">+{s.estimated_opportunity}</span><span className="ov-stat__label">Estimated opportunity (simulation)</span></div>
      </div>
      <p className="ov-muted">{s.note}</p>
      {d.critical_gaps.length > 0 && (
        <section className="ov-section"><header className="ov-section__head"><h2>Critical security gaps</h2></header>
          <ul className="reasons">{d.critical_gaps.map((g) => <li key={g.module} className="reason"><span className="reason__impact">{g.kind === "coverage" ? "N/A" : "!"}</span><span><strong>{g.name}</strong> — {g.text}</span></li>)}</ul></section>
      )}
      <label className="row ov-muted"><input type="checkbox" checked={done} onChange={(e) => setDone(e.target.checked)} /> Show completed recommendations</label>
      {HORIZONS.map(([h, label]) => {
        const items = d.items.filter((i) => i.horizon === h);
        if (!items.length) return null;
        return (
          <section key={h} className="ov-section"><header className="ov-section__head"><h2>{label}</h2><span className="ov-muted">{items.length}</span></header>
            <table className="data"><thead><tr><th>ID</th><th>Recommendation</th><th>Module</th><th>Team</th><th>Due</th><th>Progress</th><th className="num">Est. impact</th></tr></thead>
              <tbody>{items.map((i) => (
                <tr key={i.id} className="clickable" onClick={() => setOpen(i)}>
                  <td className="mono cell-secondary nowrap">{i.ref}</td>
                  <td><span className="cell-primary">{i.title}</span><div className="cell-secondary">{ITEM_STATUS[i.status]}{i.kind === "coverage" ? " · coverage gap" : ""}</div></td>
                  <td className="cell-secondary">{i.module_name}</td><td className="cell-secondary">{i.owner_team}</td>
                  <td className={i.overdue ? "nowrap sev-text--critical" : "nowrap cell-secondary"}>{fmtDate(i.due_at, false)}</td>
                  <td style={{ width: 120 }}><span className="meter"><span className="meter__fill band--good" style={{ width: `${i.progress.pct}%` }} /></span>
                    <span className="cell-secondary">{i.progress.total != null ? `${i.progress.resolved}/${i.progress.total}` : `${i.progress.pct}%`}</span></td>
                  <td className="num mono">{i.est_impact != null && i.est_impact > 0 ? `+${i.est_impact.toFixed(1)}` : "—"}</td>
                </tr>))}</tbody></table></section>
        );
      })}
      {d.items.length === 0 && <EmptyState title="No open recommendations">Every assessed module is free of open risk and coverage gaps.</EmptyState>}
      {open && <ItemDrawer item={open} onClose={() => setOpen(null)} />}
    </>
  );
}

/** Dashboard section H. */
export interface ImprovementSummary { open: number; overdue: number; completed_90d: number; progress_pct: number | null; estimated_opportunity: number;
  top: { id: string; ref: string; title: string; horizon: string; kind: string; est_impact: number | null; overdue: boolean }[] }

export function ImprovementCard({ p, tenantId }: { p: ImprovementSummary; tenantId?: string | null }) {
  const planLink = withTenant("/improvement-plan", tenantId);
  return (
    <div className="ov-split ov-split--even">
      <div className="ov-stats">
        <div className="ov-stat"><span className="ov-stat__value">{p.progress_pct == null ? "—" : `${p.progress_pct}%`}</span><span className="ov-stat__label">Progress (90 days)</span></div>
        <Link className="ov-stat" to={planLink}><span className="ov-stat__value">{p.open}</span><span className="ov-stat__label">Open actions</span></Link>
        <Link className="ov-stat" to={planLink}><span className={`ov-stat__value${p.overdue ? " rem-stat--danger" : ""}`}>{p.overdue}</span><span className="ov-stat__label">Overdue</span></Link>
        <div className="ov-stat"><span className="ov-stat__value">+{p.estimated_opportunity}</span><span className="ov-stat__label">Estimated opportunity*</span></div>
      </div>
      <div>
        <div className="ov-label">Highest-priority actions</div>
        {p.top.length === 0 ? <p className="ov-muted">No open actions.</p> :
          <table className="ov-table"><tbody>{p.top.map((t) => (
            <tr key={t.id}><td className="mono cell-secondary nowrap">{t.ref}</td><td><Link className="plain-link" to={planLink}>{t.title}</Link>{t.overdue && <span className="sev-text--critical"> · overdue</span>}</td>
              <td className="ov-muted nowrap">{t.horizon} d</td><td className="num mono">{t.est_impact ? `+${t.est_impact.toFixed(1)}` : ""}</td></tr>))}</tbody></table>}
        <p className="ov-muted">* Simulated rating gain if the open actions are completed and validated; not guaranteed.</p>
      </div>
    </div>
  );
}
