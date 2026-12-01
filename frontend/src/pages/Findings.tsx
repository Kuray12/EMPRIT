import { useState } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ShieldCheck } from "lucide-react";
import { api, ApiError } from "../api/client";
import { useAuth } from "../auth/AuthProvider";
import { useIsPlatformView } from "../auth/acting";
import { FINDING_STATUS, FindingStatus, SEVERITIES, SEV_LABEL, Sev } from "../components/Asm";
import { EmblemLoader } from "../components/Brand";
import { VStatus } from "./Vulnerabilities";
import { Alert, EmptyState, Modal, PageHeader, fmtDate, relTime } from "../components/Ui";
import { OwnerPanel, RevalidateButton, SlaBadge, ValidationPanel } from "./Remediation";

interface FindingRow {
  id: string; ref: string; title: string; category: string; severity: string; confidence: string; risk_score: number;
  status: string; location: string; tenant_name: string | null; asset: { id: string; kind: string; value: string } | null;
  first_seen: string; last_seen: string; resolved_at: string | null; status_reason: string | null; accepted_until: string | null;
  validator: string | null; source_engine: string; rule_id: string; tenant_id: string;
  due_at: string | null; owner_user_id: string | null; owner_team: string | null; last_validated_at: string | null; sla_state: string | null;
}
interface Rule {
  description: string; why: string; attack_scenario: string; impact: string; remediation: string; quick_fix: string;
  permanent_fix: string; config_example: string | null; verification: string[]; references: string[]; validator: string;
}
interface Detail extends FindingRow {
  rule: Rule | null;
  cve_id: string | null; vuln_status: string | null; priority: number | null;
  priority_factors: Record<string, number | Record<string, unknown>> | null; details: Record<string, unknown> | null;
  evidence: { id: string; captured_at: string; kind: string; outcome: string; data: Record<string, unknown>; sha256: string; latest: boolean }[];
  history: { at: string; kind: string; from_status: string | null; to_status: string | null; note: string | null; actor: string | null }[];
}

const CATEGORY: Record<string, string> = { web: "Web", tls: "TLS", dns: "DNS", email: "Email", network: "Network" };

export function FindingsPage() {
  
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const status = params.get("status") ?? "active";
  const severity = params.get("severity") ?? "";
  const category = params.get("category") ?? "";
  const qs = new URLSearchParams({ status, limit: "100", ...(severity && { severity }), ...(category && { category }), ...(params.get("q") ? { q: params.get("q")! } : {}), ...(params.get("asset") ? { asset_id: params.get("asset")! } : {}), ...(params.get("module") ? { module: params.get("module")! } : {}), ...(params.get("tenant") ? { tenant_id: params.get("tenant")! } : {}) });
  const list = useQuery({ queryKey: ["findings", qs.toString()], queryFn: () => api<{ items: FindingRow[]; total: number }>(`/api/v1/findings?${qs}`) });
  const tenantQ = params.get("tenant") ? `?tenant_id=${params.get("tenant")}` : "";
  const summary = useQuery({ queryKey: ["findings-summary", tenantQ], queryFn: () => api<{ open_by_severity: Record<string, number> }>(`/api/v1/findings/summary${tenantQ}`) });
  const MODULE_LABEL: Record<string, string> = { asm: "Attack Surface", "vulnerability-intel": "Vulnerability Intelligence", "api-security": "API Security",
    "dns-tls": "DNS / TLS / Email", brand: "Brand & Phishing", ransomware: "Ransomware" };
  const firstTenant = list.data?.items[0]?.tenant_name;
  const set = (k: string, v: string) => { const n = new URLSearchParams(params); if (v) n.set(k, v); else n.delete(k); setParams(n); };
  const isSuper = useIsPlatformView();

  return (
    <>
      <PageHeader title="Security Findings" description="Normalised, de-duplicated findings from every engine. A finding is resolved only when a re-check proves the issue is gone." />
      <div className="sev-strip" role="group" aria-label="Filter by severity">
        {SEVERITIES.map((s) => (
          <button key={s} className={severity === s ? "sev-strip__item is-active" : "sev-strip__item"} onClick={() => set("severity", severity === s ? "" : s)}>
            <span className="sev-strip__value">{summary.data?.open_by_severity[s] ?? 0}</span>
            <Sev s={s} />
          </button>
        ))}
      </div>
      <div className="table-toolbar table-toolbar--flat">
        <select className="input input--sm" value={status} onChange={(e) => set("status", e.target.value)} aria-label="Status">
          <option value="active">Unresolved</option>
          {Object.entries(FINDING_STATUS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
        <select className="input input--sm" value={category} onChange={(e) => set("category", e.target.value)} aria-label="Category">
          <option value="">All categories</option>{Object.entries(CATEGORY).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
        </select>
        <form onSubmit={(e) => { e.preventDefault(); set("q", (e.currentTarget.elements.namedItem("q") as HTMLInputElement).value); }}>
          <input name="q" className="input input--sm" placeholder="Search title or location" defaultValue={params.get("q") ?? ""} aria-label="Search" />
        </form>
        {params.get("tenant") && <button className="pill-tab is-active" onClick={() => set("tenant", "")} title="Clear organization filter">{firstTenant ?? "Organization"} ×</button>}
        {params.get("module") && <button className="pill-tab is-active" onClick={() => set("module", "")} title="Clear module filter">{MODULE_LABEL[params.get("module")!] ?? params.get("module")} ×</button>}
        <span className="ov-muted" style={{ marginLeft: "auto" }}>{list.data?.total ?? 0} finding(s)</span>
      </div>
      {list.isLoading ? <EmblemLoader /> : list.data!.items.length === 0 ? (
        <EmptyState icon={<ShieldCheck size={22} />} title="No findings match">Findings appear after a scan audits a verified target.</EmptyState>
      ) : (
        <table className="data">
          <thead><tr><th>ID</th><th>Finding</th><th>Severity</th><th>Asset</th>{isSuper && <th>Organization</th>}<th>Source</th><th>First detected</th><th>Due</th><th>Status</th><th>Validation</th></tr></thead>
          <tbody>
            {list.data!.items.map((f) => (
              <tr key={f.id} className="clickable" onClick={() => navigate(`/findings/${f.id}`)}>
                <td className="mono cell-secondary nowrap">{f.ref}</td>
                <td><Link to={`/findings/${f.id}`} className="cell-primary plain-link" onClick={(e) => e.stopPropagation()}>{f.title}</Link><div className="cell-secondary mono ov-ellipsis" style={{ maxWidth: 420 }}>{f.location}</div></td>
                <td><Sev s={f.severity} /></td>
                <td className="mono cell-secondary ov-ellipsis">{f.asset?.value ?? "—"}</td>
                {isSuper && <td className="cell-secondary">{f.tenant_name}</td>}
                <td className="cell-secondary">{CATEGORY[f.category] ?? f.category}</td>
                <td className="cell-secondary nowrap">{relTime(f.first_seen)}</td>
                <td className="nowrap cell-secondary">{f.due_at ? <SlaBadge s={f.sla_state} due={f.due_at} /> : "—"}</td>
                <td><FindingStatus s={f.status} /></td>
                <td className="cell-secondary nowrap">{f.status === "resolved" ? "Verified fixed" : f.status === "reopened" ? "Regression" : f.status === "pending_validation" ? "Validating…" : f.last_validated_at ? `Checked ${relTime(f.last_validated_at)}` : "Not yet validated"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}

function TriageModal({ f, onClose }: { f: Detail; onClose: () => void }) {
  const qc = useQueryClient();
  const { can } = useAuth();
  const [status, setStatus] = useState(f.status === "in_progress" ? "open" : "in_progress");
  const [reason, setReason] = useState("");
  const [until, setUntil] = useState("");
  const [error, setError] = useState<string | null>(null);
  const admin = can("tenant.findings.manage");
  async function save() {
    setError(null);
    try {
      await api(`/api/v1/findings/${f.id}/status`, { method: "POST", body: { status, reason: reason || null, accepted_until: until ? new Date(until).toISOString() : null } });
      await qc.invalidateQueries({ queryKey: ["finding", f.id] });
      qc.invalidateQueries({ queryKey: ["findings"] });
      onClose();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Update failed.");
    }
  }
  return (
    <Modal title="Update status" onClose={onClose}>
      <div className="modal__body">
        {error && <Alert tone="danger">{error}</Alert>}
        <fieldset className="choice">
          {[["open", "Open"], ["in_progress", "In progress — remediation under way"], ...(admin ? [["accepted_risk", "Accept risk (time-limited)"], ["false_positive", "False positive"]] : [])].map(([k, l]) => (
            <label key={k} className="choice__item"><input type="radio" name="st" checked={status === k} onChange={() => setStatus(k)} /> <span>{l}</span></label>
          ))}
        </fieldset>
        {(status === "accepted_risk" || status === "false_positive") && (
          <div className="field"><label htmlFor="why">Justification</label><textarea id="why" className="input textarea" rows={3} value={reason} onChange={(e) => setReason(e.target.value)} /></div>
        )}
        {status === "accepted_risk" && (
          <div className="field"><label htmlFor="until">Review by</label><input id="until" type="date" className="input" value={until} onChange={(e) => setUntil(e.target.value)} /></div>
        )}
        <p className="ov-muted">Resolved is not a manual status: it is set when a re-check proves the issue is gone.</p>
      </div>
      <div className="modal__foot"><button className="btn btn--ghost" onClick={onClose}>Cancel</button><button className="btn btn--primary" onClick={save}>Save</button></div>
    </Modal>
  );
}

export function FindingDetailPage() {
  const { id } = useParams();
  const { can } = useAuth();
  const qc = useQueryClient();
  const [triage, setTriage] = useState(false);
  const [note, setNote] = useState("");
  const q = useQuery({ queryKey: ["finding", id], queryFn: () => api<Detail>(`/api/v1/findings/${id}`) });
  if (q.isLoading) return <EmblemLoader />;
  if (q.error) return <Alert tone="danger">{(q.error as Error).message}</Alert>;
  const f = q.data!;
  const r = f.rule;
  const latest = f.evidence.find((e) => e.latest) ?? f.evidence[0];

  async function addNote() {
    await api(`/api/v1/findings/${f.id}/notes`, { method: "POST", body: { note } });
    setNote("");
    qc.invalidateQueries({ queryKey: ["finding", id] });
  }

  return (
    <div className="finding">
      <PageHeader title={f.title} description={`${f.ref} · ${f.location}`}
        actions={<span className="row">
          {can("tenant.findings.note") && f.status !== "resolved" && <button className="btn" onClick={() => setTriage(true)}>Update status</button>}
          <RevalidateButton findingId={f.id} status={f.status} validator={f.validator} />
        </span>} />
      <div className="finding__meta">
        <div><span className="ov-label">Severity</span><Sev s={f.severity} /></div>
        <div><span className="ov-label">Status</span><FindingStatus s={f.status} /></div>
        <div><span className="ov-label">Risk score</span><span className="mono">{f.risk_score}</span></div>
        <div><span className="ov-label">Confidence</span><span>{f.confidence}</span></div>
        <div><span className="ov-label">Asset</span>{f.asset ? <Link to={`/assets?focus=${f.asset.id}`} className="mono">{f.asset.value}</Link> : "—"}</div>
        <div><span className="ov-label">First / last detected</span><span>{fmtDate(f.first_seen)} · {relTime(f.last_seen)}</span></div>
      </div>
      <div className="finding__grid finding__grid--ops">
        <ValidationPanel findingId={f.id} findingStatus={f.status} />
        <OwnerPanel f={f} />
      </div>
      {f.cve_id && (
        <section className="ov-section">
          <header className="ov-section__head"><h2>Vulnerability assessment</h2><VStatus s={f.vuln_status} /></header>
          <div className="ov-split ov-split--even">
            <dl className="kv">
              <dt>CVE</dt><dd className="mono">{f.cve_id}</dd>
              <dt>Software</dt><dd>{String(f.details?.product ?? "—")} <span className="mono">{String(f.details?.version ?? "(version not exposed)")}</span></dd>
              <dt>Affected range</dt><dd className="mono">{String(f.details?.affected_range ?? "—")}</dd>
              <dt>Identified by</dt><dd className="mono">{String(f.details?.identified_by ?? "—")}{f.details?.fingerprint ? ` · ${String(f.details.fingerprint)}` : ""}</dd>
              {f.details?.backport_hint ? <><dt>Note</dt><dd>Distribution build — fixes may be back-ported without changing the version.</dd></> : null}
            </dl>
            {f.priority_factors && (
              <div>
                <div className="ov-label">Priority {f.priority} / 100</div>
                <table className="ov-table ov-table--compact"><tbody>
                  {[["cvss", "CVSS severity"], ["epss", "Exploit probability (EPSS)"], ["kev", "Known exploited (CISA KEV)"], ["public_exploit", "Public exploit reference"],
                    ["internet_exposure", "Internet exposure"], ["asset_criticality", "Asset criticality"], ["evidence_strength", "Evidence strength"]].map(([k, l]) => (
                    <tr key={k}><td>{l}</td><td className="num mono">{Number(f.priority_factors![k] ?? 0) > 0 ? "+" : ""}{String(f.priority_factors![k] ?? 0)}</td></tr>
                  ))}
                </tbody></table>
              </div>
            )}
          </div>
        </section>
      )}
      {f.status_reason && <Alert tone={f.status === "resolved" ? "success" : "info"}>{f.status_reason}{f.accepted_until ? ` Review by ${fmtDate(f.accepted_until, false)}.` : ""}</Alert>}

      {r && (
        <div className="finding__grid">
          <div>
            <section className="ov-section"><header className="ov-section__head"><h2>What was detected</h2></header><p>{r.description}</p></section>
            <section className="ov-section"><header className="ov-section__head"><h2>Why it matters</h2></header><p>{r.why}</p>
              <p className="finding__sub"><strong>Potential attack scenario.</strong> {r.attack_scenario}</p>
              <p className="finding__sub"><strong>Potential impact.</strong> {r.impact}</p></section>
            <section className="ov-section"><header className="ov-section__head"><h2>Remediation</h2></header>
              <p>{r.remediation}</p>
              <dl className="kv finding__fix"><dt>Quick fix</dt><dd>{r.quick_fix}</dd><dt>Permanent fix</dt><dd>{r.permanent_fix}</dd></dl>
              {r.config_example && <pre className="code">{r.config_example}</pre>}
            </section>
            <section className="ov-section"><header className="ov-section__head"><h2>How to verify the fix</h2></header>
              <ol className="finding__steps">{r.verification.map((v) => <li key={v}>{v}</li>)}</ol>
              <p className="ov-muted">After remediation, use Resolve & Revalidate (validator <code>{r.validator}</code>) or wait for the next scan. The finding is resolved only with fresh passing evidence; an inconclusive check never resolves it.</p>
            </section>
            <section className="ov-section"><header className="ov-section__head"><h2>References</h2></header>
              <ul className="finding__refs">{r.references.map((u) => <li key={u}><a href={u} target="_blank" rel="noreferrer noopener">{u}</a></li>)}</ul></section>
          </div>
          <aside>
            <section className="ov-section"><header className="ov-section__head"><h2>Technical evidence</h2>{latest && <span className="ov-muted">{fmtDate(latest.captured_at)}</span>}</header>
              {latest ? <>
                <pre className="code code--evidence">{JSON.stringify(latest.data, null, 2)}</pre>
                <p className="ov-muted mono" title="SHA-256 of the evidence record">sha256 {latest.sha256.slice(0, 24)}…</p>
                <p className="ov-muted">Detection: {f.source_engine} · rule <code>{f.rule_id}</code></p>
              </> : <p className="ov-muted">No evidence stored.</p>}
            </section>
            <section className="ov-section"><header className="ov-section__head"><h2>History</h2></header>
              <ol className="timeline-list">
                {f.history.map((h, i) => (
                  <li key={i}><span className="ov-muted nowrap">{fmtDate(h.at)}</span>
                    <span>{h.kind === "note" ? <><strong>{h.actor}</strong>: {h.note}</> : <>{h.kind.replace(/_/g, " ")}{h.to_status ? ` → ${FINDING_STATUS[h.to_status] ?? h.to_status}` : ""}{h.actor ? ` · ${h.actor}` : ""}{h.note && h.kind !== "note" ? ` — ${h.note}` : ""}</>}</span></li>
                ))}
              </ol>
              {can("tenant.findings.note") && (
                <div className="note-box">
                  <textarea className="input textarea" rows={2} value={note} onChange={(e) => setNote(e.target.value)} placeholder="Add an investigation note" aria-label="Note" />
                  <button className="btn" disabled={!note.trim()} onClick={addNote}>Add note</button>
                </div>
              )}
            </section>
          </aside>
        </div>
      )}
      {triage && <TriageModal f={f} onClose={() => setTriage(false)} />}
    </div>
  );
}

export { SEV_LABEL };
