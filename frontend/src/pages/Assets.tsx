import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Boxes } from "lucide-react";
import { api } from "../api/client";
import { useAuth } from "../auth/AuthProvider";
import { useIsPlatformView } from "../auth/acting";
import { FindingStatus, KindLabel, Sev } from "../components/Asm";
import { EmblemLoader } from "../components/Brand";
import { Alert, EmptyState, PageHeader, fmtDate, relTime } from "../components/Ui";

interface AssetRow {
  id: string; kind: string; value: string; attribution: string; confidence: number; status: string; tenant_name: string | null;
  first_seen: string; last_seen: string; attributes: Record<string, unknown>; open_findings: number | null; parent_id: string | null;
  risk_score: number | null;
}
interface AssetDetail extends AssetRow {
  criticality: string;
  parent: AssetRow | null; children: AssetRow[];
  history: { at: string; change: string; field: string | null; before: unknown; after: unknown }[];
  findings: { id: string; number: number; title: string; severity: string; status: string; location: string }[];
}

const KINDS = [["", "All"], ["domain", "Domains"], ["subdomain", "Subdomains"], ["ip", "IP addresses"], ["service", "Services"], ["web", "Web endpoints"], ["api", "APIs"]];

function summaryOf(a: AssetRow): string {
  const x = a.attributes as Record<string, any>;
  if (a.kind === "web") return [x.status, x.title, (x.tech as string[] | undefined)?.slice(0, 3).join(", ")].filter(Boolean).join(" · ");
  if (a.kind === "service") return x.service_guess ?? "";
  if (a.kind === "ip") return x.resolved_from ? `from ${x.resolved_from}` : "";
  if (a.kind === "domain" || a.kind === "subdomain") return [...((x.a as string[]) ?? []), ...((x.aaaa as string[]) ?? [])].slice(0, 3).join(", ") || (x.resolves === false ? "does not resolve" : "");
  return "";
}

function AssetDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const q = useQuery({ queryKey: ["asset", id], queryFn: () => api<AssetDetail>(`/api/v1/assets/${id}`) });
  const qc = useQueryClient();
  const { can } = useAuth();
  const a = q.data;
  async function setCrit(v: string) {
    await api(`/api/v1/assets/${id}/criticality`, { method: "PATCH", body: { criticality: v } });
    qc.invalidateQueries({ queryKey: ["asset", id] });
    qc.invalidateQueries({ queryKey: ["vulns"] });
  }
  return (
    <div className="drawer" role="dialog" aria-label="Asset">
      <div className="drawer__head">
        <div><h2 className="mono">{a?.value ?? "…"}</h2>{a && <div className="cell-secondary"><KindLabel k={a.kind} /> · {a.attribution} ({a.confidence}%)</div>}</div>
        <button className="btn btn--ghost" onClick={onClose}>Close</button>
      </div>
      <div className="drawer__body stack">
        {!a ? <EmblemLoader /> : <>
          <dl className="kv">
            <dt>Status</dt><dd>{a.status === "active" ? "Active" : "No longer observed"}</dd>
            <dt>Business criticality</dt><dd>{can("tenant.scope.manage") ? (
              <select className="input input--sm" value={a.criticality} onChange={(e) => setCrit(e.target.value)} aria-label="Criticality">
                <option value="low">Low</option><option value="medium">Medium</option><option value="high">High</option><option value="critical">Critical</option>
              </select>) : a.criticality}</dd>
            <dt>First seen</dt><dd>{fmtDate(a.first_seen)}</dd>
            <dt>Last seen</dt><dd>{fmtDate(a.last_seen)}</dd>
            {a.parent && <><dt>Parent</dt><dd className="mono">{a.parent.value}</dd></>}
          </dl>
          <p className="ov-muted">{a.attribution === "confirmed" ? "Confirmed: inside a verified scope target." : "Inferred: related to a verified target (e.g. resolved address) but not itself verified as owned."}</p>
          {a.findings.length > 0 && <section><h3 className="drawer-h">Findings</h3>
            <table className="ov-table"><tbody>{a.findings.map((f) => (
              <tr key={f.id}><td><Sev s={f.severity} /></td><td><Link to={`/findings/${f.id}`}>{f.title}</Link></td><td className="num"><FindingStatus s={f.status} /></td></tr>
            ))}</tbody></table></section>}
          {a.children.length > 0 && <section><h3 className="drawer-h">Related assets</h3>
            <table className="ov-table"><tbody>{a.children.map((c) => <tr key={c.id}><td><KindLabel k={c.kind} /></td><td className="mono">{c.value}</td><td className="ov-muted">{summaryOf(c)}</td></tr>)}</tbody></table></section>}
          <section><h3 className="drawer-h">Attributes</h3><pre className="code code--evidence">{JSON.stringify(a.attributes, null, 2)}</pre></section>
          <section><h3 className="drawer-h">History</h3>
            <table className="ov-table"><tbody>{a.history.map((h, i) => (
              <tr key={i}><td className="ov-muted nowrap">{fmtDate(h.at)}</td><td>{h.change}{h.field ? ` · ${h.field}` : ""}</td>
                <td className="ov-muted mono ov-ellipsis">{h.field ? `${JSON.stringify(h.before)} → ${JSON.stringify(h.after)}` : ""}</td></tr>
            ))}</tbody></table></section>
        </>}
      </div>
    </div>
  );
}

export function AssetsPage() {
  
  const [params, setParams] = useSearchParams();
  const kind = params.get("kind") ?? "";
  const status = params.get("status") ?? "active";
  const sort = params.get("sort") ?? "risk";
  const [focus, setFocus] = useState<string | null>(params.get("focus"));
  useEffect(() => setFocus(params.get("focus")), [params]);
  const qs = new URLSearchParams({ status, sort, limit: "500", ...(kind && { kind }), ...(params.get("q") ? { q: params.get("q")! } : {}) });
  const q = useQuery({ queryKey: ["assets", qs.toString()], queryFn: () => api<{ items: AssetRow[]; total: number; by_kind: Record<string, number> }>(`/api/v1/assets?${qs}`) });
  const set = (k: string, v: string) => { const n = new URLSearchParams(params); if (v) n.set(k, v); else n.delete(k); n.delete("focus"); setParams(n); };
  const isSuper = useIsPlatformView();

  return (
    <>
      <PageHeader title="Asset Inventory" description="Everything discovered inside verified scope, with attribution and history." />
      <nav className="pill-tabs" aria-label="Asset type">
        {KINDS.map(([k, l]) => (
          <button key={k} className={kind === k ? "pill-tab is-active" : "pill-tab"} onClick={() => set("kind", k)}>
            {l}{k && q.data ? <span className="pill-tab__n">{q.data.by_kind[k] ?? 0}</span> : null}
          </button>
        ))}
      </nav>
      <div className="table-toolbar table-toolbar--flat">
        <form onSubmit={(e) => { e.preventDefault(); set("q", (e.currentTarget.elements.namedItem("q") as HTMLInputElement).value); }}>
          <input name="q" className="input input--sm" placeholder="Search assets" defaultValue={params.get("q") ?? ""} aria-label="Search assets" />
        </form>
        <select className="input input--sm" value={status} onChange={(e) => set("status", e.target.value)} aria-label="Status">
          <option value="active">Active</option><option value="removed">No longer observed</option><option value="all">All</option>
        </select>
        <select className="input input--sm" value={sort} onChange={(e) => set("sort", e.target.value)} aria-label="Sort">
          <option value="risk">Highest risk first</option><option value="kind">By type</option><option value="last_seen">Recently seen</option>
        </select>
        <span className="ov-muted" style={{ marginLeft: "auto" }}>{q.data?.total ?? 0} asset(s)</span>
      </div>
      {q.isLoading ? <EmblemLoader /> : q.error ? <Alert tone="danger">{(q.error as Error).message}</Alert> : q.data!.items.length === 0 ? (
        <EmptyState icon={<Boxes size={22} />} title="No assets yet">Assets are discovered by scans of verified scope targets.</EmptyState>
      ) : (
        <table className="data">
          <thead><tr><th>Asset</th><th>Type</th><th>Details</th>{isSuper && <th>Organization</th>}<th>Attribution</th><th>Risk</th><th>Open findings</th><th>Last seen</th></tr></thead>
          <tbody>
            {q.data!.items.map((a) => (
              <tr key={a.id} className="clickable" onClick={() => setFocus(a.id)}>
                <td className="mono cell-primary">{a.value}</td>
                <td><KindLabel k={a.kind} /></td>
                <td className="cell-secondary ov-ellipsis" style={{ maxWidth: 360 }}>{summaryOf(a)}</td>
                {isSuper && <td className="cell-secondary">{a.tenant_name}</td>}
                <td className="cell-secondary">{a.attribution}</td>
                <td className="mono">{a.risk_score ? <span className={`risk-text--${a.risk_score >= 60 ? "severe" : a.risk_score >= 30 ? "elevated" : "low"}`}>{a.risk_score}</span> : <span className="subtle">0</span>}</td>
                <td>{a.open_findings ? <Link to={`/findings?asset=${a.id}`} onClick={(e) => e.stopPropagation()}>{a.open_findings}</Link> : <span className="subtle">0</span>}</td>
                <td className="cell-secondary nowrap">{relTime(a.last_seen)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {focus && <AssetDrawer id={focus} onClose={() => { setFocus(null); set("focus", ""); }} />}
    </>
  );
}

const CHANGE_LABEL: Record<string, string> = { new: "New", removed: "No longer observed", changed: "Changed", reappeared: "Reappeared" };

export function ChangesPage({ embedded = false }: { embedded?: boolean }) {
  const [days, setDays] = useState(30);
  const [change, setChange] = useState("");
  const q = useQuery({ queryKey: ["changes", days, change], queryFn: () => api<{ items: { id: number; at: string; change: string; field: string | null; before: unknown; after: unknown; asset: { id: string; kind: string; value: string } }[]; summary: Record<string, number> }>(`/api/v1/assets/changes?days=${days}${change ? `&change=${change}` : ""}`) });
  return (
    <>
      {embedded ? <header className="ov-section__head" style={{ borderTop: "1px solid var(--border)", paddingTop: 20 }}><h2>Changes</h2><span className="ov-muted">new and disappearing assets, services, certificates and DNS answers</span></header>
        : <PageHeader title="Attack Surface Changes" description="What changed between scans: new and disappearing assets, services, certificates and DNS answers." />}
      <div className="ov-stats" style={{ marginBottom: 24 }}>
        {Object.entries(CHANGE_LABEL).map(([k, l]) => (
          <button key={k} className={change === k ? "ov-stat ov-stat--btn is-active" : "ov-stat ov-stat--btn"} onClick={() => setChange(change === k ? "" : k)}>
            <span className="ov-stat__value">{q.data?.summary[k] ?? 0}</span><span className="ov-stat__label">{l}</span>
          </button>
        ))}
      </div>
      <div className="table-toolbar table-toolbar--flat">
        <select className="input input--sm" value={days} onChange={(e) => setDays(Number(e.target.value))} aria-label="Period">
          <option value={7}>Last 7 days</option><option value={30}>Last 30 days</option><option value={90}>Last 90 days</option>
        </select>
      </div>
      {q.isLoading ? <EmblemLoader /> : q.data!.items.length === 0 ? <EmptyState title="No changes in this period" /> : (
        <table className="data">
          <thead><tr><th>When</th><th>Change</th><th>Asset</th><th>Type</th><th>Detail</th></tr></thead>
          <tbody>{q.data!.items.map((c) => (
            <tr key={c.id}>
              <td className="cell-secondary nowrap">{fmtDate(c.at)}</td>
              <td><span className={`chg chg--${c.change}`}>{CHANGE_LABEL[c.change]}</span></td>
              <td className="mono"><Link to={`/assets?focus=${c.asset.id}`}>{c.asset.value}</Link></td>
              <td><KindLabel k={c.asset.kind} /></td>
              <td className="cell-secondary mono ov-ellipsis" style={{ maxWidth: 420 }}>{c.field ? `${c.field}: ${JSON.stringify(c.before)} → ${JSON.stringify(c.after)}` : ""}</td>
            </tr>
          ))}</tbody>
        </table>
      )}
    </>
  );
}

interface DnsTls {
  domains: { asset_id: string; domain: string; spf: string[] | null; dmarc: string | null; caa: string[] | null; dnssec: boolean | null; mx: string[] | null; assessed: boolean;
    registration: { registrar: string | null; created: string | null; expires: string | null } | null;
    ct: { certificates_seen: number; recent: { id: number; issuer: string; not_before: string; names: string[] }[] } | null }[];
  certificates: { asset_id: string; endpoint: string; subject_cn: string | null; issuer_cn: string | null; not_after: string | null; days_left: number | null; protocol: string | null; self_signed: boolean | null; legacy_protocols: Record<string, boolean | null> | null }[];
}

function Mark({ ok, label }: { ok: boolean | null; label?: string }) {
  if (ok === null) return <span className="subtle">—</span>;
  return <span className={ok ? "mark mark--ok" : "mark mark--bad"}>{label ?? (ok ? "Yes" : "No")}</span>;
}

export function DnsTlsPage() {
  const q = useQuery({ queryKey: ["dns-tls"], queryFn: () => api<DnsTls>("/api/v1/assets/dns-tls") });
  if (q.isLoading) return <EmblemLoader />;
  const d = q.data!;
  return (
    <>
      <PageHeader title="DNS & TLS Intelligence" description="Email authentication, DNS hygiene and certificate posture for assessed domains and endpoints." />
      <section className="ov-section">
        <header className="ov-section__head"><h2>Domains</h2></header>
        {d.domains.length === 0 ? <p className="ov-muted">No domains assessed yet. Run a Full Security Audit or DNS and TLS Audit.</p> : (
          <table className="data">
            <thead><tr><th>Domain</th><th>SPF</th><th>DMARC</th><th>CAA</th><th>DNSSEC</th><th>MX</th></tr></thead>
            <tbody>{d.domains.map((x) => {
              const spf = x.spf?.[0] ?? null;
              const p = x.dmarc?.match(/p\s*=\s*(\w+)/i)?.[1]?.toLowerCase() ?? null;
              return (
                <tr key={x.asset_id}>
                  <td className="mono cell-primary">{x.domain}</td>
                  <td>{!x.assessed ? <span className="subtle">not assessed</span> : spf ? <span className="mono cell-secondary ov-ellipsis" title={spf}>{spf.match(/[+?~-]?all/)?.[0] ?? "present"}</span> : <Mark ok={false} label="Missing" />}</td>
                  <td>{!x.assessed ? "" : x.dmarc ? <Mark ok={p === "reject" || p === "quarantine"} label={`p=${p}`} /> : <Mark ok={false} label="Missing" />}</td>
                  <td>{x.assessed && <Mark ok={!!x.caa?.length} label={x.caa?.length ? `${x.caa.length} record(s)` : "Missing"} />}</td>
                  <td>{x.assessed && <Mark ok={x.dnssec} label={x.dnssec ? "Signed" : "Unsigned"} />}</td>
                  <td className="mono cell-secondary ov-ellipsis">{x.mx?.join(", ")}</td>
                </tr>
              );
            })}</tbody>
          </table>
        )}
      </section>
      {d.domains.some((x) => x.registration || x.ct) && (
        <section className="ov-section">
          <header className="ov-section__head"><h2>Registration & Certificate Transparency</h2></header>
          <table className="data">
            <thead><tr><th>Domain</th><th>Registrar</th><th>Registered</th><th>Expires</th><th>CT certificates (unexpired)</th><th>Latest issued</th></tr></thead>
            <tbody>{d.domains.map((x) => {
              const days = x.registration?.expires ? Math.floor((new Date(x.registration.expires).getTime() - Date.now()) / 86400000) : null;
              const latest = x.ct?.recent?.[0];
              return (
                <tr key={x.asset_id}>
                  <td className="mono cell-primary">{x.domain}</td>
                  <td className="cell-secondary">{x.registration?.registrar ?? "—"}</td>
                  <td className="cell-secondary nowrap">{x.registration?.created ? fmtDate(x.registration.created, false) : "—"}</td>
                  <td className="nowrap">{days === null ? <span className="subtle">—</span> : <Mark ok={days > 30} label={`${fmtDate(x.registration!.expires, false)} (${days} d)`} />}</td>
                  <td className="cell-secondary">{x.ct ? x.ct.certificates_seen : "—"}</td>
                  <td className="cell-secondary">{latest ? <>{fmtDate(latest.not_before, false)} <span className="subtle">· {latest.issuer?.match(/O=([^,]+)/)?.[1] ?? ""}</span></> : "—"}</td>
                </tr>
              );
            })}</tbody>
          </table>
        </section>
      )}
      <section className="ov-section">
        <header className="ov-section__head"><h2>Certificates</h2></header>
        {d.certificates.length === 0 ? <p className="ov-muted">No TLS endpoints assessed yet.</p> : (
          <table className="data">
            <thead><tr><th>Endpoint</th><th>Subject</th><th>Issuer</th><th>Expires</th><th>Protocol</th><th>Legacy TLS</th></tr></thead>
            <tbody>{d.certificates.map((c) => {
              const legacy = c.legacy_protocols ? Object.entries(c.legacy_protocols).filter(([, v]) => v).map(([k]) => k) : [];
              return (
                <tr key={c.asset_id}>
                  <td className="mono cell-primary">{c.endpoint}</td>
                  <td className="mono cell-secondary">{c.subject_cn ?? "—"}</td>
                  <td className="cell-secondary">{c.self_signed ? <Mark ok={false} label="Self-signed" /> : c.issuer_cn}</td>
                  <td className="nowrap">{c.days_left === null ? "—" : <Mark ok={c.days_left > 30} label={c.days_left < 0 ? `Expired ${-c.days_left}d ago` : `${c.days_left} days`} />}</td>
                  <td className="mono cell-secondary">{c.protocol}</td>
                  <td>{c.legacy_protocols ? <Mark ok={legacy.length === 0} label={legacy.length ? legacy.join(", ") : "Disabled"} /> : <span className="subtle">—</span>}</td>
                </tr>
              );
            })}</tbody>
          </table>
        )}
      </section>
    </>
  );
}
