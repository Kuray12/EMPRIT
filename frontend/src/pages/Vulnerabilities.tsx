import { useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { RefreshCcw } from "lucide-react";
import { api, ApiError } from "../api/client";
import { useAuth } from "../auth/AuthProvider";
import { Sev } from "../components/Asm";
import { EmblemLoader } from "../components/Brand";
import { Alert, EmptyState, PageHeader, fmtDate, relTime } from "../components/Ui";

export const VSTATUS: Record<string, string> = {
  confirmed_vulnerable: "Confirmed vulnerable", potentially_affected: "Potentially affected",
  needs_verification: "Needs verification", not_affected: "Not affected", fixed_verified: "Fixed — verified",
};
export function VStatus({ s }: { s: string | null }) {
  return s ? <span className={`vstatus vstatus--${s}`}>{VSTATUS[s] ?? s}</span> : <span className="subtle">—</span>;
}

interface Feed { name: string; status: string; last_success: string | null; detail: string | null; records_total: number | null }
interface VulnRow {
  finding_id: string; ref: string; cve_id: string; title: string; severity: string; vuln_status: string; status: string; priority: number | null;
  asset: { id: string; value: string; kind: string; criticality: string } | null; product: string | null; version: string | null;
  affected_range: string | null; kev: boolean; epss: number | null; epss_percentile: number | null; cvss: number | null; tenant_name: string | null;
}
interface CveRow { id: string; published: string | null; description: string | null; cvss_score: number | null; cvss_severity: string | null; kev: boolean; epss: number | null; epss_percentile: number | null }
interface CveDetail extends CveRow {
  vuln_status: string | null;
  cvss_vector: string | null; cvss_version: string | null; cwe: string[]; references: { url: string; tags: string[] }[];
  kev_detail: { name: string; required_action: string; due_date: string | null; notes: string | null } | null; ransomware_use: string | null;
  affected: { vendor: string; product: string; range: string }[]; advisories: { id: string; package: string; ecosystem: string; patched: string; url: string }[];
  exploit_references: string[]; your_assets: { finding_id: string; asset: string; vuln_status: string; status: string; priority: number | null }[];
}

const FEED_LABEL: Record<string, string> = { nvd: "NVD", cisa_kev: "CISA KEV", epss: "FIRST EPSS", ghsa: "GitHub Advisories",
  ransomware_live: "ransomware.live", mitre_attack: "MITRE ATT&CK", openphish: "OpenPhish", news: "News feeds" };
const pct = (x: number | null) => (x === null ? "—" : `${Math.round(x * 100)}%`);

function Feeds() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["intel-feeds"], queryFn: () => api<{ items: Feed[] }>("/api/v1/intel/feeds"), refetchInterval: 30000 });
  const [msg, setMsg] = useState<string | null>(null);
  if (!q.data) return null;
  return (
    <div className="feeds">
      {q.data.items.map((f) => (
        <span key={f.name} className={`feed feed--${f.status}`} title={f.detail ?? undefined}>
          <span className="feed__name">{FEED_LABEL[f.name] ?? f.name}</span>
          <span className="feed__meta">{f.status === "ok" ? `${(f.records_total ?? 0).toLocaleString()} · ${relTime(f.last_success)}` : f.status === "disabled" ? "not configured" : f.status === "never" ? "not synced yet" : f.status}</span>
        </span>
      ))}
      {can("platform.intel.manage") && (
        <button className="btn btn--ghost" onClick={async () => {
          try { await api("/api/v1/intel/sync", { method: "POST" }); setMsg("Sync requested; the worker starts within a minute."); qc.invalidateQueries({ queryKey: ["intel-feeds"] }); }
          catch (e) { setMsg(e instanceof ApiError ? e.message : "Request failed."); }
        }}><RefreshCcw size={14} /> Sync now</button>
      )}
      {msg && <span className="ov-muted">{msg}</span>}
    </div>
  );
}

function Exposure() {
  const [params, setParams] = useSearchParams();
  const status = params.get("vstatus") ?? "";
  const kevOnly = params.get("kev") === "1";
  const qs = new URLSearchParams({ limit: "300", ...(status && { vuln_status: status }), ...(kevOnly && { kev: "true" }) });
  const q = useQuery({ queryKey: ["vulns", qs.toString()], queryFn: () => api<{ summary: { by_status: Record<string, number>; kev: number }; items: VulnRow[] }>(`/api/v1/vulnerabilities?${qs}`) });
  const set = (k: string, v: string) => { const n = new URLSearchParams(params); if (v) n.set(k, v); else n.delete(k); setParams(n); };
  if (q.isLoading) return <EmblemLoader />;
  const d = q.data!;
  const by = d.summary.by_status;
  return (
    <>
      <div className="sev-strip sev-strip--4">
        {(["confirmed_vulnerable", "potentially_affected", "needs_verification"] as const).map((k) => (
          <button key={k} className={status === k ? "sev-strip__item is-active" : "sev-strip__item"} onClick={() => set("vstatus", status === k ? "" : k)}>
            <span className="sev-strip__value">{by[k] ?? 0}</span><VStatus s={k} />
          </button>
        ))}
        <button className={kevOnly ? "sev-strip__item is-active" : "sev-strip__item"} onClick={() => set("kev", kevOnly ? "" : "1")}>
          <span className="sev-strip__value">{d.summary.kev}</span><span className="kev-tag">Known exploited (KEV)</span>
        </button>
      </div>
      <p className="ov-muted" style={{ marginBottom: 14 }}>A version match is never treated as proof. <strong>Confirmed</strong> requires a non-destructive active check; distribution builds and version-less fingerprints need verification because vendors back-port fixes.</p>
      {d.items.length === 0 ? (
        <EmptyState title="No vulnerable software identified">Software is fingerprinted during scans and compared with NVD, CISA KEV and EPSS data. Run a Full Security Audit or Vulnerability Assessment.</EmptyState>
      ) : (
        <table className="data">
          <thead><tr><th>Priority</th><th>CVE</th><th>Asset</th><th>Software</th><th>Classification</th><th>Severity</th><th>KEV</th><th>EPSS</th><th>CVSS</th></tr></thead>
          <tbody>
            {d.items.map((v) => (
              <tr key={v.finding_id}>
                <td><span className="prio" title="See finding for the priority breakdown">{v.priority ?? "—"}</span></td>
                <td className="mono nowrap"><Link className="plain-link" to={`/findings/${v.finding_id}`}>{v.cve_id}</Link></td>
                <td className="mono cell-secondary ov-ellipsis">{v.asset?.value}{v.asset && v.asset.criticality !== "medium" ? <span className="subtle"> · {v.asset.criticality}</span> : null}</td>
                <td className="cell-secondary nowrap">{v.product} {v.version ?? <span className="subtle">(no version)</span>}<div className="subtle">{v.affected_range}</div></td>
                <td><VStatus s={v.vuln_status} /></td>
                <td><Sev s={v.severity} /></td>
                <td>{v.kev ? <span className="kev-tag">KEV</span> : <span className="subtle">—</span>}</td>
                <td className="mono cell-secondary">{pct(v.epss_percentile)}</td>
                <td className="mono cell-secondary">{v.cvss ?? "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </>
  );
}

function SoftwareInventory() {
  const q = useQuery({ queryKey: ["software"], queryFn: () => api<{ items: { id: string; product: string; version: string | null; source: string; fingerprint: string | null; backport_hint: boolean; asset: { id: string; value: string; kind: string }; asset_open_cves: number; last_seen: string }[] }>("/api/v1/software") });
  if (q.isLoading) return <EmblemLoader />;
  const items = q.data!.items;
  if (items.length === 0) return <EmptyState title="No software identified yet">Products and versions are identified from HTTP headers, technology fingerprints and service banners during scans.</EmptyState>;
  return (
    <table className="data">
      <thead><tr><th>Product</th><th>Version</th><th>Asset</th><th>Identified by</th><th>Evidence</th><th>Open CVEs on asset</th><th>Last seen</th></tr></thead>
      <tbody>{items.map((s) => (
        <tr key={s.id}>
          <td className="cell-primary">{s.product}</td>
          <td className="mono">{s.version ?? <span className="subtle">unknown</span>}{s.backport_hint && <span className="subtle" title="Distribution build: fixes may be back-ported without a version change"> · distro build</span>}</td>
          <td className="mono cell-secondary">{s.asset.value}</td>
          <td className="cell-secondary">{s.source}</td>
          <td className="mono cell-secondary ov-ellipsis" style={{ maxWidth: 320 }}>{s.fingerprint}</td>
          <td>{s.asset_open_cves ? <Link to="/vulnerability-intel">{s.asset_open_cves}</Link> : <span className="subtle">0</span>}</td>
          <td className="cell-secondary nowrap">{relTime(s.last_seen)}</td>
        </tr>
      ))}</tbody>
    </table>
  );
}

function CveDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const q = useQuery({ queryKey: ["cve", id], queryFn: () => api<CveDetail>(`/api/v1/intel/cves/${id}`) });
  const c = q.data;
  return (
    <div className="drawer drawer--wide" role="dialog" aria-label={id}>
      <div className="drawer__head"><div><h2 className="mono">{id}</h2>{c && <div className="cell-secondary">Published {fmtDate(c.published, false)}</div>}</div><button className="btn btn--ghost" onClick={onClose}>Close</button></div>
      <div className="drawer__body stack">
        {!c ? <EmblemLoader /> : <>
          <div className="finding__meta">
            <div><span className="ov-label">CVSS {c.cvss_version}</span><span className="mono">{c.cvss_score ?? "—"} {c.cvss_severity ?? ""}</span></div>
            <div><span className="ov-label">EPSS</span><span className="mono">{c.epss === null ? "—" : `${(c.epss * 100).toFixed(1)}% · p${pct(c.epss_percentile)}`}</span></div>
            <div><span className="ov-label">CISA KEV</span>{c.kev ? <span className="kev-tag">Known exploited</span> : <span>No</span>}</div>
            <div><span className="ov-label">CWE</span><span className="mono">{c.cwe.join(", ") || "—"}</span></div>
          </div>
          <p>{c.description}</p>
          {c.cvss_vector && <p className="mono subtle">{c.cvss_vector}</p>}
          {c.kev_detail && <Alert tone="warning"><strong>{c.kev_detail.name}.</strong> Required action: {c.kev_detail.required_action}{c.kev_detail.due_date ? ` (federal due date ${c.kev_detail.due_date})` : ""}{c.ransomware_use === "Known" ? " · Known use in ransomware campaigns." : ""}</Alert>}
          <section><h3 className="drawer-h">Your affected assets</h3>
            {c.your_assets.length === 0 ? <p className="ov-muted">None of your identified software matches this CVE.</p> :
              <table className="ov-table"><tbody>{c.your_assets.map((a) => <tr key={a.finding_id}><td className="mono"><Link to={`/findings/${a.finding_id}`}>{a.asset}</Link></td><td><VStatus s={a.vuln_status} /></td><td className="num">{a.priority ?? ""}</td></tr>)}</tbody></table>}
          </section>
          <section><h3 className="drawer-h">Affected products</h3>
            {c.affected.length === 0 ? <p className="ov-muted">NVD has not published affected-product (CPE) data for this CVE yet{c.vuln_status ? ` — NVD status: ${c.vuln_status}` : ""}. It cannot be correlated with your software until it does.</p> :
              <table className="ov-table"><tbody>{c.affected.slice(0, 40).map((p, i) => <tr key={i}><td className="mono">{p.vendor}:{p.product}</td><td className="ov-muted">{p.range}</td></tr>)}</tbody></table>}
          </section>
          {c.exploit_references.length > 0 && <section><h3 className="drawer-h">Exploit references</h3><ul className="finding__refs">{c.exploit_references.map((u) => <li key={u}><a href={u} target="_blank" rel="noreferrer noopener">{u}</a></li>)}</ul></section>}
          {c.advisories.length > 0 && <section><h3 className="drawer-h">GitHub advisories</h3><ul className="finding__refs">{c.advisories.map((a) => <li key={a.id}><a href={a.url} target="_blank" rel="noreferrer noopener">{a.id}</a> — {a.ecosystem}/{a.package}{a.patched ? `, patched in ${a.patched}` : ""}</li>)}</ul></section>}
          <section><h3 className="drawer-h">References</h3><ul className="finding__refs">{c.references.slice(0, 25).map((r) => <li key={r.url}><a href={r.url} target="_blank" rel="noreferrer noopener">{r.url}</a>{r.tags.length ? <span className="subtle"> · {r.tags.join(", ")}</span> : null}</li>)}</ul></section>
        </>}
      </div>
    </div>
  );
}

function Catalogue() {
  const [q, setQ] = useState("");
  const [filters, setFilters] = useState({ q: "", kev: "", min_cvss: "", min_epss: "", days: "", sort: "published" });
  const [open, setOpen] = useState<string | null>(null);
  const qs = new URLSearchParams({ limit: "100", sort: filters.sort, ...Object.fromEntries(Object.entries(filters).filter(([k, v]) => v && k !== "sort")) });
  const r = useQuery({ queryKey: ["cves", qs.toString()], queryFn: () => api<{ items: CveRow[]; total: number }>(`/api/v1/intel/cves?${qs}`) });
  return (
    <>
      <form className="table-toolbar table-toolbar--flat" onSubmit={(e) => { e.preventDefault(); setFilters({ ...filters, q }); }}>
        <input className="input input--sm" placeholder="CVE ID or keyword" value={q} onChange={(e) => setQ(e.target.value)} aria-label="Search CVEs" />
        <select className="input input--sm" value={filters.kev} onChange={(e) => setFilters({ ...filters, kev: e.target.value })} aria-label="KEV"><option value="">KEV: any</option><option value="true">In KEV</option><option value="false">Not in KEV</option></select>
        <select className="input input--sm" value={filters.min_cvss} onChange={(e) => setFilters({ ...filters, min_cvss: e.target.value })} aria-label="CVSS"><option value="">CVSS: any</option><option value="9">≥ 9.0</option><option value="7">≥ 7.0</option><option value="4">≥ 4.0</option></select>
        <select className="input input--sm" value={filters.min_epss} onChange={(e) => setFilters({ ...filters, min_epss: e.target.value })} aria-label="EPSS"><option value="">EPSS: any</option><option value="0.5">≥ 50%</option><option value="0.1">≥ 10%</option><option value="0.01">≥ 1%</option></select>
        <select className="input input--sm" value={filters.days} onChange={(e) => setFilters({ ...filters, days: e.target.value })} aria-label="Published"><option value="">Published: any</option><option value="7">Last 7 days</option><option value="30">Last 30 days</option><option value="90">Last 90 days</option></select>
        <select className="input input--sm" value={filters.sort} onChange={(e) => setFilters({ ...filters, sort: e.target.value })} aria-label="Sort"><option value="published">Newest</option><option value="epss">Highest EPSS</option><option value="cvss">Highest CVSS</option><option value="kev_added">Recently added to KEV</option></select>
        <span className="ov-muted" style={{ marginLeft: "auto" }}>{r.data?.total.toLocaleString() ?? 0} CVE(s) in local database</span>
      </form>
      {r.isLoading ? <EmblemLoader /> : r.data!.items.length === 0 ? <EmptyState title="No CVEs match">The local database fills as intelligence feeds synchronise.</EmptyState> : (
        <table className="data">
          <thead><tr><th>CVE</th><th>Description</th><th>CVSS</th><th>EPSS</th><th>KEV</th><th>Published</th></tr></thead>
          <tbody>{r.data!.items.map((c) => (
            <tr key={c.id} className="clickable" onClick={() => setOpen(c.id)}>
              <td className="mono nowrap cell-primary">{c.id}</td>
              <td className="cell-secondary"><div className="clamp2">{c.description}</div></td>
              <td className="mono nowrap">{c.cvss_score ?? "—"} <span className="subtle">{c.cvss_severity?.toLowerCase()}</span></td>
              <td className="mono cell-secondary">{pct(c.epss_percentile)}</td>
              <td>{c.kev ? <span className="kev-tag">KEV</span> : ""}</td>
              <td className="cell-secondary nowrap">{fmtDate(c.published, false)}</td>
            </tr>
          ))}</tbody>
        </table>
      )}
      {open && <CveDrawer id={open} onClose={() => setOpen(null)} />}
    </>
  );
}

export function VulnerabilitiesPage() {
  const [params, setParams] = useSearchParams();
  const view = params.get("view") ?? "exposure";
  return (
    <>
      <PageHeader title="Vulnerability Intelligence" description="CVE intelligence from NVD, CISA KEV and FIRST EPSS, correlated with the software found on your assets." />
      <Feeds />
      <nav className="pill-tabs" aria-label="View">
        {[["exposure", "Your exposure"], ["software", "Software inventory"], ["catalogue", "CVE catalogue"]].map(([k, l]) => (
          <button key={k} className={view === k ? "pill-tab is-active" : "pill-tab"} onClick={() => setParams(k === "exposure" ? {} : { view: k })}>{l}</button>
        ))}
      </nav>
      {view === "exposure" && <Exposure />}
      {view === "software" && <SoftwareInventory />}
      {view === "catalogue" && <Catalogue />}
    </>
  );
}
