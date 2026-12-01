import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Bookmark, BookmarkCheck, ExternalLink, Play, Search, Settings2 } from "lucide-react";
import { api, ApiError } from "../api/client";
import { useAuth } from "../auth/AuthProvider";
import { TenantSelect, useTenantChoice } from "../components/Asm";
import { EmblemLoader } from "../components/Brand";
import { Alert, EmptyState, Modal, PageHeader, fmtDate, relTime } from "../components/Ui";

const ext = { target: "_blank", rel: "noreferrer noopener" } as const;
const num = (n: number | null | undefined) => (n == null ? "—" : n.toLocaleString());

/* ================================================================== threat profile */
interface Profile {
  sector: string | null; sector_source: string | null; countries: string[]; brand_keywords: string[]; brand_monitoring: boolean;
  brand_labels: string[]; sectors_available: string[]; last_brand_run: string | null; brand_run_detail: string | null;
}

export function ProfileButton() {
  const { can } = useAuth();
  const [open, setOpen] = useState(false);
  if (!can("tenant.scope.manage")) return null;
  return <>
    <button className="btn" onClick={() => setOpen(true)}><Settings2 size={14} aria-hidden /> Threat profile</button>
    {open && <ProfileModal onClose={() => setOpen(false)} />}
  </>;
}

function ProfileModal({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const { isSuper } = useTenantChoice();
  const [tenant, setTenant] = useState("");
  const tq = isSuper ? (tenant ? `?tenant_id=${tenant}` : null) : "";
  const q = useQuery({ queryKey: ["threat-profile", tenant], queryFn: () => api<Profile>(`/api/v1/threat/profile${tq}`), enabled: tq !== null });
  const [sector, setSector] = useState("");
  const [countries, setCountries] = useState("");
  const [keywords, setKeywords] = useState("");
  const [monitor, setMonitor] = useState(true);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    if (q.data) { setSector(q.data.sector ?? ""); setCountries(q.data.countries.join(", ")); setKeywords(q.data.brand_keywords.join(", ")); setMonitor(q.data.brand_monitoring); }
  }, [q.data]);
  async function save() {
    try {
      await api(`/api/v1/threat/profile${tq ?? ""}`, { method: "PUT", body: {
        sector: sector || null, countries: countries.split(/[,\s]+/).filter(Boolean), brand_keywords: keywords.split(/[,\s]+/).filter(Boolean), brand_monitoring: monitor } });
      qc.invalidateQueries();
      onClose();
    } catch (e) { setError(e instanceof ApiError ? e.message : "Save failed."); }
  }
  return (
    <Modal title="Threat profile" onClose={onClose}>
      <div className="modal__body">
        {error && <Alert tone="danger">{error}</Alert>}
        <TenantSelect value={tenant} onChange={setTenant} />
        {q.data && <>
          <div className="field"><label htmlFor="sector">Sector</label>
            <select id="sector" className="input" value={sector} onChange={(e) => setSector(e.target.value)}>
              <option value="">{q.data.sector_source === "industry" ? `Derived from industry (${q.data.sector})` : "Not set"}</option>
              {q.data.sectors_available.map((s) => <option key={s} value={s}>{s}</option>)}
            </select>
            <p className="help">Used to show ransomware activity against organizations like yours. Context only, never evidence of compromise.</p></div>
          <div className="field"><label htmlFor="countries">Countries of operation</label>
            <input id="countries" className="input" value={countries} onChange={(e) => setCountries(e.target.value)} placeholder="ID, SG" />
            <p className="help">ISO country codes, comma separated.</p></div>
          <div className="field"><label htmlFor="kw">Additional brand keywords</label>
            <input id="kw" className="input" value={keywords} onChange={(e) => setKeywords(e.target.value)} placeholder="productname, shortname" />
            <p className="help">Monitored now: {q.data.brand_labels.length ? q.data.brand_labels.join(", ") : "none — add a verified domain to scope or a keyword"} (labels of verified domains are included automatically).</p></div>
          <label className="choice__item"><input type="checkbox" checked={monitor} onChange={(e) => setMonitor(e.target.checked)} /> <span>Daily brand monitoring (look-alike domains, certificates, phishing feed)</span></label>
        </>}
      </div>
      <div className="modal__foot"><button className="btn btn--ghost" onClick={onClose}>Cancel</button><button className="btn btn--primary" disabled={!q.data} onClick={save}>Save</button></div>
    </Modal>
  );
}

/* ================================================================== ransomware */
interface RwOverview {
  window_days: number; disclaimer: string; claims_total: number;
  profile: { sector: string | null; countries: string[] };
  top_groups: { group: string; claims: number }[];
  sector: { name: string | null; claims: number | null; top_groups: { group: string; claims: number }[] };
  country: { codes: string[]; claims: number | null; top_groups: { group: string; claims: number }[] };
  trend: { month: string; total: number; sector: number; country: number }[];
  sectors: { sector: string; claims: number }[];
  exposure?: {
    remote_access: { finding_id: string; title: string; location: string; severity: string }[];
    ransomware_cves: { finding_id: string; cve_id: string; title: string; location: string; vuln_status: string }[];
    claims: { finding_id: string; title: string; status: string; group: string; claimed_at: string | null; match_basis: string }[];
  };
}
interface GroupRow { name: string; altnames: string[]; claims: number; last_claim: string | null; first_seen: string | null; attack_mapped: boolean; description: string | null }
interface GroupDetail {
  name: string; altnames: string[]; description: string | null; first_seen: string | null; url: string | null; tools: Record<string, string[]> | null;
  claims_12m: number; last_claim: string | null; sectors: [string, number][]; countries: [string, number][]; monthly: [string, number][];
  attack: { id: string; kind: string; name: string; aliases: string[]; url: string | null; description: string }[];
  techniques: { id: string; name: string; tactics: string[]; url: string | null }[];
  recent_claims: { victim: string; domain: string | null; country: string | null; sector: string | null; discovered: string | null; source_url: string | null }[];
}
interface ClaimRow { group: string; victim: string; domain: string | null; country: string | null; sector: string | null; claimed_at: string | null; source_url: string | null }

function Bars({ rows, value, label }: { rows: { month: string; v: number; total?: number }[]; value: string; label: string }) {
  const max = Math.max(1, ...rows.map((r) => r.total ?? r.v));
  return (
    <div className="bars" role="img" aria-label={label}>
      {rows.map((r) => (
        <div key={r.month} className="bars__col" title={`${r.month}: ${r.v.toLocaleString()} ${value}${r.total != null ? ` of ${r.total.toLocaleString()}` : ""}`}>
          <div className="bars__track">
            {r.total != null && <div className="bars__bar bars__bar--total" style={{ height: `${(100 * r.total) / max}%` }} />}
            <div className="bars__bar" style={{ height: `${(100 * r.v) / max}%` }} />
          </div>
          <span className="bars__x">{r.month.slice(5)}</span>
        </div>
      ))}
    </div>
  );
}

function GroupList({ rows, onOpen }: { rows: { group: string; claims: number }[]; onOpen: (g: string) => void }) {
  if (!rows.length) return <p className="ov-muted">No claims in this window.</p>;
  const max = Math.max(...rows.map((r) => r.claims));
  return <table className="ov-table"><tbody>{rows.map((r) => (
    <tr key={r.group} className="clickable" onClick={() => onOpen(r.group)}>
      <td className="cell-primary">{r.group}</td>
      <td style={{ width: "45%" }}><span className="meter"><span className="meter__fill" style={{ width: `${(100 * r.claims) / max}%` }} /></span></td>
      <td className="num mono">{r.claims}</td>
    </tr>))}</tbody></table>;
}

function GroupDrawer({ name, onClose }: { name: string; onClose: () => void }) {
  const q = useQuery({ queryKey: ["rw-group", name], queryFn: () => api<GroupDetail>(`/api/v1/ransomware/groups/${encodeURIComponent(name)}`) });
  const g = q.data;
  return (
    <div className="drawer drawer--wide" role="dialog" aria-label={name}>
      <div className="drawer__head"><div><h2>{name}</h2>{g && <div className="cell-secondary">{g.altnames.length ? `Also known as ${g.altnames.join(", ")} · ` : ""}first seen {g.first_seen ?? "—"}</div>}</div>
        <button className="btn btn--ghost" onClick={onClose}>Close</button></div>
      <div className="drawer__body stack">
        {!g ? <EmblemLoader /> : <>
          {g.description && <p>{g.description}</p>}
          <div className="ov-stats">
            <div className="ov-stat"><span className="ov-stat__value">{num(g.claims_12m)}</span><span className="ov-stat__label">Claims · 12 months</span></div>
            <div className="ov-stat"><span className="ov-stat__value">{g.last_claim ? relTime(g.last_claim) : "—"}</span><span className="ov-stat__label">Last claim</span></div>
            <div className="ov-stat"><span className="ov-stat__value">{g.techniques.length}</span><span className="ov-stat__label">ATT&CK techniques</span></div>
          </div>
          {g.monthly.length > 0 && <section><h3 className="drawer-h">Claims per month</h3><Bars rows={g.monthly.map(([m, v]) => ({ month: m, v }))} value="claims" label={`${name} claims per month`} /></section>}
          <div className="ov-split ov-split--even">
            <section><h3 className="drawer-h">Sectors targeted</h3><table className="ov-table ov-table--compact"><tbody>{g.sectors.map(([s, n]) => <tr key={s}><td>{s}</td><td className="num mono">{n}</td></tr>)}</tbody></table></section>
            <section><h3 className="drawer-h">Countries targeted</h3><table className="ov-table ov-table--compact"><tbody>{g.countries.map(([s, n]) => <tr key={s}><td className="mono">{s}</td><td className="num mono">{n}</td></tr>)}</tbody></table></section>
          </div>
          <section><h3 className="drawer-h">MITRE ATT&CK</h3>
            {g.attack.length === 0 ? <p className="ov-muted">No ATT&CK entry is mapped to this group.</p> : <>
              <p className="ov-muted">{g.attack.map((a, i) => <span key={a.id}>{i > 0 && ", "}<a href={a.url ?? "#"} {...ext}>{a.id} {a.name}</a></span>)}</p>
              <div className="ttp-grid">{g.techniques.map((t) => <a key={t.id} className="ttp" href={t.url ?? "#"} {...ext}><span className="mono">{t.id}</span> {t.name}<span className="ttp__tactic">{t.tactics.join(", ")}</span></a>)}</div>
            </>}
          </section>
          {g.tools && Object.keys(g.tools).length > 0 && <section><h3 className="drawer-h">Tools observed</h3>
            <dl className="kv">{Object.entries(g.tools).map(([k, v]) => <><dt key={`${k}-t`}>{k.replace(/([A-Z])/g, " $1").trim()}</dt><dd key={`${k}-d`}>{Array.isArray(v) ? v.join(", ") : String(v)}</dd></>)}</dl></section>}
          <section><h3 className="drawer-h">Recent claims</h3>
            <table className="ov-table ov-table--compact"><tbody>{g.recent_claims.map((c, i) => (
              <tr key={i}><td>{c.victim}</td><td className="cell-secondary">{c.sector ?? "—"}</td><td className="mono cell-secondary">{c.country ?? ""}</td><td className="cell-secondary nowrap">{c.discovered ? fmtDate(c.discovered, false) : ""}</td></tr>
            ))}</tbody></table>
            <p className="ov-muted">Source: <a href={g.url ?? "https://www.ransomware.live"} {...ext}>ransomware.live</a>. Claims are statements by the criminal group, not verified incidents.</p></section>
        </>}
      </div>
    </div>
  );
}

function RansomwareOverview({ onOpen }: { onOpen: (g: string) => void }) {
  const [days, setDays] = useState(90);
  const q = useQuery({ queryKey: ["rw-overview", days], queryFn: () => api<RwOverview>(`/api/v1/ransomware/overview?days=${days}`) });
  if (q.isLoading) return <EmblemLoader />;
  const d = q.data!;
  const ex = d.exposure;
  return (
    <>
      <Alert tone="info">{d.disclaimer}</Alert>
      {ex && ex.claims.length > 0 && (
        <Alert tone="danger">Your organization is named in {ex.claims.length} leak-site claim(s): {ex.claims.map((c) => <Link key={c.finding_id} to={`/findings/${c.finding_id}`}> {c.group} ({c.claimed_at?.slice(0, 10)}, matched by {c.match_basis.replace(/_/g, " ")})</Link>)}. Verify with incident response.</Alert>
      )}
      <div className="table-toolbar table-toolbar--flat">
        <nav className="pill-tabs rem-views">{[30, 90, 365].map((n) => <button key={n} className={days === n ? "pill-tab is-active" : "pill-tab"} onClick={() => setDays(n)}>{n === 365 ? "12 months" : `${n} days`}</button>)}</nav>
      </div>
      <div className="ov-stats rem-stats">
        <div className="ov-stat"><span className="ov-stat__value">{num(d.claims_total)}</span><span className="ov-stat__label">Leak-site claims worldwide</span></div>
        <div className="ov-stat"><span className="ov-stat__value">{num(d.sector.claims)}</span><span className="ov-stat__label">In your sector{d.sector.name ? ` · ${d.sector.name}` : " (not set)"}</span></div>
        <div className="ov-stat"><span className="ov-stat__value">{num(d.country.claims)}</span><span className="ov-stat__label">In your countries{d.country.codes.length ? ` · ${d.country.codes.join(", ")}` : " (not set)"}</span></div>
        {ex && <div className="ov-stat"><span className="ov-stat__value">{ex.remote_access.length + ex.ransomware_cves.length}</span><span className="ov-stat__label">Your ransomware-relevant exposures</span></div>}
      </div>
      <div className="ov-split ov-split--even">
        <section className="ov-section"><header className="ov-section__head"><h2>Most active against your sector</h2></header>
          {d.sector.name ? <GroupList rows={d.sector.top_groups} onOpen={onOpen} /> : <p className="ov-muted">Set the organization's sector in the threat profile.</p>}</section>
        <section className="ov-section"><header className="ov-section__head"><h2>Most active in your countries</h2></header>
          {d.country.codes.length ? <GroupList rows={d.country.top_groups} onOpen={onOpen} /> : <p className="ov-muted">Set countries in the threat profile.</p>}</section>
      </div>
      <section className="ov-section"><header className="ov-section__head"><h2>Claims per month</h2><span className="ov-muted"><span className="key key--total" /> all · <span className="key" /> {d.sector.name ?? "your sector"}</span></header>
        <Bars rows={d.trend.map((t) => ({ month: t.month, v: t.sector, total: t.total }))} value={`in ${d.sector.name ?? "sector"}`} label="Ransomware claims per month" /></section>
      {ex && (
        <section className="ov-section"><header className="ov-section__head"><h2>Your exposure commonly used for ransomware initial access</h2></header>
          <div className="ov-split ov-split--even">
            <div><div className="ov-label">Remote access and admin interfaces</div>
              {ex.remote_access.length === 0 ? <p className="ov-muted">No exposed remote-access services or portals among open findings.</p> :
                <table className="ov-table"><tbody>{ex.remote_access.map((r) => <tr key={r.finding_id}><td><Link className="plain-link" to={`/findings/${r.finding_id}`}>{r.title}</Link></td><td className="mono cell-secondary">{r.location}</td></tr>)}</tbody></table>}</div>
            <div><div className="ov-label">CVEs known to be used in ransomware campaigns (CISA KEV)</div>
              {ex.ransomware_cves.length === 0 ? <p className="ov-muted">None of your CVE findings is marked as used by ransomware.</p> :
                <table className="ov-table"><tbody>{ex.ransomware_cves.map((r) => <tr key={r.finding_id}><td className="mono"><Link className="plain-link" to={`/findings/${r.finding_id}`}>{r.cve_id}</Link></td><td className="mono cell-secondary">{r.location}</td></tr>)}</tbody></table>}</div>
          </div></section>
      )}
      <section className="ov-section"><header className="ov-section__head"><h2>Most active groups worldwide</h2></header><GroupList rows={d.top_groups} onOpen={onOpen} /></section>
    </>
  );
}

function GroupsTable({ onOpen }: { onOpen: (g: string) => void }) {
  const [qs, setQs] = useState("");
  const q = useQuery({ queryKey: ["rw-groups", qs], queryFn: () => api<{ total: number; items: GroupRow[] }>(`/api/v1/ransomware/groups?limit=300${qs ? `&q=${encodeURIComponent(qs)}` : ""}`) });
  return <>
    <div className="table-toolbar table-toolbar--flat">
      <form onSubmit={(e) => { e.preventDefault(); setQs((e.currentTarget.elements.namedItem("q") as HTMLInputElement).value); }}>
        <input name="q" className="input input--sm" placeholder="Search group or alias" aria-label="Search groups" /></form>
      <span className="ov-muted" style={{ marginLeft: "auto" }}>{q.data?.total ?? 0} groups tracked</span>
    </div>
    {q.isLoading ? <EmblemLoader /> : <table className="data"><thead><tr><th>Group</th><th>Claims · 90 days</th><th>Last claim</th><th>Tracked since</th><th>ATT&CK</th></tr></thead>
      <tbody>{q.data!.items.map((g) => (
        <tr key={g.name} className="clickable" onClick={() => onOpen(g.name)}>
          <td><span className="cell-primary">{g.name}</span>{g.altnames.length > 0 && <div className="cell-secondary">{g.altnames.slice(0, 3).join(", ")}</div>}</td>
          <td className="mono">{g.claims}</td><td className="cell-secondary nowrap">{g.last_claim ? relTime(g.last_claim) : "—"}</td>
          <td className="cell-secondary">{g.first_seen ?? "—"}</td><td className="cell-secondary">{g.attack_mapped ? "Mapped" : "—"}</td>
        </tr>))}</tbody></table>}
  </>;
}

function ClaimsTable() {
  const [p, setP] = useState({ q: "", days: "30", country: "" });
  const qs = new URLSearchParams({ days: p.days, ...(p.q && { q: p.q }), ...(p.country && { country: p.country }) });
  const q = useQuery({ queryKey: ["rw-claims", qs.toString()], queryFn: () => api<{ total: number; items: ClaimRow[]; note: string }>(`/api/v1/ransomware/claims?${qs}`) });
  return <>
    <div className="table-toolbar table-toolbar--flat">
      <form onSubmit={(e) => { e.preventDefault(); const f = e.currentTarget.elements; setP({ ...p, q: (f.namedItem("q") as HTMLInputElement).value, country: (f.namedItem("c") as HTMLInputElement).value }); }} className="row">
        <input name="q" className="input input--sm" placeholder="Organization or domain" aria-label="Search claims" />
        <input name="c" className="input input--sm" placeholder="Country (ID)" maxLength={2} style={{ width: 110 }} aria-label="Country" />
        <button className="btn btn--sm"><Search size={13} aria-hidden /> Search</button>
      </form>
      <select className="input input--sm" value={p.days} onChange={(e) => setP({ ...p, days: e.target.value })} aria-label="Window"><option value="7">7 days</option><option value="30">30 days</option><option value="90">90 days</option><option value="365">12 months</option></select>
      <span className="ov-muted" style={{ marginLeft: "auto" }}>{num(q.data?.total)} claims</span>
    </div>
    {q.data && <p className="ov-muted">{q.data.note}</p>}
    {q.isLoading ? <EmblemLoader /> : <table className="data"><thead><tr><th>Claimed organization</th><th>Group</th><th>Sector</th><th>Country</th><th>Claimed</th><th></th></tr></thead>
      <tbody>{q.data!.items.map((c, i) => (
        <tr key={i}><td><span className="cell-primary">{c.victim}</span>{c.domain && <div className="cell-secondary mono">{c.domain}</div>}</td>
          <td>{c.group}</td><td className="cell-secondary">{c.sector ?? "—"}</td><td className="mono cell-secondary">{c.country ?? "—"}</td>
          <td className="cell-secondary nowrap">{c.claimed_at ? fmtDate(c.claimed_at, false) : "—"}</td>
          <td>{c.source_url && <a className="ov-link" href={c.source_url} {...ext} aria-label="Source"><ExternalLink size={13} /></a>}</td></tr>))}</tbody></table>}
  </>;
}

export function RansomwarePage() {
  const [params, setParams] = useSearchParams();
  const view = params.get("view") ?? "overview";
  const [open, setOpen] = useState<string | null>(null);
  return (
    <>
      <PageHeader title="Ransomware Intelligence" description="Leak-site activity from ransomware.live and group techniques from MITRE ATT&CK, correlated with your sector, countries and exposure." actions={<ProfileButton />} />
      <nav className="pill-tabs">{[["overview", "Relevance to you"], ["groups", "Groups"], ["claims", "Leak-site claims"]].map(([k, l]) => (
        <button key={k} className={view === k ? "pill-tab is-active" : "pill-tab"} onClick={() => setParams(k === "overview" ? {} : { view: k })}>{l}</button>))}</nav>
      {view === "overview" && <RansomwareOverview onOpen={setOpen} />}
      {view === "groups" && <GroupsTable onOpen={setOpen} />}
      {view === "claims" && <ClaimsTable />}
      {open && <GroupDrawer name={open} onClose={() => setOpen(null)} />}
    </>
  );
}

/* ================================================================== brand monitoring */
interface BrandRow {
  id: string; domain: string; keyword: string; technique: string; sources: string[]; similarity: number; risk: string;
  risk_factors: { points: number; factor: string }[]; status: string; active: boolean; first_seen: string; last_seen: string;
  registered: string | null; registrar: string | null; ips: string[]; mx: boolean; title: string | null; login_form: boolean; finding_id: string | null;
}
interface BrandDetail extends BrandRow {
  evidence: Record<string, unknown> & { web?: Record<string, unknown>; dns?: Record<string, string[]>; registration?: Record<string, string | null>; certificate?: Record<string, unknown>; phishing_urls?: string[] };
  takedown: string[]; events: { at: string; kind: string; from_status: string | null; to_status: string | null; note: string | null; actor: string | null }[];
}
const BRAND_STATUS: Record<string, string> = { new: "New", investigating: "Investigating", takedown_requested: "Take-down requested", taken_down: "Taken down", benign: "Benign", false_positive: "False positive" };
const SOURCE_LABEL: Record<string, string> = { permutation: "Look-alike", ct: "Certificate", openphish: "OpenPhish" };

function Risk({ r }: { r: string }) {
  return <span className={`brisk brisk--${r}`}>{r[0].toUpperCase() + r.slice(1)}</span>;
}

function BrandDrawer({ id, onClose }: { id: string; onClose: () => void }) {
  const { can } = useAuth();
  const qc = useQueryClient();
  const q = useQuery({ queryKey: ["brand", id], queryFn: () => api<BrandDetail>(`/api/v1/brand/domains/${id}`) });
  const [status, setStatus] = useState("");
  const [note, setNote] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const b = q.data;
  async function save(kind: "status" | "note") {
    setErr(null);
    try {
      if (kind === "status") await api(`/api/v1/brand/domains/${id}/status`, { method: "POST", body: { status, note: note || null } });
      else await api(`/api/v1/brand/domains/${id}/notes`, { method: "POST", body: { note } });
      setNote(""); setStatus("");
      qc.invalidateQueries({ queryKey: ["brand"] }); qc.invalidateQueries({ queryKey: ["brand-list"] });
    } catch (e) { setErr(e instanceof ApiError ? e.message : "Update failed."); }
  }
  const web = (b?.evidence.web ?? {}) as Record<string, unknown>;
  return (
    <div className="drawer drawer--wide" role="dialog" aria-label={b?.domain ?? "Domain"}>
      <div className="drawer__head"><div><h2 className="mono">{b?.domain}</h2>{b && <div className="cell-secondary">{b.technique} of “{b.keyword}” · {b.similarity}% similar · {b.sources.map((s) => SOURCE_LABEL[s] ?? s).join(", ")}</div>}</div>
        <button className="btn btn--ghost" onClick={onClose}>Close</button></div>
      <div className="drawer__body stack">
        {!b ? <EmblemLoader /> : <>
          <div className="finding__meta">
            <div><span className="ov-label">Risk</span><Risk r={b.risk} /></div>
            <div><span className="ov-label">Status</span><span>{BRAND_STATUS[b.status]}</span></div>
            <div><span className="ov-label">First / last seen</span><span>{fmtDate(b.first_seen, false)} · {relTime(b.last_seen)}</span></div>
            <div><span className="ov-label">Registered</span><span>{b.registered ? fmtDate(b.registered, false) : "—"}</span></div>
            {b.finding_id && <div><span className="ov-label">Finding</span><Link to={`/findings/${b.finding_id}`}>Open finding</Link></div>}
          </div>
          {!b.active && <Alert tone="success">The domain no longer resolves (NXDOMAIN).</Alert>}
          <section><h3 className="drawer-h">Why this risk level</h3>
            <table className="ov-table ov-table--compact"><tbody>{b.risk_factors.length === 0 ? <tr><td className="ov-muted">Similarity only; no other risk factor found.</td></tr> :
              b.risk_factors.map((f) => <tr key={f.factor}><td>{f.factor}</td><td className="num mono">{f.points > 0 ? "+" : ""}{f.points}</td></tr>)}</tbody></table></section>
          <div className="ov-split ov-split--even">
            <section><h3 className="drawer-h">Infrastructure</h3><dl className="kv">
              <dt>Addresses</dt><dd className="mono">{[...(b.evidence.dns?.A ?? []), ...(b.evidence.dns?.AAAA ?? [])].join(", ") || "—"}</dd>
              <dt>Mail (MX)</dt><dd className="mono">{(b.evidence.dns?.MX ?? []).join(", ") || "—"}</dd>
              <dt>Name servers</dt><dd className="mono">{(b.evidence.dns?.NS ?? []).join(", ") || "—"}</dd>
              <dt>Registrar</dt><dd>{b.evidence.registration?.registrar ?? "—"}</dd>
              <dt>Abuse contact</dt><dd className="mono">{b.evidence.registration?.registrar_abuse ?? "—"}</dd></dl></section>
            <section><h3 className="drawer-h">Web page</h3><dl className="kv">
              <dt>Title</dt><dd>{String(web.title ?? "—")}</dd>
              <dt>HTTP</dt><dd className="mono">{web.status ? String(web.status) : String(web.http ?? "—")}{web.redirects_to ? ` → ${String(web.redirects_to)}` : ""}</dd>
              <dt>Password field</dt><dd>{web.login_form ? "Yes" : "No"}</dd>
              <dt>Mentions brand</dt><dd>{web.brand_mention ? "Yes" : "No"}</dd>
              <dt>Parked</dt><dd>{web.parked ? "Yes" : "No"}</dd></dl>
              <p className="ov-muted">One homepage request without JavaScript; screenshots are not taken to avoid rendering untrusted pages.</p></section>
          </div>
          {b.evidence.certificate && <section><h3 className="drawer-h">Certificate Transparency</h3><pre className="code">{JSON.stringify(b.evidence.certificate, null, 2)}</pre></section>}
          {b.evidence.phishing_urls && <section><h3 className="drawer-h">Phishing URLs (OpenPhish)</h3><ul className="finding__refs mono">{b.evidence.phishing_urls.map((u) => <li key={u}>{u}</li>)}</ul></section>}
          <section><h3 className="drawer-h">Take-down recommendation</h3><ol className="finding__steps">{b.takedown.map((s) => <li key={s}>{s}</li>)}</ol></section>
          <section><h3 className="drawer-h">Case</h3>
            <ol className="timeline-list">{b.events.map((e, i) => <li key={i}><span className="ov-muted nowrap">{fmtDate(e.at)}</span><span>{e.kind.replace(/_/g, " ")}{e.to_status ? ` → ${BRAND_STATUS[e.to_status] ?? e.to_status}` : ""}{e.actor ? ` · ${e.actor}` : ""}{e.note ? ` — ${e.note}` : ""}</span></li>)}</ol>
            {can("tenant.findings.note") && <div className="stack">
              {err && <Alert tone="danger">{err}</Alert>}
              <textarea className="input textarea" rows={2} value={note} onChange={(e) => setNote(e.target.value)} placeholder="Investigation note or reason" aria-label="Note" />
              <div className="row">
                <select className="input input--sm" value={status} onChange={(e) => setStatus(e.target.value)} aria-label="New status">
                  <option value="">Change status…</option>{Object.entries(BRAND_STATUS).filter(([k]) => k !== b.status).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
                </select>
                <button className="btn btn--sm" disabled={!status} onClick={() => save("status")}>Update</button>
                <button className="btn btn--ghost btn--sm" disabled={!note.trim()} onClick={() => save("note")}>Add note</button>
              </div></div>}
          </section>
        </>}
      </div>
    </div>
  );
}

export function BrandPage() {
  const { can } = useAuth();
  const [risk, setRisk] = useState("");
  const [inactive, setInactive] = useState(false);
  const [open, setOpen] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const qs = new URLSearchParams({ ...(risk && { risk }), ...(inactive && { include_inactive: "true" }) });
  const q = useQuery({ queryKey: ["brand-list", qs.toString()], queryFn: () => api<{ summary: Record<string, number>; items: BrandRow[]; last_run: string | null; last_run_detail: string | null }>(`/api/v1/brand/domains?${qs}`) });
  const s = q.data?.summary ?? {};
  async function run() {
    try { const r = await api<{ message: string }>("/api/v1/brand/run", { method: "POST" }); setMsg(r.message); }
    catch (e) { setMsg(e instanceof ApiError ? e.message : "Request failed."); }
  }
  return (
    <>
      <PageHeader title="Brand Monitoring" description="Look-alike and typosquatting domains, certificates naming your brand and phishing-feed hits."
        actions={<span className="row"><ProfileButton />{can("tenant.scans.run") && <button className="btn btn--primary" onClick={run}><Play size={14} aria-hidden /> Run now</button>}</span>} />
      {msg && <Alert tone="info">{msg}</Alert>}
      <p className="ov-muted">{q.data?.last_run ? <>Last run {relTime(q.data.last_run)} — {q.data.last_run_detail}</> : "Brand monitoring has not run yet. It runs daily; use Run now to start it."}</p>
      <div className="sev-strip sev-strip--4">
        {(["high", "medium", "low", "info"] as const).map((k) => (
          <button key={k} className={risk === k ? "sev-strip__item is-active" : "sev-strip__item"} onClick={() => setRisk(risk === k ? "" : k)}>
            <span className="sev-strip__value">{s[k] ?? 0}</span><Risk r={k} /></button>))}
      </div>
      <div className="table-toolbar table-toolbar--flat"><label className="row ov-muted"><input type="checkbox" checked={inactive} onChange={(e) => setInactive(e.target.checked)} /> Include domains that no longer resolve</label></div>
      {q.isLoading ? <EmblemLoader /> : q.data!.items.length === 0 ? (
        <EmptyState title="No look-alike domains">Nothing registered resembles your brand, or monitoring has not run yet.</EmptyState>
      ) : (
        <table className="data"><thead><tr><th>Domain</th><th>Risk</th><th>Technique</th><th>Similarity</th><th>Registered</th><th>Web</th><th>Status</th><th>Last seen</th></tr></thead>
          <tbody>{q.data!.items.map((b) => (
            <tr key={b.id} className="clickable" onClick={() => setOpen(b.id)}>
              <td><span className="cell-primary mono">{b.domain}</span><div className="cell-secondary">{b.sources.map((x) => SOURCE_LABEL[x] ?? x).join(" · ")}{b.mx ? " · MX" : ""}</div></td>
              <td><Risk r={b.risk} /></td><td className="cell-secondary">{b.technique}</td><td className="mono">{b.similarity}%</td>
              <td className="cell-secondary nowrap">{b.registered ? fmtDate(b.registered, false) : "—"}</td>
              <td className="cell-secondary ov-ellipsis" style={{ maxWidth: 260 }}>{b.login_form ? "Login form · " : ""}{b.title ?? "—"}</td>
              <td className="cell-secondary">{BRAND_STATUS[b.status]}{!b.active ? " · gone" : ""}</td>
              <td className="cell-secondary nowrap">{relTime(b.last_seen)}</td>
            </tr>))}</tbody></table>
      )}
      {open && <BrandDrawer id={open} onClose={() => setOpen(null)} />}
    </>
  );
}

/* ================================================================== phishing analyzer */
interface Indicator { id: string; weight: number; severity: string; text: string; evidence: unknown }
interface Analysis { id: string; ref: string; input_type: string; subject: string; verdict: string; confidence: string; score: number; created_at: string; indicator_count: number; indicators?: Indicator[]; evidence?: Record<string, unknown> }
const VERDICT: Record<string, string> = { malicious: "Malicious", suspicious: "Suspicious", potentially_malicious: "Potentially malicious", benign: "Benign", inconclusive: "Inconclusive" };

function Verdict({ v }: { v: string }) {
  return <span className={`verdict verdict--${v}`}>{VERDICT[v] ?? v}</span>;
}

function AnalysisView({ a }: { a: Analysis }) {
  const ev = a.evidence ?? {};
  const chain = (ev.redirect_chain ?? []) as { url: string; status?: number; ip?: string; location?: string; error?: string }[];
  const email = ev.email as Record<string, unknown> | undefined;
  return (
    <div className="stack">
      <div className="verdict-head">
        <Verdict v={a.verdict} />
        <span className="ov-muted">Confidence {a.confidence} · score {a.score}/100 · {a.ref}</span>
      </div>
      <p className="mono ov-ellipsis">{a.subject}</p>
      <section className="ov-section"><header className="ov-section__head"><h2>Evidence</h2></header>
        <table className="ov-table ov-table--compact"><tbody>{(a.indicators ?? []).map((i) => (
          <tr key={i.id + i.text}><td><span className={`ind ind--${i.weight < 0 ? "trust" : i.severity}`}>{i.weight < 0 ? "trust" : i.severity}</span></td>
            <td>{i.text}{i.evidence != null && <div className="cell-secondary mono ov-ellipsis" style={{ maxWidth: 560 }}>{typeof i.evidence === "string" ? i.evidence : JSON.stringify(i.evidence)}</div>}</td>
            <td className="num mono">{i.weight > 0 ? "+" : ""}{i.weight}</td></tr>))}
          {(a.indicators ?? []).length === 0 && <tr><td className="ov-muted">No indicators found.</td></tr>}</tbody></table>
        {a.verdict === "inconclusive" && <p className="ov-muted">Not enough evidence for a verdict. This is not a statement that the item is safe.</p>}
      </section>
      {chain.length > 0 && <section className="ov-section"><header className="ov-section__head"><h2>Redirect chain</h2><span className="ov-muted">JavaScript is never executed</span></header>
        <ol className="chain">{chain.map((h, i) => <li key={i}><span className="mono">{h.status ?? "—"}</span> <span className="mono ov-ellipsis">{h.url}</span>{h.ip && <span className="cell-secondary mono"> · {h.ip}</span>}{h.error && <span className="cell-secondary"> · {h.error}</span>}</li>)}</ol></section>}
      {email && <section className="ov-section"><header className="ov-section__head"><h2>Message headers</h2></header>
        <pre className="code code--evidence">{JSON.stringify({ ...email, received: undefined, live_checks: ev.live_checks }, null, 2)}</pre></section>}
      <details><summary className="ov-muted">All technical evidence</summary><pre className="code code--evidence">{JSON.stringify(ev, null, 2)}</pre></details>
    </div>
  );
}

export function PhishingPage() {
  const { can } = useAuth();
  const qc = useQueryClient();
  const [type, setType] = useState<"url" | "domain" | "email">("url");
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [result, setResult] = useState<Analysis | null>(null);
  const [openId, setOpenId] = useState<string | null>(null);
  const list = useQuery({ queryKey: ["phish-list"], queryFn: () => api<{ items: Analysis[]; verdicts_30d: Record<string, number> }>("/api/v1/phishing/analyses") });
  const opened = useQuery({ queryKey: ["phish", openId], queryFn: () => api<Analysis>(`/api/v1/phishing/analyses/${openId}`), enabled: !!openId });
  async function analyze(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true); setErr(null); setResult(null); setOpenId(null);
    try {
      const r = await api<Analysis>("/api/v1/phishing/analyze", { method: "POST", body: { type, value } });
      setResult(r); qc.invalidateQueries({ queryKey: ["phish-list"] });
    } catch (e2) { setErr(e2 instanceof ApiError ? e2.message : "Analysis failed."); }
    finally { setBusy(false); }
  }
  const shown = result ?? (openId ? opened.data ?? null : null);
  return (
    <>
      <PageHeader title="Phishing Analyzer" description="Analyse a suspicious URL, domain or email headers. Every verdict lists its evidence and confidence." />
      <div className="phish">
        <div className="stack">
          {can("tenant.phishing.analyze") && (
            <form className="phish__form stack" onSubmit={analyze}>
              <nav className="pill-tabs rem-views">{([["url", "URL"], ["domain", "Domain"], ["email", "Email headers"]] as const).map(([k, l]) => (
                <button type="button" key={k} className={type === k ? "pill-tab is-active" : "pill-tab"} onClick={() => setType(k)}>{l}</button>))}</nav>
              {type === "email"
                ? <textarea className="input textarea mono" rows={9} value={value} onChange={(e) => setValue(e.target.value)} placeholder="Paste the full original headers (Received, From, Authentication-Results…)" aria-label="Email headers" />
                : <input className="input mono" value={value} onChange={(e) => setValue(e.target.value)} placeholder={type === "url" ? "https://suspicious.example/login" : "suspicious-domain.example"} aria-label={type} />}
              <div className="row"><button className="btn btn--primary" disabled={busy || value.trim().length < 3}>{busy ? "Analysing…" : "Analyse"}</button>
                <span className="ov-muted">{type === "email" ? "Headers are parsed in memory; only the summary is stored." : "Only public addresses on web ports are contacted; no JavaScript runs."}</span></div>
              {err && <Alert tone="danger">{err}</Alert>}
            </form>
          )}
          {busy && <EmblemLoader />}
          {shown && <AnalysisView a={shown} />}
        </div>
        <aside>
          <section className="ov-section"><header className="ov-section__head"><h2>Recent analyses</h2></header>
            {list.data?.items.length === 0 && <p className="ov-muted">No analyses yet.</p>}
            <ul className="phish__list">{list.data?.items.map((a) => (
              <li key={a.id}><button className={openId === a.id && !result ? "is-active" : ""} onClick={() => { setResult(null); setOpenId(a.id); }}>
                <Verdict v={a.verdict} /><span className="mono ov-ellipsis">{a.subject}</span><span className="ov-muted nowrap">{relTime(a.created_at)}</span></button></li>))}</ul>
          </section>
        </aside>
      </div>
    </>
  );
}

/* ================================================================== cyber news */
interface News {
  id: number; title: string; url: string; source: string; also_reported: { source: string; url: string }[]; summary: string | null; published: string;
  categories: string[]; cve_ids: string[]; actors: string[]; technologies: string[]; severity: number; relevance: number; relevance_reasons: string[]; bookmarked: boolean;
}
const CATS: Record<string, string> = { vulnerability: "Vulnerability", exploit: "Exploit", ransomware: "Ransomware", data_breach: "Data breach", threat_actor: "Threat actor",
  advisory: "Advisory", vendor_update: "Vendor update", malware: "Malware", general: "General" };

export function NewsPage() {
  const qc = useQueryClient();
  const [params, setParams] = useSearchParams();
  const relevant = params.get("relevant") === "1";
  const marked = params.get("bookmarked") === "1";
  const category = params.get("category") ?? "";
  const source = params.get("source") ?? "";
  const search = params.get("q") ?? "";
  const qs = new URLSearchParams({ limit: "60", days: "60", ...(relevant && { relevant: "true" }), ...(marked && { bookmarked: "true" }), ...(category && { category }), ...(source && { source }), ...(search && { q: search }) });
  const q = useQuery({ queryKey: ["news", qs.toString()], queryFn: () => api<{ total: number; items: News[]; sources: string[] }>(`/api/v1/news?${qs}`) });
  const set = (k: string, v: string) => { const n = new URLSearchParams(params); if (v) n.set(k, v); else n.delete(k); setParams(n); };
  async function toggle(n: News) {
    await api(`/api/v1/news/${n.id}/bookmark`, { method: n.bookmarked ? "DELETE" : "POST" });
    qc.invalidateQueries({ queryKey: ["news"] });
  }
  return (
    <>
      <PageHeader title="Cyber News" description="Security news and advisories from public sources, de-duplicated, with related CVEs, actors and technologies and why each item matters to you." />
      <div className="table-toolbar table-toolbar--flat">
        <nav className="pill-tabs rem-views">
          <button className={!relevant && !marked ? "pill-tab is-active" : "pill-tab"} onClick={() => { const n = new URLSearchParams(params); n.delete("relevant"); n.delete("bookmarked"); setParams(n); }}>All</button>
          <button className={relevant ? "pill-tab is-active" : "pill-tab"} onClick={() => set("relevant", relevant ? "" : "1")}>Relevant to you</button>
          <button className={marked ? "pill-tab is-active" : "pill-tab"} onClick={() => set("bookmarked", marked ? "" : "1")}>Bookmarked</button>
        </nav>
        <select className="input input--sm" value={category} onChange={(e) => set("category", e.target.value)} aria-label="Category"><option value="">All categories</option>{Object.entries(CATS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}</select>
        <select className="input input--sm" value={source} onChange={(e) => set("source", e.target.value)} aria-label="Source"><option value="">All sources</option>{q.data?.sources.map((s) => <option key={s}>{s}</option>)}</select>
        <form onSubmit={(e) => { e.preventDefault(); set("q", (e.currentTarget.elements.namedItem("q") as HTMLInputElement).value); }}>
          <input name="q" className="input input--sm" placeholder="Search title or CVE" defaultValue={search} aria-label="Search news" /></form>
        <span className="ov-muted" style={{ marginLeft: "auto" }}>{q.data?.total ?? 0} stories</span>
      </div>
      {q.isLoading ? <EmblemLoader /> : q.data!.items.length === 0 ? (
        <EmptyState title="No stories">{relevant ? "No recent story mentions your CVEs, software or sector's ransomware groups." : "Nothing matches these filters."}</EmptyState>
      ) : (
        <ol className="news">{q.data!.items.map((n) => (
          <li key={n.id} className="news__item">
            <div className="news__meta"><span>{n.source}</span><span>{fmtDate(n.published)}</span>{n.categories.filter((c) => c !== "general").map((c) => <span key={c} className="tag">{CATS[c] ?? c}</span>)}
              {n.severity >= 60 && <span className="tag tag--hot">High impact</span>}</div>
            <a className="news__title" href={n.url} {...ext}>{n.title}</a>
            {n.summary && <p className="news__summary">{n.summary}</p>}
            {n.relevance_reasons.length > 0 && <p className="news__why">{n.relevance_reasons.join(" · ")}</p>}
            <div className="news__links">
              {n.cve_ids.map((c) => <a key={c} className="mono" href={`https://nvd.nist.gov/vuln/detail/${c}`} {...ext}>{c}</a>)}
              {n.actors.map((a) => <span key={a} className="tag">{a}</span>)}
              {n.technologies.map((t) => <span key={t} className="tag tag--plain">{t}</span>)}
              {n.also_reported.length > 0 && <span className="ov-muted">Also: {n.also_reported.map((x, i) => <a key={x.url} href={x.url} {...ext}>{i > 0 ? ", " : ""}{x.source}</a>)}</span>}
              <button className="btn btn--ghost btn--sm news__mark" onClick={() => toggle(n)} aria-label={n.bookmarked ? "Remove bookmark" : "Bookmark"}>
                {n.bookmarked ? <BookmarkCheck size={15} /> : <Bookmark size={15} />}</button>
            </div>
          </li>))}</ol>
      )}
    </>
  );
}
