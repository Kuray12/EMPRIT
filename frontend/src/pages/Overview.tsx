import type { ReactNode } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { ArrowUpRight } from "lucide-react";
import { api } from "../api/client";
import { EmblemLoader } from "../components/Brand";
import { Alert, PageHeader, fmtDate, relTime } from "../components/Ui";
import { FindingStatus, SEVERITIES, Sev } from "../components/Asm";
import { VStatus } from "./Vulnerabilities";
import { ImprovementCard, RatingCard, type ImprovementSummary, type RatingSummary } from "./Posture";

interface Identity {
  users_total: number; users_active: number; users_pending: number; users_suspended: number;
  active_with_mfa: number; company_admins: number; security_analysts: number; mfa_coverage_pct: number | null;
}
interface ActivityRow { id: number; occurred_at: string; actor_email: string | null; action: string; result: string; target_type: string | null }
type Rating = RatingSummary;
interface Exposure {
  last_scan_at: string | null; assets_total: number; internet_facing: number; exposed_services: number;
  apis: number | null; confirmed_vulnerabilities: number | null; open_by_severity: Record<string, number>;
  unresolved: number; critical_high: number; new_findings_7d: number; reopened: number; changes_7d: Record<string, number>;
  potentially_affected?: number;
  threat_highlights?: { intel_loaded: boolean;
    ransomware_in_sector?: { sector: string; groups: { group: string; claims: number }[] };
    ransomware_claims?: number;
    brand_alerts?: { id: string; domain: string; risk: string; first_seen: string }[];
    phishing_30d?: Record<string, number>;
    news?: { id: number; title: string; url: string; source: string; published: string; relevance: number; relevance_reasons: string[]; severity: number }[];
    kev_affecting_you: { finding_id: string; cve_id: string; name: string | null; added: string | null; ransomware_use: string | null; vuln_status: string | null }[];
    new_critical_cves: { finding_id: string; cve_id: string; published: string | null; cvss: number | null; vuln_status: string | null }[] };
  recent_findings: { id: string; ref: string; title: string; severity: string; asset: string; source: string; first_seen: string; status: string; validation: string }[];
}
interface OverviewData {
  exposure?: Exposure;
  scope: "tenant" | "platform";
  tenant?: { id: string; name: string; industry: string | null };
  tenants?: { total: number; active: number; suspended: number };
  security_rating: Rating;
  improvement?: ImprovementSummary;
  identity_posture: Identity | null;
  recent_activity: ActivityRow[] | null;
}


/** Dashboard sections from the product spec that need engines not yet deployed. */
const PENDING: [string, string, number][] = [
  ["Ransomware and brand intelligence", "Ransomware groups, campaigns and brand impersonation relevant to you", 5],
  ["Security posture trend", "Rating history over 7 / 30 / 90 days", 6],
  ["Security improvement plan", "Prioritised remediation actions", 6],
];

const CHANGE_LABEL: [string, string][] = [["new", "New assets"], ["removed", "No longer observed"], ["changed", "Changed"], ["reappeared", "Reappeared"]];

function ExposureBlock({ e }: { e: Exposure }) {
  if (!e.last_scan_at && e.assets_total === 0) {
    return (
      <div className="ov-empty">
        <p>No scan has completed yet. Add your domains and IP ranges, prove ownership, then run a Full Security Audit.</p>
        <div className="row"><Link className="btn btn--primary" to="/scope">Set up scope</Link><Link className="btn" to="/scans">Scans</Link></div>
      </div>
    );
  }
  const max = Math.max(1, ...SEVERITIES.map((s) => e.open_by_severity[s] ?? 0));
  return (
    <>
      <div className="ov-stats">
        <Stat label="Assets" value={e.assets_total} to="/assets" />
        <Stat label="Internet-facing" value={e.internet_facing} to="/assets?kind=ip" />
        <Stat label="Exposed services" value={e.exposed_services} to="/assets?kind=service" />
        <Stat label="APIs" value={e.apis ?? 0} to="/api-security" />
        <Stat label="Confirmed vulnerabilities" value={e.confirmed_vulnerabilities ?? 0} to="/vulnerability-intel?vstatus=confirmed_vulnerable" note={e.potentially_affected ? `+${e.potentially_affected} potential` : undefined} />
        <Stat label="Critical & high" value={e.critical_high} to="/findings?severity=critical,high" />
        <Stat label="Unresolved findings" value={e.unresolved} to="/findings" />
        <Stat label="New (7 days)" value={e.new_findings_7d} to="/findings?status=open" />
        <Stat label="Reopened" value={e.reopened} to="/findings?status=reopened" />
      </div>
      <div className="ov-split ov-split--even" style={{ marginTop: 28 }}>
        <div>
          <div className="ov-label">Risk distribution · unresolved</div>
          <ul className="dist">
            {SEVERITIES.map((s) => (
              <li key={s}>
                <Link to={`/findings?severity=${s}`} className="dist__row">
                  <span className="dist__label"><Sev s={s} /></span>
                  <span className="dist__bar"><span className={`dist__fill sev-bg--${s}`} style={{ width: `${((e.open_by_severity[s] ?? 0) / max) * 100}%` }} /></span>
                  <span className="dist__n">{e.open_by_severity[s] ?? 0}</span>
                </Link>
              </li>
            ))}
          </ul>
        </div>
        <div>
          <div className="ov-label">Attack surface changes · 7 days</div>
          <table className="ov-table">
            <tbody>
              {CHANGE_LABEL.map(([k, l]) => (
                <tr key={k}><td><Link className="plain-link" to="/asm">{l}</Link></td><td className="num">{e.changes_7d[k] ?? 0}</td></tr>
              ))}
            </tbody>
          </table>
          <p className="ov-muted" style={{ marginTop: 10 }}>Last completed scan {relTime(e.last_scan_at)}.</p>
        </div>
      </div>
    </>
  );
}

function Section({ title, aside, children }: { title: string; aside?: ReactNode; children: ReactNode }) {
  return (
    <section className="ov-section">
      <header className="ov-section__head">
        <h2>{title}</h2>
        {aside}
      </header>
      {children}
    </section>
  );
}

function Stat({ label, value, to, note }: { label: string; value: number | string; to?: string; note?: string }) {
  const body = (
    <>
      <span className="ov-stat__value">{value}</span>
      <span className="ov-stat__label">{label}</span>
      {note && <span className="ov-muted">{note}</span>}
    </>
  );
  return to ? <Link className="ov-stat" to={to}>{body}</Link> : <div className="ov-stat">{body}</div>;
}

export function OverviewPage() {
  const [params] = useSearchParams();
  const tenantParam = params.get("tenant");
  const q = useQuery({ queryKey: ["overview", tenantParam], queryFn: () => api<OverviewData>(`/api/v1/overview${tenantParam ? `?tenant_id=${tenantParam}` : ""}`) });
  const d = q.data;
  const subtitle = d?.scope === "platform" ? "All organizations on this installation" : d?.tenant ? `${d.tenant.name}${d.tenant.industry ? ` · ${d.tenant.industry}` : ""}` : undefined;

  return (
    <div className="overview">
      <PageHeader title="Security Overview" description={subtitle}
        actions={tenantParam ? <span className="row">
          <Link className="btn" to={`/findings?tenant=${tenantParam}&status=active`}>Open issues</Link>
          <Link className="btn btn--ghost" to="/">All organizations</Link></span> : undefined} />
      {q.isLoading && <EmblemLoader label="Loading overview" />}
      {q.error && <Alert tone="danger">{(q.error as Error).message}</Alert>}
      {d && (
        <>
          <Section title="Security rating">
            <RatingCard r={d.security_rating} tenantId={tenantParam} />
          </Section>

          {d.improvement && (
            <Section title="Security improvement plan" aside={<Link className="ov-link" to="/improvement-plan">Full plan <ArrowUpRight size={13} aria-hidden /></Link>}>
              <ImprovementCard p={d.improvement} tenantId={tenantParam} />
            </Section>
          )}

          {d.exposure && (
            <Section title="Exposure" aside={d.exposure.last_scan_at ? <span className="ov-muted">as of {fmtDate(d.exposure.last_scan_at)}</span> : undefined}>
              <ExposureBlock e={d.exposure} />
            </Section>
          )}

          {d.exposure && d.exposure.recent_findings.length > 0 && (
            <Section title="Recent findings" aside={<Link className="ov-link" to="/findings">All findings <ArrowUpRight size={13} aria-hidden /></Link>}>
              <table className="data data--plain">
                <thead><tr><th>ID</th><th>Finding</th><th>Severity</th><th>Asset</th><th>Source</th><th>First detected</th><th>Status</th><th>Validation</th></tr></thead>
                <tbody>
                  {d.exposure.recent_findings.map((f) => (
                    <tr key={f.id}>
                      <td className="mono cell-secondary nowrap">{f.ref}</td>
                      <td><Link className="plain-link cell-primary" to={`/findings/${f.id}`}>{f.title}</Link></td>
                      <td><Sev s={f.severity} /></td>
                      <td className="mono cell-secondary ov-ellipsis">{f.asset}</td>
                      <td className="cell-secondary nowrap">{f.source}</td>
                      <td className="cell-secondary nowrap">{relTime(f.first_seen)}</td>
                      <td><FindingStatus s={f.status} /></td>
                      <td className="cell-secondary nowrap">{f.validation === "verified" ? "Verified fixed" : "Not yet validated"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Section>
          )}

          {d.exposure?.threat_highlights && (
            <Section title="Threat intelligence" aside={<Link className="ov-link" to="/vulnerability-intel">Vulnerability intelligence <ArrowUpRight size={13} aria-hidden /></Link>}>
              {!d.exposure.threat_highlights.intel_loaded ? <p className="ov-muted">Intelligence feeds have not synchronised yet.</p> : (
                <div className="ov-split ov-split--even">
                  <div>
                    <div className="ov-label">Known-exploited CVEs affecting your assets</div>
                    {d.exposure.threat_highlights.kev_affecting_you.length === 0 ? <p className="ov-muted">None of your identified software matches a CISA KEV entry.</p> : (
                      <table className="ov-table"><tbody>{d.exposure.threat_highlights.kev_affecting_you.map((k) => (
                        <tr key={k.finding_id}><td className="mono nowrap"><Link className="plain-link" to={`/findings/${k.finding_id}`}>{k.cve_id}</Link></td>
                          <td className="ov-muted">{k.name}{k.ransomware_use === "Known" ? " · ransomware" : ""}</td><td className="num"><VStatus s={k.vuln_status} /></td></tr>
                      ))}</tbody></table>
                    )}
                  </div>
                  <div>
                    <div className="ov-label">New high/critical CVEs (30 days) for your software</div>
                    {d.exposure.threat_highlights.new_critical_cves.length === 0 ? <p className="ov-muted">No recently published high or critical CVE matches your software.</p> : (
                      <table className="ov-table"><tbody>{d.exposure.threat_highlights.new_critical_cves.map((c) => (
                        <tr key={c.finding_id}><td className="mono nowrap"><Link className="plain-link" to={`/findings/${c.finding_id}`}>{c.cve_id}</Link></td>
                          <td className="ov-muted mono">CVSS {c.cvss ?? "—"}</td><td className="num"><VStatus s={c.vuln_status} /></td></tr>
                      ))}</tbody></table>
                    )}
                  </div>
                </div>
              )}
              <ThreatExtra t={d.exposure.threat_highlights} />
            </Section>
          )}

          {(d.tenants || d.identity_posture) && (
            <Section title={d.scope === "platform" ? "Platform" : "Access"}>
              <div className="ov-stats">
                {d.tenants && <>
                  <Stat label="Organizations" value={d.tenants.total} to="/organization" />
                  <Stat label="Suspended organizations" value={d.tenants.suspended} to="/organization?status=suspended" />
                </>}
                {d.identity_posture && <>
                  <Stat label="Active users" value={d.identity_posture.users_active} to="/users?status=active" />
                  <Stat label="Pending activation" value={d.identity_posture.users_pending} to="/users?status=pending_activation" />
                  <Stat label="Suspended users" value={d.identity_posture.users_suspended} to="/users?status=suspended" />
                  <Stat label="MFA coverage" value={d.identity_posture.mfa_coverage_pct === null ? "—" : `${d.identity_posture.mfa_coverage_pct}%`} note="of active users" />
                </>}
              </div>
            </Section>
          )}

          <div className="ov-split">
            {d.recent_activity && (
              <Section title="Recent activity" aside={<Link className="ov-link" to="/audit">Audit log <ArrowUpRight size={13} aria-hidden /></Link>}>
                {d.recent_activity.length === 0 ? <p className="ov-muted">No activity recorded yet.</p> : (
                  <table className="ov-table">
                    <tbody>
                      {d.recent_activity.map((r) => (
                        <tr key={r.id}>
                          <td className="ov-muted nowrap">{relTime(r.occurred_at)}</td>
                          <td className="mono">{r.action}</td>
                          <td className="ov-muted ov-ellipsis">{r.actor_email ?? "system"}</td>
                          <td className={`ov-result ov-result--${r.result}`}>{r.result}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </Section>
            )}

            <Section title="Awaiting data">
              <p className="ov-muted ov-intro">Delivered by later phases. Nothing is estimated in the meantime.</p>
              <table className="ov-table">
                <tbody>
                  {PENDING.map(([name, desc, phase]) => (
                    <tr key={name}>
                      <td><div>{name}</div><div className="ov-muted">{desc}</div></td>
                      <td className="ov-muted nowrap num">Phase {phase}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </Section>
          </div>
        </>
      )}
    </div>
  );
}


type TH = NonNullable<Exposure["threat_highlights"]>;

function ThreatExtra({ t }: { t: TH }) {
  const phish = t.phishing_30d ?? {};
  const flagged = (phish.malicious ?? 0) + (phish.suspicious ?? 0) + (phish.potentially_malicious ?? 0);
  return (
    <div className="ov-split ov-split--even ov-split--top">
      <div>
        <div className="ov-label">Ransomware{t.ransomware_in_sector ? ` · most active against ${t.ransomware_in_sector.sector} (30 days)` : ""}</div>
        {(t.ransomware_claims ?? 0) > 0 && <p><Link className="plain-link sev-text--critical" to="/findings?category=ransomware">Your organization is named in {t.ransomware_claims} leak-site claim(s) — verify</Link></p>}
        {!t.ransomware_in_sector ? <p className="ov-muted">Set the sector in the threat profile to see groups targeting organizations like yours.</p>
          : t.ransomware_in_sector.groups.length === 0 ? <p className="ov-muted">No claims in your sector in the last 30 days.</p>
          : <table className="ov-table"><tbody>{t.ransomware_in_sector.groups.map((g) => (
              <tr key={g.group}><td><Link className="plain-link" to="/ransomware">{g.group}</Link></td><td className="num mono">{g.claims}</td></tr>))}</tbody></table>}
        <div className="ov-label" style={{ marginTop: 16 }}>Brand impersonation and phishing</div>
        {(t.brand_alerts ?? []).length === 0 ? <p className="ov-muted">No high or medium-risk look-alike domains open.</p>
          : <table className="ov-table"><tbody>{t.brand_alerts!.map((b) => (
              <tr key={b.id}><td className="mono"><Link className="plain-link" to="/brand">{b.domain}</Link></td><td className="num"><span className={`brisk brisk--${b.risk}`}>{b.risk}</span></td></tr>))}</tbody></table>}
        <p className="ov-muted">{flagged ? `${flagged} analysed item(s) flagged in the Phishing Analyzer (30 days).` : "No phishing analyses flagged in the last 30 days."}</p>
      </div>
      <div>
        <div className="ov-label">Security news · most relevant this week</div>
        {(t.news ?? []).length === 0 ? <p className="ov-muted">News feeds have not synchronised yet.</p> : (
          <ul className="ov-news">{t.news!.map((n) => (
            <li key={n.id}><a href={n.url} target="_blank" rel="noreferrer noopener">{n.title}</a>
              <span className="ov-muted">{n.source} · {relTime(n.published)}{n.relevance_reasons[0] ? ` · ${n.relevance_reasons[0]}` : ""}</span></li>))}</ul>
        )}
        <Link className="ov-link" to="/news">All news <ArrowUpRight size={13} aria-hidden /></Link>
      </div>
    </div>
  );
}
