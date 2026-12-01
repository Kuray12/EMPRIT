import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "../api/client";
import { KindLabel } from "../components/Asm";
import { EmblemLoader } from "../components/Brand";
import { PageHeader, relTime } from "../components/Ui";
import { ChangesPage } from "./Assets";

interface Summary {
  overall: { score: number; basis: string };
  categories: Record<string, { score: number; open: Record<string, number> }>;
  weights: Record<string, number>;
  top_assets: { id: string; kind: string; value: string; risk_score: number }[];
  shadow_it: { id: string; value: string; first_seen: string; discovered_via: string | null; provider: string | null; resolves: boolean | null }[];
  third_parties: { provider: string; type: string | null; assets: { id: string; kind: string; value: string; evidence: string | null }[] }[];
  related_domains: { domain: string; related: string[] }[];
  portals: { id: string; endpoint: string; remote_access: string[] | null; admin_interface: string | null }[];
}

const CAT_LABEL: Record<string, string> = { network: "Network exposure", web: "Web applications", dns_tls: "DNS & TLS", email: "Email security" };

function level(score: number): string {
  return score >= 60 ? "severe" : score >= 30 ? "elevated" : score > 0 ? "low" : "none";
}

function RiskMeter({ score }: { score: number }) {
  return (
    <span className={`risk risk--${level(score)}`} title={`${score} / 100`}>
      <span className="risk__bar"><span style={{ width: `${score}%` }} /></span>
      <span className="risk__n">{score}</span>
    </span>
  );
}

export function MonitoringPage() {
  const q = useQuery({ queryKey: ["attack-surface"], queryFn: () => api<Summary>("/api/v1/assets/attack-surface") });
  if (q.isLoading) return <EmblemLoader />;
  const s = q.data!;
  const w = s.weights;

  return (
    <>
      <PageHeader title="Attack Surface Monitoring" description="Exposure risk, unmanaged and third-party infrastructure, and how the surface changes between scans." />

      <section className="ov-section">
        <header className="ov-section__head"><h2>Exposure risk</h2><span className="ov-muted">0 = no known open issues · 100 = severe · not the Security Rating</span></header>
        <div className="ov-split ov-split--even">
          <div>
            <div className="ov-label">Overall ASM exposure</div>
            <div className={`ov-rating__value risk-text--${level(s.overall.score)}`}>{s.overall.score}</div>
            <p className="ov-rating__note">{s.overall.basis}. Each unresolved finding adds points by severity (critical {w.critical}, high {w.high}, medium {w.medium}, low {w.low}), capped at 100 per category.</p>
          </div>
          <table className="ov-table">
            <tbody>
              {Object.entries(s.categories).map(([k, v]) => (
                <tr key={k}>
                  <td>{CAT_LABEL[k] ?? k}</td>
                  <td className="ov-muted nowrap">{Object.entries(v.open).filter(([, n]) => n).map(([sev, n]) => `${n} ${sev}`).join(" · ") || "no open findings"}</td>
                  <td className="num" style={{ width: 160 }}><RiskMeter score={v.score} /></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <div className="ov-split ov-split--even">
        <section className="ov-section">
          <header className="ov-section__head"><h2>Highest-risk assets</h2><Link className="ov-link" to="/assets?sort=risk">All assets</Link></header>
          {s.top_assets.length === 0 ? <p className="ov-muted">No asset has open findings.</p> : (
            <table className="ov-table"><tbody>{s.top_assets.map((a) => (
              <tr key={a.id}><td className="mono"><Link className="plain-link" to={`/assets?focus=${a.id}`}>{a.value}</Link></td><td><KindLabel k={a.kind} /></td><td className="num" style={{ width: 160 }}><RiskMeter score={a.risk_score} /></td></tr>
            ))}</tbody></table>
          )}
        </section>
        <section className="ov-section">
          <header className="ov-section__head"><h2>Login & admin portals</h2></header>
          {s.portals.length === 0 ? <p className="ov-muted">No remote-access, SSO or administrative portals detected on assessed endpoints.</p> : (
            <table className="ov-table"><tbody>{s.portals.map((p) => (
              <tr key={p.id}><td className="mono">{p.endpoint}</td><td>{[...(p.remote_access ?? []), p.admin_interface].filter(Boolean).join(", ")}</td></tr>
            ))}</tbody></table>
          )}
        </section>
      </div>

      <div className="ov-split ov-split--even">
        <section className="ov-section">
          <header className="ov-section__head"><h2>Recently discovered hosts</h2><span className="ov-muted">last 30 days · possible shadow IT</span></header>
          {s.shadow_it.length === 0 ? <p className="ov-muted">No new subdomains discovered in the last 30 days.</p> : (
            <table className="ov-table"><tbody>{s.shadow_it.map((h) => (
              <tr key={h.id}>
                <td className="mono"><Link className="plain-link" to={`/assets?focus=${h.id}`}>{h.value}</Link></td>
                <td className="ov-muted">{h.discovered_via ?? "—"}{h.provider ? ` · ${h.provider}` : ""}{h.resolves === false ? " · does not resolve" : ""}</td>
                <td className="ov-muted num nowrap">{relTime(h.first_seen)}</td>
              </tr>
            ))}</tbody></table>
          )}
        </section>
        <section className="ov-section">
          <header className="ov-section__head"><h2>Third-party & cloud hosting</h2></header>
          {s.third_parties.length === 0 ? <p className="ov-muted">No assets attributed to cloud, CDN or SaaS providers yet. Attribution comes from CNAME targets and RDAP network owners.</p> : (
            <table className="ov-table"><tbody>{s.third_parties.map((p) => (
              <tr key={p.provider}>
                <td>{p.provider}<div className="ov-muted">{p.type?.replace("_", " ")}</div></td>
                <td className="mono ov-muted">{p.assets.slice(0, 4).map((a) => a.value).join(", ")}{p.assets.length > 4 ? ` +${p.assets.length - 4}` : ""}</td>
                <td className="num">{p.assets.length}</td>
              </tr>
            ))}</tbody></table>
          )}
        </section>
      </div>

      {s.related_domains.length > 0 && (
        <section className="ov-section">
          <header className="ov-section__head"><h2>Related domains</h2><span className="ov-muted">seen on the same certificates · inferred, never scanned</span></header>
          <table className="ov-table"><tbody>{s.related_domains.map((r) => (
            <tr key={r.domain}><td className="mono nowrap">{r.domain}</td><td className="mono ov-muted">{r.related.slice(0, 30).join(", ")}{r.related.length > 30 ? ` +${r.related.length - 30}` : ""}</td></tr>
          ))}</tbody></table>
          <p className="ov-muted" style={{ marginTop: 10 }}>Add a related domain to Scope and verify it before it can be assessed.</p>
        </section>
      )}

      <ChangesPage embedded />
    </>
  );
}
