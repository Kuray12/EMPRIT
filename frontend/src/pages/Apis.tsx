import { useState } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { Workflow } from "lucide-react";
import { api } from "../api/client";
import { EmblemLoader } from "../components/Brand";
import { EmptyState, PageHeader, relTime } from "../components/Ui";

interface ApiRow {
  id: string; base: string; api_type: string; spec_url: string | null; title: string | null; api_version: string | null;
  security_schemes: string[] | null; introspection: boolean | null; documented: number | null; undocumented: number | null;
  endpoints: number; unauthenticated_endpoints: number; open_findings: number; risk_score: number | null; last_seen: string;
}
interface Endpoint { method: string; path: string; source: string; documented: boolean; auth_required: boolean | null; spec_requires_auth: boolean | null; last_status: number | null; version: string | null }

const TYPE_LABEL: Record<string, string> = { rest: "REST", graphql: "GraphQL", soap: "SOAP" };

function Endpoints({ api: a, onClose }: { api: ApiRow; onClose: () => void }) {
  const q = useQuery({ queryKey: ["api-endpoints", a.id], queryFn: () => api<{ items: Endpoint[] }>(`/api/v1/apis/${a.id}/endpoints`) });
  return (
    <div className="drawer drawer--wide" role="dialog" aria-label={a.base}>
      <div className="drawer__head"><div><h2 className="mono">{a.base}</h2><div className="cell-secondary">{TYPE_LABEL[a.api_type] ?? a.api_type}{a.title ? ` · ${a.title}` : ""}{a.api_version ? ` · v${a.api_version}` : ""}</div></div><button className="btn btn--ghost" onClick={onClose}>Close</button></div>
      <div className="drawer__body stack">
        <dl className="kv">
          <dt>Specification</dt><dd className="mono">{a.spec_url ?? "none published"}</dd>
          <dt>Security schemes</dt><dd>{a.security_schemes?.length ? a.security_schemes.join(", ") : "none declared"}</dd>
          {a.api_type === "graphql" && <><dt>Introspection</dt><dd>{a.introspection ? "enabled" : "disabled"}</dd></>}
        </dl>
        <p className="ov-muted">Assessment is unauthenticated: GET requests to operations without path parameters, and GraphQL introspection. Object-level authorisation (BOLA) and business-logic testing require authorised test accounts and are not performed.</p>
        {!q.data ? <EmblemLoader /> : (
          <table className="data">
            <thead><tr><th>Method</th><th>Path</th><th>Source</th><th>Documented</th><th>Unauthenticated response</th></tr></thead>
            <tbody>{q.data.items.map((e) => (
              <tr key={`${e.method} ${e.path}`}>
                <td className="mono">{e.method}</td>
                <td className="mono">{e.path}</td>
                <td className="cell-secondary">{e.source}</td>
                <td>{e.documented ? "yes" : <span className="mark mark--bad">no (shadow)</span>}</td>
                <td className="nowrap">{e.auth_required === null ? <span className="subtle">not probed</span>
                  : e.auth_required ? <span className="mark mark--ok">{e.last_status} · auth required</span>
                  : e.spec_requires_auth === false ? <span className="cell-secondary">{e.last_status} · public by specification</span>
                  : e.spec_requires_auth ? <span className="mark mark--bad">{e.last_status} · auth documented but not enforced</span>
                  : <span className="mark mark--bad">{e.last_status} · open</span>}</td>
              </tr>
            ))}</tbody>
          </table>
        )}
      </div>
    </div>
  );
}

export function ApisPage() {
  const q = useQuery({ queryKey: ["apis"], queryFn: () => api<{ items: ApiRow[] }>("/api/v1/apis") });
  const [open, setOpen] = useState<ApiRow | null>(null);
  return (
    <>
      <PageHeader title="API Security" description="REST, GraphQL and SOAP APIs discovered from specifications, endpoints and client JavaScript, with OWASP API Top 10 indicators." />
      {q.isLoading ? <EmblemLoader /> : q.data!.items.length === 0 ? (
        <EmptyState icon={<Workflow size={22} />} title="No APIs discovered yet">Run an API Security Audit or Full Security Audit on verified targets.</EmptyState>
      ) : (
        <table className="data">
          <thead><tr><th>API</th><th>Type</th><th>Specification</th><th>Endpoints</th><th>Undocumented</th><th>Open without auth</th><th>Findings</th><th>Last seen</th></tr></thead>
          <tbody>{q.data!.items.map((a) => (
            <tr key={a.id} className="clickable" onClick={() => setOpen(a)}>
              <td className="mono cell-primary">{a.base}</td>
              <td>{TYPE_LABEL[a.api_type] ?? a.api_type}{a.api_type === "graphql" && a.introspection ? <span className="mark mark--bad"> · introspection</span> : null}</td>
              <td className="cell-secondary">{a.spec_url ? (a.title ?? "published") : "—"}</td>
              <td className="mono">{a.endpoints}</td>
              <td className="mono">{a.undocumented ? <span className="mark mark--bad">{a.undocumented}</span> : 0}</td>
              <td className="mono">{a.unauthenticated_endpoints ? <span className="mark mark--bad">{a.unauthenticated_endpoints}</span> : 0}</td>
              <td>{a.open_findings ? <Link to={`/findings?asset=${a.id}`} onClick={(e) => e.stopPropagation()}>{a.open_findings}</Link> : <span className="subtle">0</span>}</td>
              <td className="cell-secondary nowrap">{relTime(a.last_seen)}</td>
            </tr>
          ))}</tbody>
        </table>
      )}
      {open && <Endpoints api={open} onClose={() => setOpen(null)} />}
    </>
  );
}
