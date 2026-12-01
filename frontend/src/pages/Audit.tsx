import { useState, type FormEvent } from "react";
import { useInfiniteQuery } from "@tanstack/react-query";
import { Download, ScrollText, ShieldCheck } from "lucide-react";
import { api, ApiError, download } from "../api/client";
import type { AuditEvent } from "../api/types";
import { useAuth } from "../auth/AuthProvider";
import { EmblemLoader } from "../components/Brand";
import { Alert, Badge, EmptyState, PageHeader, Panel, fmtDate } from "../components/Ui";

type Filters = { action: string; actor: string; result: string; since: string; until: string };
const EMPTY: Filters = { action: "", actor: "", result: "", since: "", until: "" };

function toQuery(f: Filters): URLSearchParams {
  const q = new URLSearchParams();
  if (f.action) q.set("action", f.action);
  if (f.actor) q.set("actor", f.actor);
  if (f.result) q.set("result", f.result);
  if (f.since) q.set("since", new Date(f.since).toISOString());
  if (f.until) q.set("until", new Date(f.until).toISOString());
  return q;
}

function EventDrawer({ e, onClose }: { e: AuditEvent; onClose: () => void }) {
  return (
    <div className="drawer" role="dialog" aria-label="Audit event">
      <div className="drawer__head"><div><h2 className="mono">{e.action}</h2><div className="cell-secondary">{fmtDate(e.occurred_at)}</div></div><button className="btn btn--ghost" onClick={onClose}>Close</button></div>
      <div className="drawer__body stack">
        <dl className="kv">
          <dt>Event ID</dt><dd className="mono">{e.event_id}</dd>
          <dt>Result</dt><dd><Badge tone={e.result === "success" ? "success" : e.result === "denied" ? "danger" : "warning"}>{e.result}</Badge></dd>
          <dt>Actor</dt><dd>{e.actor_email ?? "system"} <span className="subtle">({e.actor_role ?? "—"})</span></dd>
          <dt>Tenant</dt><dd className="mono">{e.tenant_id ?? "platform"}</dd>
          <dt>Target</dt><dd>{e.target_type ?? "—"} <span className="mono subtle">{e.target_id}</span></dd>
          <dt>Source IP</dt><dd className="mono">{e.source_ip ?? "—"}</dd>
          <dt>User agent</dt><dd className="cell-secondary">{e.user_agent ?? "—"}</dd>
          <dt>Correlation</dt><dd className="mono">{e.correlation_id ?? "—"}</dd>
        </dl>
        {e.before && <div><h3 style={{ marginBottom: 6 }}>Before</h3><pre className="diff">{JSON.stringify(e.before, null, 2)}</pre></div>}
        {e.after && <div><h3 style={{ marginBottom: 6 }}>After</h3><pre className="diff">{JSON.stringify(e.after, null, 2)}</pre></div>}
        {Object.keys(e.metadata ?? {}).length > 0 && <div><h3 style={{ marginBottom: 6 }}>Metadata</h3><pre className="diff">{JSON.stringify(e.metadata, null, 2)}</pre></div>}
        <div><h3 style={{ marginBottom: 6 }}>Integrity</h3><pre className="diff">{`prev  ${e.prev_hash}\nhash  ${e.hash}`}</pre></div>
      </div>
    </div>
  );
}

export function AuditPage() {
  const { can } = useAuth();
  const [draft, setDraft] = useState<Filters>(EMPTY);
  const [filters, setFilters] = useState<Filters>(EMPTY);
  const [selected, setSelected] = useState<AuditEvent | null>(null);
  const [verify, setVerify] = useState<{ valid: boolean; checked: number; first_invalid_id: number | null } | null>(null);
  const [error, setError] = useState<string | null>(null);

  const q = useInfiniteQuery({
    queryKey: ["audit", filters],
    initialPageParam: null as number | null,
    queryFn: ({ pageParam }) => {
      const qs = toQuery(filters);
      qs.set("limit", "100");
      if (pageParam) qs.set("before_id", String(pageParam));
      return api<{ items: AuditEvent[]; next_before_id: number | null }>(`/api/v1/audit-events?${qs}`);
    },
    getNextPageParam: (last) => last.next_before_id,
  });
  const rows = q.data?.pages.flatMap((p) => p.items) ?? [];

  async function runVerify() {
    setError(null);
    try { setVerify(await api("/api/v1/audit-events/verify", { method: "POST" })); }
    catch (e) { setError(e instanceof ApiError ? e.message : "Verification failed."); }
  }
  async function exportAs(format: "csv" | "json" | "pdf") {
    setError(null);
    const qs = toQuery(filters);
    if (format !== "pdf") qs.set("format", format);
    try { await download(format === "pdf" ? `/api/v1/audit-events/export-pdf?${qs}` : `/api/v1/audit-events/export?${qs}`); }
    catch (e) { setError(e instanceof ApiError ? e.message : "Export failed."); }
  }

  return (
    <>
      <PageHeader crumbs={["Operations", "Audit & Activity Logs"]} title="Audit & Activity Logs"
        description="Append-only, hash-chained record of security-relevant activity. Viewing and exporting this log is itself audited."
        actions={<>
          {can("platform.audit.read") && <button className="btn" onClick={runVerify}><ShieldCheck size={15} /> Verify integrity</button>}
          <button className="btn" onClick={() => exportAs("csv")}><Download size={15} /> CSV</button>
          <button className="btn" onClick={() => exportAs("json")}><Download size={15} /> JSON</button>
          <button className="btn" onClick={() => exportAs("pdf")}><Download size={15} /> PDF</button>
        </>} />
      {error && <Alert tone="danger">{error}</Alert>}
      {verify && (verify.valid
        ? <Alert tone="success">Hash chain intact — {verify.checked.toLocaleString()} events verified.</Alert>
        : <Alert tone="danger">Hash chain broken at event #{verify.first_invalid_id} after {verify.checked.toLocaleString()} events. Treat the log as tampered and investigate database access.</Alert>)}
      <Panel flush>
        <form className="table-toolbar" onSubmit={(e: FormEvent) => { e.preventDefault(); setFilters(draft); }}>
          <input className="input input--sm mono" placeholder="Action prefix, e.g. auth.login" value={draft.action} onChange={(e) => setDraft({ ...draft, action: e.target.value.toLowerCase() })} aria-label="Action" />
          <input className="input input--sm" placeholder="Actor email" value={draft.actor} onChange={(e) => setDraft({ ...draft, actor: e.target.value })} aria-label="Actor" />
          <select className="input input--sm" value={draft.result} onChange={(e) => setDraft({ ...draft, result: e.target.value })} aria-label="Result">
            <option value="">Any result</option><option value="success">Success</option><option value="failure">Failure</option><option value="denied">Denied</option>
          </select>
          <input className="input input--sm" type="datetime-local" value={draft.since} onChange={(e) => setDraft({ ...draft, since: e.target.value })} aria-label="From" />
          <input className="input input--sm" type="datetime-local" value={draft.until} onChange={(e) => setDraft({ ...draft, until: e.target.value })} aria-label="Until" />
          <button className="btn">Apply</button>
          <button type="button" className="btn btn--ghost" onClick={() => { setDraft(EMPTY); setFilters(EMPTY); }}>Reset</button>
        </form>
        {q.isLoading ? <EmblemLoader /> : q.error ? <div className="panel__body"><Alert tone="danger">{(q.error as Error).message}</Alert></div> :
          rows.length === 0 ? <EmptyState icon={<ScrollText size={22} />} title="No events match these filters" /> : (
            <div className="table-wrap">
              <table className="data">
                <thead><tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>Result</th><th>Source IP</th></tr></thead>
                <tbody>
                  {rows.map((e) => (
                    <tr key={e.id} className="clickable" onClick={() => setSelected(e)}>
                      <td className="nowrap cell-secondary">{fmtDate(e.occurred_at)}</td>
                      <td><div className="cell-primary">{e.actor_email ?? "system"}</div><div className="cell-secondary">{e.actor_role ?? ""}</div></td>
                      <td className="mono">{e.action}</td>
                      <td className="cell-secondary">{e.target_type ?? "—"}</td>
                      <td><Badge tone={e.result === "success" ? "success" : e.result === "denied" ? "danger" : "warning"}>{e.result}</Badge></td>
                      <td className="mono cell-secondary">{e.source_ip ?? "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        {q.hasNextPage && <div className="table-footer"><span>{rows.length} events loaded</span><button className="btn" onClick={() => q.fetchNextPage()} disabled={q.isFetchingNextPage}>Load more</button></div>}
      </Panel>
      {selected && <EventDrawer e={selected} onClose={() => setSelected(null)} />}
    </>
  );
}
