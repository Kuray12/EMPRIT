import { useState, type FormEvent } from "react";
import { useQueryClient, useQuery } from "@tanstack/react-query";
import { Copy, Plus } from "lucide-react";
import { api, ApiError } from "../api/client";
import { useAuth } from "../auth/AuthProvider";
import { useIsPlatformView } from "../auth/acting";
import { KindLabel, TenantSelect } from "../components/Asm";
import { EmblemLoader } from "../components/Brand";
import { Alert, EmptyState, Field, Modal, PageHeader, fmtDate } from "../components/Ui";

interface Verification { dns_txt?: { name: string; type: string; value: string }; http_file: { url: string; content: string } }
export interface Target {
  id: string; tenant_id: string; tenant_name: string | null; kind: string; value: string; include_subdomains: boolean;
  status: "pending_verification" | "verified" | "revoked"; verification_method: string | null; verified_at: string | null;
  attestation_note: string | null; notes: string | null; created_at: string; verification?: Verification;
}
interface Exclusion { id: string; value: string; reason: string | null; created_at: string }

const STATUS_LABEL = { pending_verification: "Pending verification", verified: "Verified", revoked: "Revoked" };
const METHOD_LABEL: Record<string, string> = { dns_txt: "DNS TXT", http_file: "HTTP file", attestation: "Attestation" };

export function useScope() {
  return useQuery({ queryKey: ["scope"], queryFn: () => api<{ targets: Target[]; exclusions: Exclusion[] }>("/api/v1/scope") });
}

function Copyable({ value }: { value: string }) {
  return (
    <span className="copyable">
      <code>{value}</code>
      <button type="button" className="btn btn--ghost btn--icon" aria-label="Copy" onClick={() => navigator.clipboard.writeText(value)}><Copy size={14} /></button>
    </span>
  );
}

function TargetDetail({ t, onClose }: { t: Target; onClose: () => void }) {
  const { can, me } = useAuth();
  const qc = useQueryClient();
  const [msg, setMsg] = useState<{ tone: "success" | "danger" | "info"; text: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState("");
  const manage = can("tenant.scope.manage");

  async function act(fn: () => Promise<unknown>, ok?: string) {
    setBusy(true);
    setMsg(null);
    try {
      const r = (await fn()) as { verified?: boolean; message?: string } | undefined;
      if (r && typeof r.verified === "boolean") setMsg({ tone: r.verified ? "success" : "danger", text: r.message ?? "" });
      else if (ok) setMsg({ tone: "success", text: ok });
      await qc.invalidateQueries({ queryKey: ["scope"] });
    } catch (e) {
      setMsg({ tone: "danger", text: e instanceof ApiError ? e.message : "Action failed." });
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="drawer" role="dialog" aria-label={t.value}>
      <div className="drawer__head">
        <div><h2 className="mono">{t.value}</h2><div className="cell-secondary"><KindLabel k={t.kind} />{t.tenant_name ? ` · ${t.tenant_name}` : ""}</div></div>
        <button className="btn btn--ghost" onClick={onClose}>Close</button>
      </div>
      <div className="drawer__body stack">
        {msg && <Alert tone={msg.tone}>{msg.text}</Alert>}
        <dl className="kv">
          <dt>Status</dt><dd><span className={`scope-status scope-status--${t.status}`}>{STATUS_LABEL[t.status]}</span></dd>
          {t.kind === "domain" && <><dt>Subdomains</dt><dd>{t.include_subdomains ? "Included" : "Exact host only"}</dd></>}
          <dt>Method</dt><dd>{t.verification_method ? METHOD_LABEL[t.verification_method] : "—"}</dd>
          <dt>Verified</dt><dd>{fmtDate(t.verified_at)}</dd>
          {t.attestation_note && <><dt>Attestation</dt><dd>{t.attestation_note}</dd></>}
          {t.notes && <><dt>Notes</dt><dd>{t.notes}</dd></>}
        </dl>

        {t.status === "pending_verification" && t.verification && manage && (
          <section className="verify">
            <h3>Prove ownership</h3>
            <p className="ov-muted">EMPRIT only scans assets the organization has proven it controls. Use one of the methods below, then run the check.</p>
            {t.verification.dns_txt && (
              <div className="verify__method">
                <div className="verify__title">Option A — DNS TXT record</div>
                <dl className="kv">
                  <dt>Name</dt><dd><Copyable value={t.verification.dns_txt.name} /></dd>
                  <dt>Type</dt><dd>TXT</dd>
                  <dt>Value</dt><dd><Copyable value={t.verification.dns_txt.value} /></dd>
                </dl>
                <button className="btn" disabled={busy} onClick={() => act(() => api(`/api/v1/scope/targets/${t.id}/verify`, { method: "POST", body: { method: "dns_txt" } }))}>Check DNS record</button>
              </div>
            )}
            {t.kind !== "cidr" && (
              <div className="verify__method">
                <div className="verify__title">{t.verification.dns_txt ? "Option B" : "Option A"} — HTTP file</div>
                <dl className="kv">
                  <dt>URL</dt><dd><Copyable value={t.verification.http_file.url} /></dd>
                  <dt>Content</dt><dd><Copyable value={t.verification.http_file.content} /></dd>
                </dl>
                <button className="btn" disabled={busy} onClick={() => act(() => api(`/api/v1/scope/targets/${t.id}/verify`, { method: "POST", body: { method: "http_file" } }))}>Check file</button>
              </div>
            )}
          </section>
        )}

        {t.status !== "verified" && me?.user.role === "superadmin" && (
          <section className="verify">
            <h3>Administrative attestation</h3>
            <p className="ov-muted">For assets that cannot be verified technically (IP ranges, third-party hosting). Reference the written authorisation; this is recorded in the audit log.</p>
            <textarea className="input textarea" rows={3} value={note} onChange={(e) => setNote(e.target.value)} placeholder="e.g. Authorised under engagement letter LOA-2026-117, signed by CISO on 2026-11-02" />
            <button className="btn" disabled={busy || note.trim().length < 20} onClick={() => act(() => api(`/api/v1/scope/targets/${t.id}/attest`, { method: "POST", body: { note } }), "Target authorised by attestation.")}>Attest authorisation</button>
          </section>
        )}

        {manage && (
          <div className="row">
            {t.status === "verified" && <button className="btn" disabled={busy} onClick={() => act(() => api(`/api/v1/scope/targets/${t.id}/revoke`, { method: "POST" }), "Authorisation revoked; the target can no longer be scanned.")}>Revoke authorisation</button>}
            <button className="btn btn--danger" disabled={busy} onClick={() => { if (window.confirm(`Remove ${t.value} from scope?`)) act(async () => { await api(`/api/v1/scope/targets/${t.id}`, { method: "DELETE" }); onClose(); }); }}>Remove from scope</button>
          </div>
        )}
      </div>
    </div>
  );
}

function AddTarget({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const [form, setForm] = useState({ kind: "domain", value: "", include_subdomains: true, notes: "", tenant_id: "" });
  const [error, setError] = useState<string | null>(null);
  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await api("/api/v1/scope/targets", { method: "POST", body: { ...form, notes: form.notes || null, tenant_id: form.tenant_id || null } });
      await qc.invalidateQueries({ queryKey: ["scope"] });
      onClose();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not add target.");
    }
  }
  return (
    <Modal title="Add scope target" onClose={onClose}>
      <form onSubmit={submit}>
        <div className="modal__body">
          {error && <Alert tone="danger">{error}</Alert>}
          <TenantSelect value={form.tenant_id} onChange={(v) => setForm({ ...form, tenant_id: v })} />
          <Field id="kind" label="Type">
            <select id="kind" className="input" value={form.kind} onChange={(e) => setForm({ ...form, kind: e.target.value })}>
              <option value="domain">Domain</option><option value="ip">IP address</option><option value="cidr">IP range (CIDR, up to /24)</option>
            </select>
          </Field>
          <Field id="value" label={form.kind === "domain" ? "Domain" : form.kind === "ip" ? "IP address" : "CIDR range"}>
            <input id="value" className="input mono" value={form.value} onChange={(e) => setForm({ ...form, value: e.target.value })} required autoFocus
              placeholder={form.kind === "domain" ? "example.com" : form.kind === "ip" ? "203.0.113.10" : "203.0.113.0/24"} />
          </Field>
          {form.kind === "domain" && (
            <label className="row check"><input type="checkbox" checked={form.include_subdomains} onChange={(e) => setForm({ ...form, include_subdomains: e.target.checked })} /> Include subdomains in scope</label>
          )}
          <Field id="notes" label="Notes (optional)">
            <input id="notes" className="input" value={form.notes} onChange={(e) => setForm({ ...form, notes: e.target.value })} />
          </Field>
        </div>
        <div className="modal__foot">
          <button type="button" className="btn btn--ghost" onClick={onClose}>Cancel</button>
          <button className="btn btn--primary" disabled={!form.value}>Add target</button>
        </div>
      </form>
    </Modal>
  );
}

function AddExclusion({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const [form, setForm] = useState({ value: "", reason: "", tenant_id: "" });
  const [error, setError] = useState<string | null>(null);
  async function submit(e: FormEvent) {
    e.preventDefault();
    try {
      await api("/api/v1/scope/exclusions", { method: "POST", body: { ...form, tenant_id: form.tenant_id || null } });
      await qc.invalidateQueries({ queryKey: ["scope"] });
      onClose();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : "Could not add exclusion.");
    }
  }
  return (
    <Modal title="Add exclusion" onClose={onClose}>
      <form onSubmit={submit}>
        <div className="modal__body">
          {error && <Alert tone="danger">{error}</Alert>}
          <TenantSelect value={form.tenant_id} onChange={(v) => setForm({ ...form, tenant_id: v })} />
          <Field id="ex" label="Host, wildcard or address" help="admin.example.com · *.dev.example.com · 203.0.113.7 · 203.0.113.0/28">
            <input id="ex" className="input mono" value={form.value} onChange={(e) => setForm({ ...form, value: e.target.value })} required autoFocus />
          </Field>
          <Field id="reason" label="Reason"><input id="reason" className="input" value={form.reason} onChange={(e) => setForm({ ...form, reason: e.target.value })} /></Field>
        </div>
        <div className="modal__foot">
          <button type="button" className="btn btn--ghost" onClick={onClose}>Cancel</button>
          <button className="btn btn--primary" disabled={!form.value}>Add exclusion</button>
        </div>
      </form>
    </Modal>
  );
}

export function ScopePage() {
  const { can } = useAuth();
  const q = useScope();
  const qc = useQueryClient();
  const [adding, setAdding] = useState(false);
  const [excluding, setExcluding] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);
  const manage = can("tenant.scope.manage");
  const sel = q.data?.targets.find((t) => t.id === selected);
  const isSuper = useIsPlatformView();

  return (
    <>
      <PageHeader title="Scope & Authorization" description="Only verified targets can be scanned. The scanner re-checks scope before every network action."
        actions={manage && <button className="btn btn--primary" onClick={() => setAdding(true)}><Plus size={15} /> Add target</button>} />
      {q.isLoading ? <EmblemLoader /> : q.error ? <Alert tone="danger">{(q.error as Error).message}</Alert> : (
        <>
          <section className="ov-section">
            <header className="ov-section__head"><h2>Targets</h2></header>
            {q.data!.targets.length === 0 ? (
              <EmptyState title="No targets in scope yet">Add the domains and IP addresses your organization owns, then prove ownership with a DNS record or an HTTP file.</EmptyState>
            ) : (
              <table className="data">
                <thead><tr><th>Target</th><th>Type</th>{isSuper && <th>Organization</th>}<th>Status</th><th>Method</th><th>Added</th></tr></thead>
                <tbody>
                  {q.data!.targets.map((t) => (
                    <tr key={t.id} className="clickable" onClick={() => setSelected(t.id)}>
                      <td className="mono cell-primary">{t.value}{t.kind === "domain" && t.include_subdomains && <span className="subtle"> + subdomains</span>}</td>
                      <td><KindLabel k={t.kind} /></td>
                      {isSuper && <td className="cell-secondary">{t.tenant_name}</td>}
                      <td><span className={`scope-status scope-status--${t.status}`}>{STATUS_LABEL[t.status]}</span></td>
                      <td className="cell-secondary">{t.verification_method ? METHOD_LABEL[t.verification_method] : "—"}</td>
                      <td className="cell-secondary nowrap">{fmtDate(t.created_at, false)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
          <section className="ov-section">
            <header className="ov-section__head"><h2>Exclusions</h2>{manage && <button className="ov-link linklike" onClick={() => setExcluding(true)}>Add exclusion</button>}</header>
            {q.data!.exclusions.length === 0 ? <p className="ov-muted">No exclusions. Hosts or ranges listed here are never contacted, even when inside a verified target.</p> : (
              <table className="ov-table">
                <tbody>
                  {q.data!.exclusions.map((x) => (
                    <tr key={x.id}>
                      <td className="mono">{x.value}</td><td className="ov-muted">{x.reason ?? ""}</td>
                      <td className="num">{manage && <button className="linklike" onClick={async () => { await api(`/api/v1/scope/exclusions/${x.id}`, { method: "DELETE" }); qc.invalidateQueries({ queryKey: ["scope"] }); }}>Remove</button>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </section>
        </>
      )}
      {adding && <AddTarget onClose={() => setAdding(false)} />}
      {excluding && <AddExclusion onClose={() => setExcluding(false)} />}
      {sel && <TargetDetail t={sel} onClose={() => setSelected(null)} />}
    </>
  );
}
