import { useState, type FormEvent } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiError } from "../api/client";
import { ROLE_LABEL } from "../api/types";
import { useAuth } from "../auth/AuthProvider";
import { useReauth } from "../auth/ReauthProvider";
import { Alert, Badge, Field, PageHeader, Panel, fmtDate, relTime } from "../components/Ui";
import { RecoveryCodes } from "./Auth";

interface SessionRow { id: string; created_at: string; last_seen_at: string; ip_address: string | null; user_agent: string | null; mfa_method: string | null; current: boolean }
interface LoginRow { occurred_at: string; result: string; reason: string | null; ip_address: string | null; user_agent: string | null; new_device: boolean }

function PasswordPanel() {
  const [cur, setCur] = useState("");
  const [next, setNext] = useState("");
  const [msg, setMsg] = useState<{ tone: "success" | "danger"; text: string } | null>(null);
  async function submit(e: FormEvent) {
    e.preventDefault();
    setMsg(null);
    try {
      await api("/api/v1/me/password", { method: "POST", body: { current_password: cur, new_password: next } });
      setCur(""); setNext("");
      setMsg({ tone: "success", text: "Password changed. Your other sessions were signed out." });
    } catch (err) {
      setMsg({ tone: "danger", text: err instanceof ApiError ? err.message : "Change failed." });
    }
  }
  return (
    <Panel title="Password">
      {msg && <Alert tone={msg.tone}>{msg.text}</Alert>}
      <form onSubmit={submit}>
        <Field id="cur" label="Current password"><input id="cur" className="input" type="password" autoComplete="current-password" value={cur} onChange={(e) => setCur(e.target.value)} required /></Field>
        <Field id="new" label="New password" help="At least 12 characters."><input id="new" className="input" type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} required minLength={12} /></Field>
        <button className="btn btn--primary" disabled={!cur || next.length < 12}>Change password</button>
      </form>
    </Panel>
  );
}

function MfaPanel() {
  const { me } = useAuth();
  const withReauth = useReauth();
  const status = useQuery({ queryKey: ["recovery"], queryFn: () => api<{ remaining: number }>("/api/v1/me/recovery-codes") });
  const qc = useQueryClient();
  const [codes, setCodes] = useState<string[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  async function regenerate() {
    setError(null);
    try {
      const r = await withReauth(() => api<{ recovery_codes: string[] }>("/api/v1/me/recovery-codes", { method: "POST" }));
      setCodes(r.recovery_codes);
    } catch (e) {
      if (!(e instanceof ApiError && e.code === "reauth_cancelled")) setError(e instanceof ApiError ? e.message : "Failed.");
    }
  }
  return (
    <Panel title="Multi-factor authentication">
      {error && <Alert tone="danger">{error}</Alert>}
      {codes ? <RecoveryCodes codes={codes} doneLabel="Done" onDone={() => { setCodes(null); qc.invalidateQueries({ queryKey: ["recovery"] }); }} /> : (
        <>
          <dl className="kv" style={{ marginBottom: 14 }}>
            <dt>Authenticator app (TOTP)</dt><dd>{me?.mfa_enrolled ? <Badge tone="success">Enrolled</Badge> : <Badge tone="danger">Not enrolled (development bypass)</Badge>}</dd>
            <dt>Recovery codes</dt><dd>{status.data ? `${status.data.remaining} of 10 remaining` : "…"}{status.data && status.data.remaining <= 3 && <> <Badge tone="warning">Regenerate soon</Badge></>}</dd>
            <dt>Security keys / passkeys</dt><dd><Badge tone="neutral">Planned (Phase 1.1)</Badge></dd>
          </dl>
          <button className="btn" onClick={regenerate}>Regenerate recovery codes</button>
          <p className="subtle" style={{ fontSize: 12, marginTop: 8 }}>Regenerating invalidates all previous codes. To move to a new phone, ask an administrator to reset your MFA; you will re-enrol at next sign-in.</p>
        </>
      )}
    </Panel>
  );
}

export function AccountPage() {
  const { me } = useAuth();
  const qc = useQueryClient();
  const sessions = useQuery({ queryKey: ["my-sessions"], queryFn: () => api<{ items: SessionRow[] }>("/api/v1/me/sessions") });
  const history = useQuery({ queryKey: ["my-logins"], queryFn: () => api<{ items: LoginRow[] }>("/api/v1/me/login-history") });
  async function revoke(id: string) {
    await api(`/api/v1/me/sessions/${id}`, { method: "DELETE" });
    qc.invalidateQueries({ queryKey: ["my-sessions"] });
  }
  if (!me) return null;
  return (
    <>
      <PageHeader crumbs={["Account"]} title="Account security" description={`${me.user.full_name} · ${me.user.email} · ${ROLE_LABEL[me.user.role]}`} />
      <div className="grid grid-12">
        <div className="span-6"><MfaPanel /></div>
        <div className="span-6"><PasswordPanel /></div>
        <div className="span-12">
          <Panel title="Active sessions" hint={`Idle sessions expire after ${me.session.idle_timeout_minutes} minutes`} flush>
            <div className="table-wrap">
              <table className="data">
                <thead><tr><th>Device</th><th>IP address</th><th>Signed in</th><th>Last active</th><th>MFA</th><th /></tr></thead>
                <tbody>
                  {sessions.data?.items.map((s) => (
                    <tr key={s.id}>
                      <td className="cell-secondary" style={{ maxWidth: 380 }}>{s.user_agent ?? "Unknown"} {s.current && <Badge tone="accent">This session</Badge>}</td>
                      <td className="mono">{s.ip_address ?? "—"}</td>
                      <td className="cell-secondary nowrap">{fmtDate(s.created_at)}</td>
                      <td className="cell-secondary nowrap">{relTime(s.last_seen_at)}</td>
                      <td className="cell-secondary">{s.mfa_method ?? "—"}</td>
                      <td>{!s.current && <button className="btn btn--ghost" onClick={() => revoke(s.id)}>Sign out</button>}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        </div>
        <div className="span-12">
          <Panel title="Sign-in history" hint="Last 50 attempts" flush>
            <div className="table-wrap">
              <table className="data">
                <thead><tr><th>Time</th><th>Result</th><th>Detail</th><th>IP address</th><th>Device</th></tr></thead>
                <tbody>
                  {history.data?.items.map((h, i) => (
                    <tr key={i}>
                      <td className="cell-secondary nowrap">{fmtDate(h.occurred_at)}</td>
                      <td><Badge tone={h.result === "success" ? "success" : "danger"}>{h.result}</Badge>{h.new_device && <> <Badge tone="warning">New device or network</Badge></>}</td>
                      <td className="mono cell-secondary">{h.reason ?? "—"}</td>
                      <td className="mono">{h.ip_address ?? "—"}</td>
                      <td className="cell-secondary" style={{ maxWidth: 380 }}>{h.user_agent ?? "—"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Panel>
        </div>
      </div>
    </>
  );
}
