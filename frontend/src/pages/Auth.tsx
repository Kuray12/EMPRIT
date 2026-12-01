import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Copy, Download } from "lucide-react";
import { api, ApiError } from "../api/client";
import { useAuth } from "../auth/AuthProvider";
import { ArrowRight, Eye, EyeOff } from "lucide-react";
import { Emblem, EmblemLoader } from "../components/Brand";
import { Alert, Field } from "../components/Ui";
import { useBranding } from "../api/branding";

export function AuthLayout({ children }: { children: ReactNode }) {
  const b = useBranding();
  const customName = b.custom && b.product_name !== "EMPRIT";
  useEffect(() => { document.title = b.product_name; }, [b.product_name]);
  return (
    <div className="gate force-dark">
      <main className="gate__main">
        <div className="gate__column">
          <div className="gate__brand">
            <Emblem size={56} title="" />
            {customName
              ? <span className="gate__wordmark gate__wordmark--text">{b.product_name}</span>
              : <img className="gate__wordmark" src="/brand/emprit-wordmark.png" alt="EMPRIT" draggable={false} />}
            {b.tagline && <span className="gate__tagline">{b.tagline}</span>}
          </div>
          <section className="gate__panel">{children}</section>
        </div>
      </main>
      <footer className="gate__foot">{b.product_name}</footer>
    </div>
  );
}

/** Password field with a visibility toggle; works with password managers and paste. */
function PasswordInput({ id, value, onChange, autoComplete, autoFocus, minLength }: {
  id: string; value: string; onChange: (v: string) => void; autoComplete: string; autoFocus?: boolean; minLength?: number;
}) {
  const [shown, setShown] = useState(false);
  return (
    <div className="input-affix">
      <input id={id} className="input" type={shown ? "text" : "password"} autoComplete={autoComplete} value={value}
        onChange={(e) => onChange(e.target.value)} required autoFocus={autoFocus} minLength={minLength} spellCheck={false} />
      <button type="button" className="input-affix__btn" onClick={() => setShown((v) => !v)} aria-label={shown ? "Hide password" : "Show password"} aria-pressed={shown}>
        {shown ? <EyeOff size={16} /> : <Eye size={16} />}
      </button>
    </div>
  );
}

function errMsg(e: unknown): string {
  return e instanceof ApiError ? e.message : "Unable to reach the server.";
}

function CodeInput({ value, onChange, id = "code" }: { value: string; onChange: (v: string) => void; id?: string }) {
  return (
    <input id={id} className="input input--code" inputMode="numeric" autoComplete="one-time-code" maxLength={6} value={value}
      onChange={(e) => onChange(e.target.value.replace(/\D/g, ""))} required autoFocus aria-describedby={`${id}-help`} />
  );
}

export function LoginPage() {
  const { refresh, pending } = useAuth();
  const navigate = useNavigate();
  const [step, setStep] = useState<"password" | "mfa">(pending === "mfa_required" ? "mfa" : "password");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [recovery, setRecovery] = useState("");
  const [useRecovery, setUseRecovery] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (pending === "mfa_enrollment_required") navigate("/enroll-mfa", { replace: true });
  }, [pending, navigate]);

  async function submitPassword(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await api<{ next: string }>("/api/v1/auth/login", { method: "POST", body: { email, password } });
      setPassword("");
      if (r.next === "done") { await refresh(); navigate("/", { replace: true }); }
      else if (r.next === "mfa_enroll") navigate("/enroll-mfa");
      else setStep("mfa");
    } catch (err) {
      setError(errMsg(err));
    } finally {
      setBusy(false);
    }
  }

  async function submitMfa(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api("/api/v1/auth/mfa/verify", { method: "POST", body: useRecovery ? { recovery_code: recovery } : { code } });
      await refresh();
      navigate("/", { replace: true });
    } catch (err) {
      setCode("");
      setError(errMsg(err));
      if (err instanceof ApiError && (err.code === "mfa_locked" || err.code === "unauthenticated")) setStep("password");
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthLayout>
      {step === "password" ? (
        <form onSubmit={submitPassword} noValidate>
          <h1>Sign in</h1>
          {error && <Alert tone="danger">{error}</Alert>}
          <Field id="email" label="Email">
            <input id="email" className="input" type="email" autoComplete="username" value={email} onChange={(e) => setEmail(e.target.value)} required autoFocus />
          </Field>
          <Field id="password" label="Password">
            <PasswordInput id="password" autoComplete="current-password" value={password} onChange={setPassword} />
          </Field>
          <button className="btn btn--primary btn--block gate__submit" disabled={busy || !email || !password}>
            <span>{busy ? "Verifying credentials…" : "Continue"}</span><ArrowRight size={16} aria-hidden />
          </button>
          <div className="gate__links"><Link to="/forgot-password">Forgot password</Link></div>
        </form>
      ) : (
        <form onSubmit={submitMfa}>
          <h1>Verify your identity</h1>
          <p className="lead">{useRecovery ? "Enter one of your unused recovery codes." : "Enter the 6-digit code from your authenticator app."}</p>
          {error && <Alert tone="danger">{error}</Alert>}
          {useRecovery ? (
            <Field id="rc" label="Recovery code" help="Each recovery code works once.">
              <input id="rc" className="input mono" autoComplete="off" value={recovery} onChange={(e) => setRecovery(e.target.value)} required autoFocus placeholder="XXXXX-XXXXX" />
            </Field>
          ) : (
            <Field id="code" label="Authenticator code">
              <CodeInput value={code} onChange={setCode} />
            </Field>
          )}
          <button className="btn btn--primary btn--block gate__submit" disabled={busy || (useRecovery ? recovery.length < 10 : code.length !== 6)}>
            <span>{busy ? "Verifying…" : "Verify and open session"}</span><ArrowRight size={16} aria-hidden />
          </button>
          <div className="gate__links">
            <button type="button" className="linklike" onClick={() => { setUseRecovery((v) => !v); setError(null); }}>
              {useRecovery ? "Use authenticator code instead" : "Use a recovery code"}
            </button>
          </div>
        </form>
      )}
    </AuthLayout>
  );
}

export function RecoveryCodes({ codes, onDone, doneLabel = "Continue" }: { codes: string[]; onDone: () => void; doneLabel?: string }) {
  const [ack, setAck] = useState(false);
  const brand = useBranding();
  const text = `${brand.product_name} recovery codes\nGenerated ${new Date().toISOString()}\n\n${codes.join("\n")}\n`;
  function save() {
    const url = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `${brand.product_name.replace(/[^A-Za-z0-9]+/g, "-").toLowerCase() || "emprit"}-recovery-codes.txt`;
    a.click();
    URL.revokeObjectURL(url);
  }
  return (
    <div>
      <Alert tone="warning">Store these codes somewhere safe. Each code can be used once if you lose access to your authenticator. They will not be shown again.</Alert>
      <div className="codes" aria-label="Recovery codes">{codes.map((c) => <span key={c}>{c}</span>)}</div>
      <div className="row" style={{ margin: "12px 0 18px" }}>
        <button type="button" className="btn" onClick={() => navigator.clipboard.writeText(codes.join("\n"))}><Copy size={14} /> Copy</button>
        <button type="button" className="btn" onClick={save}><Download size={14} /> Download</button>
      </div>
      <label className="row" style={{ fontSize: 13, marginBottom: 16 }}>
        <input type="checkbox" checked={ack} onChange={(e) => setAck(e.target.checked)} /> I have stored my recovery codes securely.
      </label>
      <button className="btn btn--primary btn--block" disabled={!ack} onClick={onDone}>{doneLabel}</button>
    </div>
  );
}

export function EnrollMfaPage() {
  const { refresh } = useAuth();
  const brandName = useBranding().product_name;
  const navigate = useNavigate();
  const [setup, setSetup] = useState<{ qr_svg_data_uri: string; secret: string } | null>(null);
  const [code, setCode] = useState("");
  const [codes, setCodes] = useState<string[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api<{ qr_svg_data_uri: string; secret: string }>("/api/v1/auth/mfa/enroll/start", { method: "POST" })
      .then(setSetup)
      .catch((e) => {
        if (e instanceof ApiError && (e.code === "unauthenticated" || e.code === "invalid_state")) navigate("/login", { replace: true });
        else setError(errMsg(e));
      });
  }, [navigate]);

  async function confirm(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await api<{ recovery_codes: string[] }>("/api/v1/auth/mfa/enroll/confirm", { method: "POST", body: { code } });
      setCodes(r.recovery_codes);
    } catch (err) {
      setCode("");
      setError(errMsg(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthLayout>
      {codes ? (
        <>
          <h1>Save your recovery codes</h1>
          <p className="lead">Multi-factor authentication is active on your account.</p>
          <RecoveryCodes codes={codes} onDone={async () => { await refresh(); navigate("/", { replace: true }); }} doneLabel={`Go to ${brandName}`} />
        </>
      ) : (
        <form onSubmit={confirm}>
          <h1>Set up multi-factor authentication</h1>
          <p className="lead">MFA is mandatory. Scan the code with an authenticator app (for example Microsoft Authenticator, Google Authenticator, 1Password), then enter the 6-digit code it shows.</p>
          {error && <Alert tone="danger">{error}</Alert>}
          {!setup ? <EmblemLoader label="Preparing enrolment" /> : (
            <>
              <div className="row" style={{ alignItems: "flex-start", gap: 16, marginBottom: 16 }}>
                <img className="qr" src={setup.qr_svg_data_uri} alt="QR code for authenticator enrolment" />
                <div style={{ minWidth: 0 }}>
                  <p className="muted" style={{ fontSize: 12.5, marginBottom: 6 }}>Can't scan? Enter this key manually:</p>
                  <div className="secret-box">{setup.secret.match(/.{1,4}/g)?.join(" ")}</div>
                </div>
              </div>
              <Field id="code" label="Verification code">
                <CodeInput value={code} onChange={setCode} />
              </Field>
              <button className="btn btn--primary btn--block" disabled={busy || code.length !== 6}>{busy ? "Verifying…" : "Activate MFA"}</button>
            </>
          )}
        </form>
      )}
    </AuthLayout>
  );
}

function tokenFromHash(): string {
  return new URLSearchParams(window.location.hash.slice(1)).get("token") ?? "";
}

function PasswordForm({ onSubmit, submitLabel, busy, disabled = false, autoFocus = true }: {
  onSubmit: (pw: string) => void; submitLabel: string; busy: boolean; disabled?: boolean; autoFocus?: boolean;
}) {
  const [pw, setPw] = useState("");
  const [pw2, setPw2] = useState("");
  const mismatch = pw2.length > 0 && pw !== pw2;
  return (
    <form onSubmit={(e) => { e.preventDefault(); if (!mismatch) onSubmit(pw); }}>
      <Field id="pw" label="New password" help="At least 12 characters. A passphrase of several words works well.">
        <PasswordInput id="pw" autoComplete="new-password" value={pw} onChange={setPw} minLength={12} autoFocus={autoFocus} />
      </Field>
      <Field id="pw2" label="Confirm password" error={mismatch ? "Passwords do not match." : undefined}>
        <input id="pw2" className="input" type="password" autoComplete="new-password" value={pw2} onChange={(e) => setPw2(e.target.value)} required aria-invalid={mismatch} />
      </Field>
      <button className="btn btn--primary btn--block" disabled={busy || disabled || pw.length < 12 || pw !== pw2}>{busy ? "Saving…" : submitLabel}</button>
    </form>
  );
}

/** Shown after the first sign-in with a temporary (installer-generated) password: nothing else is
 *  reachable until the user sets a password of their own (the API enforces the same rule). */
export function ForcedPasswordChangePage() {
  const { me, refresh, logout } = useAuth();
  const [current, setCurrent] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  async function submit(password: string) {
    setBusy(true);
    setError(null);
    try {
      await api("/api/v1/me/password", { method: "POST", body: { current_password: current, new_password: password } });
      await refresh();
    } catch (e) {
      setError(errMsg(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <AuthLayout>
      <h1>Set your password</h1>
      <p className="lead">{me?.user.email} is using a temporary password. Choose your own password to continue.</p>
      {error && <Alert tone="danger">{error}</Alert>}
      <Field id="tmp" label="Temporary password">
        <PasswordInput id="tmp" autoComplete="current-password" value={current} onChange={setCurrent} autoFocus />
      </Field>
      <PasswordForm onSubmit={submit} submitLabel="Save password" busy={busy} disabled={!current} autoFocus={false} />
      <button type="button" className="btn btn--ghost btn--block" onClick={logout}>Sign out</button>
    </AuthLayout>
  );
}

export function ActivatePage() {
  const navigate = useNavigate();
  const { refresh } = useAuth();
  const [token] = useState(tokenFromHash);
  const [info, setInfo] = useState<{ email: string; full_name: string; organization: string } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    // Remove the token from the address bar and history as soon as it is read.
    window.history.replaceState(null, "", window.location.pathname);
    if (!token) { setError("This activation link is incomplete."); return; }
    api<typeof info>("/api/v1/auth/activation/inspect", { method: "POST", body: { token } }).then(setInfo).catch((e) => setError(errMsg(e)));
  }, [token]);

  async function complete(password: string) {
    setBusy(true);
    setError(null);
    try {
      const r = await api<{ next: string }>("/api/v1/auth/activation/complete", { method: "POST", body: { token, password } });
      if (r.next === "done") { await refresh(); navigate("/", { replace: true }); }
      else navigate("/enroll-mfa", { replace: true });
    } catch (e) {
      setError(errMsg(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthLayout>
      <h1>Activate your account</h1>
      {info ? <p className="lead">{info.full_name} · {info.email}<br /><span className="subtle">{info.organization}</span></p> : <p className="lead">Checking your invitation…</p>}
      {error && <Alert tone="danger">{error} Ask your administrator to send a new invitation if needed.</Alert>}
      {info && <PasswordForm onSubmit={complete} submitLabel="Set password and continue" busy={busy} />}
    </AuthLayout>
  );
}

export function ResetPasswordPage() {
  const [token] = useState(tokenFromHash);
  const [done, setDone] = useState(false);
  const [error, setError] = useState<string | null>(token ? null : "This reset link is incomplete.");
  const [busy, setBusy] = useState(false);
  useEffect(() => window.history.replaceState(null, "", window.location.pathname), []);

  async function submit(password: string) {
    setBusy(true);
    setError(null);
    try {
      await api("/api/v1/auth/password/reset", { method: "POST", body: { token, password } });
      setDone(true);
    } catch (e) {
      setError(errMsg(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <AuthLayout>
      <h1>Reset password</h1>
      <p className="lead">Your multi-factor authentication stays unchanged.</p>
      {error && <Alert tone="danger">{error}</Alert>}
      {done ? (
        <><Alert tone="success">Password updated. All existing sessions were signed out.</Alert><Link className="btn btn--primary btn--block" to="/login">Sign in</Link></>
      ) : token ? <PasswordForm onSubmit={submit} submitLabel="Update password" busy={busy} /> : null}
    </AuthLayout>
  );
}

export function ForgotPasswordPage() {
  const [email, setEmail] = useState("");
  const [sent, setSent] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function submit(e: FormEvent) {
    e.preventDefault();
    try {
      await api("/api/v1/auth/password/forgot", { method: "POST", body: { email } });
      setSent(true);
    } catch (err) {
      setError(errMsg(err));
    }
  }
  return (
    <AuthLayout>
      <h1>Forgot password</h1>
      <p className="lead">If email delivery is configured and an active account exists, a single-use reset link will be sent. Otherwise, ask your Company Administrator to issue a reset link.</p>
      {error && <Alert tone="danger">{error}</Alert>}
      {sent ? <Alert tone="info">Request received. Check your inbox.</Alert> : (
        <form onSubmit={submit}>
          <Field id="email" label="Email"><input id="email" className="input" type="email" value={email} onChange={(e) => setEmail(e.target.value)} required autoFocus /></Field>
          <button className="btn btn--primary btn--block" disabled={!email}>Request reset link</button>
        </form>
      )}
      <p style={{ marginTop: 14, fontSize: 12.5 }}><Link to="/login">Back to sign in</Link></p>
    </AuthLayout>
  );
}
