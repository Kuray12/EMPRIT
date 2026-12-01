import { createContext, useCallback, useContext, useRef, useState, type FormEvent, type ReactNode } from "react";
import { ShieldCheck } from "lucide-react";
import { api, ApiError } from "../api/client";
import { Alert, Modal } from "../components/Ui";

type Runner = <T>(fn: () => Promise<T>) => Promise<T>;
const Ctx = createContext<Runner | null>(null);

/**
 * Sensitive operations return 403 reauth_required when the session's last identity
 * confirmation is stale. `withReauth(fn)` runs fn, and on that error asks for password + MFA,
 * then retries once.
 */
export function ReauthProvider({ children }: { children: ReactNode }) {
  const [open, setOpen] = useState(false);
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const pending = useRef<{ resolve: () => void; reject: (e: unknown) => void } | null>(null);

  const ask = () =>
    new Promise<void>((resolve, reject) => {
      pending.current = { resolve, reject };
      setPassword("");
      setCode("");
      setError(null);
      setOpen(true);
    });

  const withReauth: Runner = useCallback(async (fn) => {
    try {
      return await fn();
    } catch (e) {
      if (e instanceof ApiError && e.code === "reauth_required") {
        await ask();
        return await fn();
      }
      throw e;
    }
  }, []);

  async function submit(ev: FormEvent) {
    ev.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api("/api/v1/auth/reauth", { method: "POST", body: { password, code } });
      setOpen(false);
      pending.current?.resolve();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "Verification failed.");
    } finally {
      setBusy(false);
    }
  }

  function cancel() {
    setOpen(false);
    pending.current?.reject(new ApiError(403, "reauth_cancelled", "Action cancelled."));
  }

  return (
    <Ctx.Provider value={withReauth}>
      {children}
      {open && (
        <Modal title="Confirm your identity" onClose={cancel}>
          <form onSubmit={submit}>
            <div className="modal__body">
              <div className="row" style={{ marginBottom: 14, alignItems: "flex-start" }}>
                <ShieldCheck size={18} aria-hidden />
                <p className="muted">This is a sensitive operation. Enter your password and a current authenticator code.</p>
              </div>
              {error && <Alert tone="danger">{error}</Alert>}
              <div className="field">
                <label htmlFor="ra-pw">Password</label>
                <input id="ra-pw" className="input" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required autoFocus />
              </div>
              <div className="field">
                <label htmlFor="ra-code">Authenticator code</label>
                <input id="ra-code" className="input input--code" inputMode="numeric" autoComplete="one-time-code" maxLength={6} value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))} required />
              </div>
            </div>
            <div className="modal__foot">
              <button type="button" className="btn btn--ghost" onClick={cancel}>Cancel</button>
              <button type="submit" className="btn btn--primary" disabled={busy || code.length !== 6 || !password}>
                {busy ? "Verifying…" : "Confirm"}
              </button>
            </div>
          </form>
        </Modal>
      )}
    </Ctx.Provider>
  );
}

export function useReauth(): Runner {
  const v = useContext(Ctx);
  if (!v) throw new Error("useReauth outside ReauthProvider");
  return v;
}
