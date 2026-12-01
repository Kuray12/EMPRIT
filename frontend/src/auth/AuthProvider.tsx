import { createContext, useCallback, useContext, type ReactNode } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiError, resetCsrf } from "../api/client";
import type { Me } from "../api/types";

type AuthState = {
  me: Me | null;
  loading: boolean;
  /** "mfa_required" | "mfa_enrollment_required" | "unauthenticated" | null */
  pending: string | null;
  can: (perm: string) => boolean;
  refresh: () => Promise<void>;
  logout: () => Promise<void>;
};

const Ctx = createContext<AuthState | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient();
  const q = useQuery<Me, ApiError>({
    queryKey: ["me"],
    queryFn: () => api<Me>("/api/v1/me"),
    retry: false,
    refetchOnWindowFocus: true,
    staleTime: 60_000,
  });

  const refresh = useCallback(async () => {
    await qc.invalidateQueries({ queryKey: ["me"] });
    await qc.refetchQueries({ queryKey: ["me"] });
  }, [qc]);

  const logout = useCallback(async () => {
    try {
      await api("/api/v1/auth/logout", { method: "POST" });
    } finally {
      resetCsrf();
      sessionStorage.removeItem("emprit.actingTenant");
      qc.clear();
      window.location.assign("/login");
    }
  }, [qc]);

  const me = q.data ?? null;
  const value: AuthState = {
    me,
    loading: q.isLoading,
    pending: q.error ? q.error.code : null,
    can: (perm) => !!me?.permissions.includes(perm),
    refresh,
    logout,
  };
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useAuth(): AuthState {
  const v = useContext(Ctx);
  if (!v) throw new Error("useAuth outside AuthProvider");
  return v;
}
