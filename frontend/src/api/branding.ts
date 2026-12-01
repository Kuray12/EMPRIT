import { useQuery } from "@tanstack/react-query";
import { api } from "./client";

/** Platform white-label branding (MSSP). Public endpoint: the sign-in page uses it too. */
export interface Branding {
  product_name: string;
  tagline: string;
  custom: boolean;
  logo_url: string | null;
}

export const DEFAULT_BRANDING: Branding = {
  product_name: "EMPRIT",
  tagline: "Cybersecurity Intelligence Platform",
  custom: false,
  logo_url: null,
};

export const BRANDING_KEY = ["branding"];

export function useBranding(): Branding {
  const q = useQuery({
    queryKey: BRANDING_KEY,
    queryFn: () => api<Branding>("/api/v1/branding"),
    staleTime: 5 * 60_000,
    retry: 1,
  });
  return q.data ?? DEFAULT_BRANDING;
}
