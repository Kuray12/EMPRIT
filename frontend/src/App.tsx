import { useEffect, type ReactNode } from "react";
import { Navigate, Route, Routes, useLocation } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api } from "./api/client";
import type { ModuleInfo } from "./api/types";
import { useAuth } from "./auth/AuthProvider";
import { EmblemLoader } from "./components/Brand";
import { Shell } from "./components/Shell";
import { EmptyState } from "./components/Ui";
import { AccountPage } from "./pages/Account";
import { AuditPage } from "./pages/Audit";
import { ActivatePage, EnrollMfaPage, ForcedPasswordChangePage, ForgotPasswordPage, LoginPage, ResetPasswordPage } from "./pages/Auth";
import { OrganizationPage } from "./pages/Organization";
import { OverviewPage } from "./pages/Overview";
import { PlannedModulePage } from "./pages/Planned";
import { UsersPage } from "./pages/Users";
import { AssetsPage, DnsTlsPage } from "./pages/Assets";
import { FindingDetailPage, FindingsPage } from "./pages/Findings";
import { ScanDetailPage, ScansPage } from "./pages/Scans";
import { ScopePage } from "./pages/Scope";
import { MonitoringPage } from "./pages/Monitoring";
import { VulnerabilitiesPage } from "./pages/Vulnerabilities";
import { ApisPage } from "./pages/Apis";
import { RemediationPage } from "./pages/Remediation";
import { BrandPage, NewsPage, PhishingPage, RansomwarePage } from "./pages/Threat";
import { ImprovementPlanPage, RatingPage } from "./pages/Posture";
import { ReportsPage } from "./pages/Reports";
import { EnginesPage, IntegrationsPage, PlatformSettingsPage, UpdatesPage } from "./pages/Operations";

const IMPLEMENTED: Record<string, () => JSX.Element> = {
  audit: AuditPage,
  users: UsersPage,
  organization: OrganizationPage,
  assets: AssetsPage,
  scope: ScopePage,
  asm: MonitoringPage,
  "dns-tls": DnsTlsPage,
  findings: FindingsPage,
  scans: ScansPage,
  "vulnerability-intel": VulnerabilitiesPage,
  "api-security": ApisPage,
  remediation: RemediationPage,
  ransomware: RansomwarePage,
  brand: BrandPage,
  phishing: PhishingPage,
  news: NewsPage,
  rating: RatingPage,
  "improvement-plan": ImprovementPlanPage,
  reports: ReportsPage,
  integrations: IntegrationsPage,
  engines: EnginesPage,
  updates: UpdatesPage,
  settings: PlatformSettingsPage,
};

const DETAIL: Partial<Record<string, () => JSX.Element>> = { findings: FindingDetailPage, scans: ScanDetailPage };

function RequireAuth({ children }: { children: ReactNode }) {
  const { me, loading, pending } = useAuth();
  const loc = useLocation();
  if (loading) return <div className="fullscreen-center"><EmblemLoader /></div>;
  if (!me) {
    if (pending === "mfa_enrollment_required") return <Navigate to="/enroll-mfa" replace />;
    return <Navigate to="/login" replace state={{ from: loc.pathname }} />;
  }
  if (me.password_change_required) return <ForcedPasswordChangePage />;
  return <>{children}</>;
}

function ModuleRoutes() {
  const modules = useQuery({ queryKey: ["modules"], queryFn: () => api<{ items: ModuleInfo[] }>("/api/v1/platform/modules") });
  if (modules.isLoading) return <EmblemLoader />;
  const items = modules.data?.items ?? [];
  return (
    <Routes>
      <Route index element={<OverviewPage />} />
      <Route path="account" element={<AccountPage />} />
      {items.filter((m) => m.key !== "overview").map((m) => {
        const Page = IMPLEMENTED[m.key];
        const element = !m.allowed ? <Navigate to="/" replace /> : m.status === "available" && Page ? <Page /> : <PlannedModulePage moduleKey={m.key} />;
        const Detail = DETAIL[m.key];
        return [
          <Route key={m.key} path={m.key} element={element} />,
          Detail && m.allowed && m.status === "available" ? <Route key={`${m.key}-detail`} path={`${m.key}/:id`} element={<Detail />} /> : null,
        ];
      })}
      <Route path="*" element={<EmptyState title="Page not found">The page you requested does not exist.</EmptyState>} />
    </Routes>
  );
}

export function App() {
  useEffect(() => {
    document.documentElement.dataset.theme = localStorage.getItem("emprit.theme") ?? "dark";
  }, []);
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="/enroll-mfa" element={<EnrollMfaPage />} />
      <Route path="/activate" element={<ActivatePage />} />
      <Route path="/reset-password" element={<ResetPasswordPage />} />
      <Route path="/forgot-password" element={<ForgotPasswordPage />} />
      <Route element={<RequireAuth><Shell /></RequireAuth>}>
        <Route path="/*" element={<ModuleRoutes />} />
      </Route>
    </Routes>
  );
}
