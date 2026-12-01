import { useEffect, useRef, useState } from "react";
import { NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  Activity, Building2, ChevronsLeft, ChevronsRight, FileText, Gauge, KeyRound, LayoutDashboard, LogOut, Moon, Radar,
  ScrollText, Settings2, ShieldAlert, Sun, Target, type LucideIcon,
} from "lucide-react";
import { api } from "../api/client";
import { ROLE_LABEL, type ModuleInfo } from "../api/types";
import { useAuth } from "../auth/AuthProvider";
import { useActing, useSwitchOrg } from "../auth/acting";
import { Emblem, Wordmark } from "./Brand";
import { initials } from "./Ui";

/**
 * Primary navigation: nine groups instead of 23 flat items. Each group owns several backend
 * modules (see app/modules_registry.py); inside a group the modules appear as page tabs.
 */
export type NavGroup = { key: string; label: string; icon: LucideIcon; modules: string[]; divider?: boolean };

export const NAV_GROUPS: NavGroup[] = [
  { key: "overview", label: "Overview", icon: LayoutDashboard, modules: ["overview"] },
  { key: "attack-surface", label: "Attack Surface", icon: Radar, modules: ["assets", "scope", "asm", "dns-tls", "api-security"] },
  { key: "findings", label: "Findings", icon: ShieldAlert, modules: ["findings", "remediation"] },
  { key: "intel", label: "Threat Intelligence", icon: Target, modules: ["vulnerability-intel", "ransomware", "brand", "phishing", "news"] },
  { key: "posture", label: "Security Posture", icon: Gauge, modules: ["rating", "improvement-plan"] },
  { key: "scans", label: "Scans", icon: Activity, modules: ["scans"] },
  { key: "reports", label: "Reports", icon: FileText, modules: ["reports"] },
  { key: "audit", label: "Audit Log", icon: ScrollText, modules: ["audit"], divider: true },
  { key: "admin", label: "Administration", icon: Settings2, modules: ["users", "organization", "integrations", "engines", "updates", "settings"] },
];

/** Short tab labels; the group name already gives the context. */
export const TAB_LABEL: Record<string, string> = {
  assets: "Assets", scope: "Scope", asm: "Monitoring", "api-security": "APIs", "dns-tls": "DNS & TLS",
  findings: "Findings", remediation: "Remediation",
  "vulnerability-intel": "Vulnerabilities", ransomware: "Ransomware", brand: "Brand", phishing: "Phishing", news: "News",
  rating: "Rating", "improvement-plan": "Improvement plan",
  users: "Users", organization: "Organizations", integrations: "Integrations", engines: "Engines", updates: "Updates", settings: "Settings",
};

export const pathFor = (key: string) => (key === "overview" ? "/" : `/${key}`);

export function useModules() {
  return useQuery({ queryKey: ["modules"], queryFn: () => api<{ items: ModuleInfo[] }>("/api/v1/platform/modules") });
}

function groupOf(pathname: string): NavGroup | undefined {
  const first = pathname.split("/")[1] ?? "";
  return NAV_GROUPS.find((g) => (first === "" ? g.key === "overview" : g.modules.includes(first)));
}

function useTheme(): [string, () => void] {
  const [theme, setTheme] = useState(() => localStorage.getItem("emprit.theme") ?? "dark");
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    localStorage.setItem("emprit.theme", theme);
  }, [theme]);
  return [theme, () => setTheme((t) => (t === "dark" ? "light" : "dark"))];
}

function SectionTabs({ group, modules }: { group: NavGroup; modules: ModuleInfo[] }) {
  const items = group.modules.map((k) => modules.find((m) => m.key === k)).filter((m): m is ModuleInfo => !!m?.allowed);
  if (items.length < 2) return null;
  return (
    <nav className="section-tabs" aria-label={`${group.label} sections`}>
      {items.map((m) => (
        <NavLink key={m.key} to={pathFor(m.key)} className={m.status === "planned" ? "section-tab is-planned" : "section-tab"}>
          {TAB_LABEL[m.key] ?? m.name}
        </NavLink>
      ))}
    </nav>
  );
}

function OrgSwitcher() {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const acting = useActing();
  const switchOrg = useSwitchOrg();
  const tenants = useQuery({ queryKey: ["tenants-switcher"], queryFn: () => api<{ items: { id: string; name: string; status: string }[] }>("/api/v1/tenants?limit=200"), staleTime: 60000 });
  return (
    <label className="org-switch">
      <Building2 size={15} aria-hidden />
      <select value={acting?.id ?? ""} aria-label="Organization context"
        onChange={(e) => { const t = tenants.data?.items.find((x) => x.id === e.target.value); switchOrg(t ? { id: t.id, name: t.name } : null, qc, navigate); }}>
        <option value="">All organizations (platform)</option>
        {tenants.data?.items.map((t) => <option key={t.id} value={t.id}>{t.name}{t.status !== "active" ? ` (${t.status})` : ""}</option>)}
      </select>
    </label>
  );
}

export function Shell() {
  const { me, logout } = useAuth();
  const [collapsed, setCollapsed] = useState(() => localStorage.getItem("emprit.sidebar") === "collapsed");
  const [theme, toggleTheme] = useTheme();
  const [menu, setMenu] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);
  const navigate = useNavigate();
  const { pathname } = useLocation();
  const modules = useModules();
  const acting = useActing();
  const switchOrg = useSwitchOrg();
  const qc = useQueryClient();

  useEffect(() => localStorage.setItem("emprit.sidebar", collapsed ? "collapsed" : "expanded"), [collapsed]);
  useEffect(() => {
    const close = (e: MouseEvent) => menuRef.current && !menuRef.current.contains(e.target as Node) && setMenu(false);
    document.addEventListener("mousedown", close);
    return () => document.removeEventListener("mousedown", close);
  }, []);

  if (!me) return null;
  const all = modules.data?.items ?? [];
  const current = groupOf(pathname);
  const groups = NAV_GROUPS.map((g) => {
    const allowed = g.modules.map((k) => all.find((m) => m.key === k)).filter((m): m is ModuleInfo => !!m?.allowed);
    const target = allowed.find((m) => m.status === "available") ?? allowed[0];
    return { g, allowed, target, live: allowed.some((m) => m.status === "available") };
  }).filter((x) => x.target);

  return (
    <div className={collapsed ? "shell shell--collapsed" : "shell"}>
      <aside className="sidebar force-dark" aria-label="Primary">
        <div className="sidebar__brand">
          <Emblem size={collapsed ? 22 : 24} />
          {!collapsed && <Wordmark compact height={13} />}
        </div>
        <nav className="sidebar__nav">
          {groups.map(({ g, target, live, allowed }) => {
            const Icon = g.icon;
            const active = current?.key === g.key;
            const phase = Math.min(...allowed.map((m) => m.phase));
            return (
              <div key={g.key}>
                {g.divider && <div className="nav-divider" role="separator" />}
                <NavLink
                  to={pathFor(target!.key)}
                  end={g.key === "overview"}
                  className={() => ["nav-item", active ? "active" : "", live ? "" : "is-planned"].join(" ").trim()}
                  title={collapsed ? g.label : live ? undefined : `Available from Phase ${phase}`}
                  aria-current={active ? "page" : undefined}
                >
                  <Icon size={17} strokeWidth={1.75} aria-hidden />
                  <span className="nav-item__label">{g.label}</span>
                </NavLink>
              </div>
            );
          })}
        </nav>
        <div className="sidebar__footer">
          <button className="nav-item nav-item--button" onClick={() => setCollapsed((c) => !c)} aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}>
            {collapsed ? <ChevronsRight size={17} strokeWidth={1.75} /> : <ChevronsLeft size={17} strokeWidth={1.75} />}
            <span className="nav-item__label">Collapse</span>
          </button>
        </div>
      </aside>

      <div className="main">
        <header className="topbar">
          <div className="topbar__context">
            <span className="topbar__scope">{acting ? acting.name : me.user.tenant_name ?? "Platform administration"}</span>
            {current && current.key !== "overview" && <><span className="topbar__sep" aria-hidden>/</span><span>{current.label}</span></>}
          </div>
          <div className="topbar__spacer" />
          {me.user.role === "superadmin" && <OrgSwitcher />}
          <button className="btn btn--ghost btn--icon" onClick={toggleTheme} aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}>
            {theme === "dark" ? <Sun size={16} /> : <Moon size={16} />}
          </button>
          <div className="user-menu" ref={menuRef}>
            <button className="user-trigger" onClick={() => setMenu((v) => !v)} aria-haspopup="menu" aria-expanded={menu}>
              <span className="avatar" aria-hidden>{initials(me.user.full_name)}</span>
              <span className="user-trigger__text">
                <span className="user-trigger__name">{me.user.full_name}</span>
                <span className="user-trigger__role">{ROLE_LABEL[me.user.role]}</span>
              </span>
            </button>
            {menu && (
              <div className="user-menu__panel" role="menu">
                <div className="user-menu__head">
                  <div className="cell-primary">{me.user.full_name}</div>
                  <div className="cell-secondary">{me.user.email}</div>
                </div>
                <button className="menu-item" role="menuitem" onClick={() => { setMenu(false); navigate("/account"); }}>
                  <KeyRound size={15} /> Account security
                </button>
                <button className="menu-item" role="menuitem" onClick={logout}>
                  <LogOut size={15} /> Sign out
                </button>
              </div>
            )}
          </div>
        </header>
        {acting && (
          <div className="acting-banner" role="status">
            <span>Superadmin access to <strong>{acting.name}</strong>: you see and change this organization exactly as its administrator would. Every action is audited.</span>
            <button className="btn btn--sm" onClick={() => switchOrg(null, qc, navigate)}>Exit to platform</button>
          </div>
        )}
        {me.dev_mfa_bypass && (
          <div className="dev-banner" role="alert">
            Development mode — MFA enrolment is bypassed (EMPRIT_DEV_SKIP_MFA). Never use this setting in production.
          </div>
        )}
        {current && <SectionTabs group={current} modules={all} />}
        <main className="page" id="main">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
