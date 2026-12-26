"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useCallback, useEffect, useState } from "react";
import {
  LayoutDashboard,
  ScanLine,
  Crosshair,
  Bell,
  FileBarChart,
  Puzzle,
  Settings,
  Sparkles,
  LogOut,
  Users,
  Briefcase,
  Radar,
  ShoppingBag,
  Store,
  DoorOpen,
  Database,
  Activity,
  Network,
  ShieldCheck,
  Newspaper,
  Bot,
} from "lucide-react";
import { AssistantBar } from "./AssistantBar";
import { ParasiiteLogo } from "./ParasiiteLogo";
import { planHasLeads, planLabel, type Plan } from "@/lib/types";
import { AI_NAME } from "@/lib/site";

const NAV: {
  href: string;
  label: string;
  icon: typeof LayoutDashboard;
  agencyOnly?: boolean;
}[] = [
  { href: "/app", label: "Dashboard", icon: LayoutDashboard },
  { href: "/app/scans", label: "Scans", icon: ScanLine },
  { href: "/app/leads", label: "Leads", icon: Briefcase, agencyOnly: true },
  { href: "/app/contacts", label: "Contact Hunts", icon: Radar, agencyOnly: true },
  { href: "/app/targets", label: "Targets", icon: Crosshair },
  { href: "/app/alerts", label: "Alerts", icon: Bell },
  { href: "/app/reports", label: "Reports", icon: FileBarChart },
  { href: "/app/backdoors", label: "Access", icon: DoorOpen },
  { href: "/app/team", label: "Team", icon: Users },
  { href: "/app/integrations", label: "Integrations", icon: Puzzle },
  { href: "/app/settings", label: "Settings", icon: Settings },
];

/** Solo operator mode: only the hunting workflow, no customer/billing chrome. */
const SOLO_NAV = new Set(["/app", "/app/scans", "/app/targets", "/app/alerts", "/app/backdoors", "/app/settings"]);

type ShellUser = {
  email: string;
  username?: string | null;
  name: string | null;
  role: "ADMIN" | "USER";
  plan: Plan;
  planExpiresAt?: string | null;
  vouchExpired?: boolean;
};

function displayLabel(user: ShellUser): string {
  const name = user.name?.trim();
  if (name) return name;
  const username = user.username?.trim();
  if (username) return username;
  // Hide synthetic username mailboxes in the chrome
  if (user.email.endsWith("@users.parasiite.local")) {
    return user.email.split("@")[0] || user.email;
  }
  return user.email;
}

function navClass(active: boolean): string {
  return `flex items-center gap-3 rounded-md px-3 py-2 text-sm font-medium transition-colors ${
    active
      ? "bg-[var(--accent-soft)] text-[var(--accent)]"
      : "text-[var(--foreground-2)] hover:bg-[var(--surface-2)] hover:text-[var(--foreground)]"
  }`;
}

export function AppShell({ children, user, soloMode = false }: { children: React.ReactNode; user: ShellUser; soloMode?: boolean }) {
  const pathname = usePathname();
  const router = useRouter();
  const [unread, setUnread] = useState(0);

  const refreshUnread = useCallback(async () => {
    try {
      const res = await fetch("/api/alerts?unread=1", { cache: "no-store" });
      if (res.ok) setUnread((await res.json()).unreadCount ?? 0);
    } catch {
      // ignore
    }
  }, []);

  useEffect(() => {
    refreshUnread();
    const t = setInterval(refreshUnread, 60_000);
    return () => clearInterval(t);
  }, [refreshUnread, pathname]);

  const isActive = (href: string) =>
    href === "/app" ? pathname === "/app" || pathname === "/app/" : pathname.startsWith(href);

  // Consolidated admin workspaces: each sidebar entry owns several legacy routes.
  const huntActive =
    pathname.startsWith("/app/admin/hunts") ||
    pathname.startsWith("/app/admin/schedules") ||
    pathname.startsWith("/app/admin/campaigns");
  const reconActive =
    pathname.startsWith("/app/admin/checks") ||
    pathname.startsWith("/app/admin/leadscraper") ||
    pathname.startsWith("/app/admin/dataexposure");
  const lootActive =
    pathname.startsWith("/app/loot") ||
    pathname.startsWith("/app/admin/credentials") ||
    pathname.startsWith("/app/admin/secrets");

  const label = displayLabel(user);
  const initials = label.slice(0, 2).toUpperCase();

  async function signOut() {
    await fetch("/api/auth/logout", { method: "POST" });
    router.replace("/login");
    router.refresh();
  }

  return (
    <div className="flex min-h-screen">
      <aside className="sticky top-0 z-20 hidden h-screen w-60 shrink-0 flex-col border-r bg-[var(--surface)] p-4 md:flex">
        <Link href="/app" className="mb-6 flex items-center gap-3 px-1">
          <ParasiiteLogo size={36} />
          <div className="leading-tight">
            <span className="block text-base font-semibold text-[var(--foreground)]">PARASIITE</span>
            <span className="block text-xs text-[var(--muted)]">Security console</span>
          </div>
        </Link>

        <nav className="flex flex-1 flex-col gap-0.5">
          {NAV.filter((item) => {
            if (soloMode && !SOLO_NAV.has(item.href)) return false;
            if (item.agencyOnly) return user.role === "ADMIN" || planHasLeads(user.plan);
            return true;
          }).map((item) => {
            const Icon = item.icon;
            const active = isActive(item.href);
            return (
              <Link key={item.href} href={item.href} className={navClass(active)}>
                <Icon size={16} />
                {item.label}
                {item.href === "/app/alerts" && unread > 0 && (
                  <span className="badge badge-danger ml-auto">{unread}</span>
                )}
              </Link>
            );
          })}
          {user.role === "ADMIN" && (
            <>
              <p className="px-3 pb-1 pt-4 text-xs font-medium text-[var(--muted)]">Hacking</p>
              <Link href="/app/admin/summary" className={navClass(pathname.startsWith("/app/admin/summary"))}>
                <Activity size={16} />
                Today
              </Link>
              <Link href="/app/admin/hunts" className={navClass(huntActive)}>
                <Radar size={16} />
                Hunts
              </Link>
              <Link href="/app/admin/assets" className={navClass(pathname.startsWith("/app/admin/assets"))}>
                <Network size={16} />
                Assets
              </Link>
              <Link href="/app/admin/agents" className={navClass(pathname.startsWith("/app/admin/agents"))}>
                <Bot size={16} />
                Agents
              </Link>
              <Link href="/app/admin/ai" className={navClass(pathname.startsWith("/app/admin/ai"))}>
                <Sparkles size={16} />
                AI agents
              </Link>
              <Link href="/app/admin/checks" className={navClass(reconActive)}>
                <ShieldCheck size={16} />
                Recon
              </Link>
              <Link href="/app/loot" className={navClass(lootActive)}>
                <Database size={16} />
                Loot
              </Link>
              <Link href="/app/admin/seo" className={navClass(pathname.startsWith("/app/admin/seo"))}>
                <Newspaper size={16} />
                Editorial SEO
              </Link>
              {!soloMode && (
                <>
                  <Link href="/app/admin/leads" className={navClass(pathname.startsWith("/app/admin/leads"))}>
                    <Briefcase size={16} />
                    Inbound requests
                  </Link>
                  <Link href="/app/admin/users" className={navClass(pathname.startsWith("/app/admin/users"))}>
                    <Users size={16} />
                    Users
                  </Link>
                  <Link href="/app/admin/marketplace" className={navClass(pathname.startsWith("/app/admin/marketplace"))}>
                    <ShoppingBag size={16} />
                    Marketplace
                  </Link>
                  <Link href="/app/admin/gumroad" className={navClass(pathname.startsWith("/app/admin/gumroad"))}>
                    <Store size={16} />
                    Gumroad
                  </Link>
                </>
              )}
            </>
          )}
        </nav>

        <div className="card mt-4 p-4">
          <div className="mb-2 grid h-9 w-9 place-items-center rounded-md bg-[var(--accent-soft)] text-[var(--accent)]">
            <Sparkles size={18} />
          </div>
          <p className="text-sm font-medium">{AI_NAME}</p>
          <p className="text-xs text-[var(--muted)]">Powered by Claude</p>
          <p className="mt-2 text-xs leading-relaxed text-[var(--muted)]">
            Turns scan evidence into prioritised findings. Ask it anything in the bar below.
          </p>
          <Link href="/app/alerts" className="btn-secondary btn-sm mt-3 w-full">
            Open alerts
          </Link>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex items-center justify-between border-b bg-[var(--surface)] px-6 py-3">
          <div className="flex items-center gap-2 md:hidden">
            <ParasiiteLogo size={28} />
            <span className="text-sm font-semibold">PARASIITE</span>
          </div>
          <div className="hidden items-center gap-2 text-sm text-[var(--foreground-2)] md:flex">
            <span className="font-medium text-[var(--foreground)]">{label}</span>
            <span className="text-[var(--border-strong)]">·</span>
            <span>{user.role === "ADMIN" ? "Admin" : "Member"}</span>
            <span className="text-[var(--border-strong)]">·</span>
            <span className="badge badge-accent">{planLabel(user.plan)}</span>
            {user.planExpiresAt && (
              <span className="text-xs text-[var(--muted)]">
                until {new Date(user.planExpiresAt).toLocaleDateString()}
              </span>
            )}
          </div>
          <div className="flex items-center gap-1.5">
            <Link href="/app/alerts" className="btn-ghost relative h-9 w-9 !p-0" title="Alerts">
              <Bell size={16} />
              {unread > 0 && (
                <span className="absolute right-1.5 top-1.5 h-2 w-2 rounded-full bg-[var(--danger)]" />
              )}
            </Link>
            <span
              className="grid h-9 w-9 place-items-center rounded-full bg-[var(--accent-soft)] text-xs font-semibold text-[var(--accent)]"
              title={user.email}
            >
              {initials}
            </span>
            <button type="button" onClick={signOut} title="Sign out" className="btn-ghost h-9 w-9 !p-0">
              <LogOut size={15} />
            </button>
          </div>
        </header>

        <main className="flex-1 px-6 py-6 fade-in">{children}</main>

        <div className="sticky bottom-0 z-20 border-t bg-[var(--surface)] px-6 py-3">
          <AssistantBar />
        </div>
      </div>
    </div>
  );
}
