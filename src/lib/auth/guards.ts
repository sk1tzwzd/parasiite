import { NextResponse } from "next/server";
import { notFound, redirect } from "next/navigation";
import { prisma } from "@/lib/db";
import { getSession, type SessionPayload } from "./session";
import { normalizePlan, planHasLeads, type Plan } from "@/lib/types";

export type AuthUser = SessionPayload & {
  name: string | null;
  username: string | null;
  status: string;
  plan: Plan;
  billedPlan: Plan;
  planExpiresAt: string | null;
  vouchExpired: boolean;
  exploitsEnabled: boolean;
};

/** True when a time-limited vouch has passed its end date. */
export function isAccountExpired(planExpiresAt: Date | null | undefined): boolean {
  if (!planExpiresAt) return false;
  const t = new Date(planExpiresAt).getTime();
  return !Number.isNaN(t) && t < Date.now();
}

async function loadUser(session: SessionPayload): Promise<AuthUser | null> {
  const user = await prisma.user.findUnique({
    where: { id: session.userId },
    select: {
      id: true,
      email: true,
      username: true,
      role: true,
      name: true,
      status: true,
      plan: true,
      planExpiresAt: true,
      exploitsEnabled: true,
    },
  });
  if (!user || user.status !== "ACTIVE") return null;
  if (user.role !== "ADMIN" && user.role !== "USER") return null;

  const vouchExpired = isAccountExpired(user.planExpiresAt);
  // Expired vouch = whole account locked (admins never expire this way).
  if (vouchExpired && user.role !== "ADMIN") {
    // Persist lock so admin UI shows DISABLED after first touch.
    await prisma.user
      .update({
        where: { id: user.id },
        data: { status: "DISABLED" },
      })
      .catch(() => {});
    return null;
  }

  const billedPlan = normalizePlan(user.plan);

  return {
    userId: user.id,
    email: user.email,
    username: user.username ?? null,
    role: user.role as "ADMIN" | "USER",
    name: user.name,
    status: user.status,
    plan: billedPlan,
    billedPlan,
    planExpiresAt: user.planExpiresAt ? new Date(user.planExpiresAt).toISOString() : null,
    vouchExpired: false,
    exploitsEnabled: user.exploitsEnabled ?? false,
  };
}

export function canUseLeads(user: AuthUser): boolean {
  return user.role === "ADMIN" || planHasLeads(user.plan);
}

/** For server components / pages — redirects to login if unauthenticated. */
export async function requireUser(): Promise<AuthUser> {
  const session = await getSession();
  if (!session) redirect("/login");
  const user = await loadUser(session);
  if (!user) redirect("/login");
  return user;
}

export async function requireAdmin(): Promise<AuthUser> {
  const user = await requireUser();
  if (user.role !== "ADMIN") redirect("/app");
  return user;
}

/**
 * Admin-only pages that are deliberately concealed from customers. A 404 makes
 * the feature's existence less obvious than an "admin only" page or redirect.
 */
export async function requireHiddenAdmin(): Promise<AuthUser> {
  const user = await requireUser();
  if (user.role !== "ADMIN") notFound();
  return user;
}

/** For API routes — returns 401 JSON if unauthenticated. */
export async function requireUserApi(): Promise<AuthUser | NextResponse> {
  const session = await getSession();
  if (!session) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  const user = await loadUser(session);
  if (!user) {
    return NextResponse.json({ error: "Unauthorized" }, { status: 401 });
  }
  return user;
}

export async function requireAdminApi(): Promise<AuthUser | NextResponse> {
  const user = await requireUserApi();
  if (user instanceof NextResponse) return user;
  if (user.role !== "ADMIN") {
    return NextResponse.json({ error: "Forbidden" }, { status: 403 });
  }
  return user;
}

/** API counterpart of requireHiddenAdmin — 404 instead of revealing admin routes. */
export async function requireHiddenAdminApi(): Promise<AuthUser | NextResponse> {
  const user = await requireUserApi();
  if (user instanceof NextResponse) return user;
  if (user.role !== "ADMIN") {
    return NextResponse.json({ error: "Not found" }, { status: 404 });
  }
  return user;
}

export function isAuthUser(value: AuthUser | NextResponse): value is AuthUser {
  return !(value instanceof NextResponse);
}
