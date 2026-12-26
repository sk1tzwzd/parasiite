import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db";
import { hashPassword } from "@/lib/auth/password";
import { generateTempPassword } from "@/lib/auth/provision";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import {
  looksLikeEmail,
  normalizeEmail,
  normalizeUsername,
  syntheticEmailForUsername,
} from "@/lib/auth/identity";
import { planFromFeatures, type Plan } from "@/lib/types";

export const dynamic = "force-dynamic";

const userSelect = {
  id: true,
  email: true,
  username: true,
  name: true,
  role: true,
  plan: true,
  planExpiresAt: true,
  vouchNote: true,
  status: true,
  createdAt: true,
  _count: { select: { targets: true } },
} as const;

function enrichUser<T extends { plan: string; planExpiresAt: Date | null; status: string }>(u: T) {
  const expiresAt = u.planExpiresAt ? new Date(u.planExpiresAt) : null;
  const vouchExpired = !!(expiresAt && expiresAt.getTime() < Date.now());
  return {
    ...u,
    isVouch: !!u.planExpiresAt,
    vouchExpired,
    // Treat past-expiry as expired even if status not yet flipped
    status: vouchExpired && u.status === "ACTIVE" ? "EXPIRED" : u.status,
    features: {
      core: true as const,
      leads: u.plan === "AGENCY",
    },
  };
}

export async function GET() {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;

  const users = await prisma.user.findMany({
    orderBy: { createdAt: "desc" },
    select: userSelect,
  });
  return NextResponse.json({ users: users.map(enrichUser) });
}

const createSchema = z
  .object({
    /** Username and/or email — at least one required. */
    username: z.string().min(2).max(40).optional(),
    email: z.string().max(200).optional(),
    password: z.string().min(8).max(200).optional(),
    generatePassword: z.boolean().optional(),
    name: z.string().max(120).optional(),
    role: z.enum(["ADMIN", "USER"]).optional(),
    plan: z.enum(["OPS", "AGENCY"]).optional(),
    vouch: z.boolean().optional(),
    days: z.number().int().min(1).max(3650).optional(),
    features: z
      .object({
        leads: z.boolean().optional(),
      })
      .optional(),
    vouchNote: z.string().max(500).optional().nullable(),
  })
  .refine((d) => !!(d.username?.trim() || d.email?.trim()), {
    message: "Username or email is required.",
  });

const patchSchema = z.object({
  id: z.string().min(1),
  status: z.enum(["ACTIVE", "DISABLED"]).optional(),
  role: z.enum(["ADMIN", "USER"]).optional(),
  plan: z.enum(["OPS", "AGENCY"]).optional(),
  features: z
    .object({
      leads: z.boolean().optional(),
    })
    .optional(),
  days: z.number().int().min(1).max(3650).nullable().optional(),
  vouchNote: z.string().max(500).optional().nullable(),
  password: z.string().min(8).max(200).optional(),
  /** Display name shown in the app shell (not the login email). */
  name: z.string().max(120).optional().nullable(),
  username: z.string().min(2).max(40).optional().nullable(),
});

export async function POST(req: Request) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;

  const body = await req.json().catch(() => null);
  const parsed = createSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: parsed.error.issues[0]?.message || "Invalid request" },
      { status: 400 }
    );
  }

  const isVouch = !!parsed.data.vouch;
  if (isVouch && !parsed.data.days) {
    return NextResponse.json({ error: "Vouch accounts require a duration in days." }, { status: 400 });
  }

  let username: string | null = null;
  if (parsed.data.username?.trim()) {
    username = normalizeUsername(parsed.data.username);
    if (!username) {
      return NextResponse.json(
        { error: "Username must be 2–40 chars: letters, numbers, . _ -" },
        { status: 400 }
      );
    }
  }

  let email: string;
  if (parsed.data.email?.trim()) {
    const raw = parsed.data.email.trim();
    if (!looksLikeEmail(raw)) {
      // Treat as username if they typed a bare handle into email field
      if (!username) {
        username = normalizeUsername(raw);
        if (!username) {
          return NextResponse.json({ error: "Enter a valid email or username." }, { status: 400 });
        }
        email = syntheticEmailForUsername(username);
      } else {
        return NextResponse.json({ error: "Enter a valid email address." }, { status: 400 });
      }
    } else {
      email = normalizeEmail(raw);
      if (!email.includes("@")) {
        return NextResponse.json({ error: "Enter a valid email address." }, { status: 400 });
      }
    }
  } else if (username) {
    email = syntheticEmailForUsername(username);
  } else {
    return NextResponse.json({ error: "Username or email is required." }, { status: 400 });
  }

  const name =
    parsed.data.name?.replace(/[\0-\x1f\x7f]/g, "").trim().slice(0, 120) ||
    username ||
    null;

  const existingEmail = await prisma.user.findUnique({ where: { email } });
  if (existingEmail) {
    return NextResponse.json({ error: "A user with that email already exists." }, { status: 409 });
  }
  if (username) {
    const existingUser = await prisma.user.findUnique({ where: { username } });
    if (existingUser) {
      return NextResponse.json({ error: "That username is already taken." }, { status: 409 });
    }
  }

  let plan: Plan = parsed.data.plan ?? "OPS";
  if (isVouch || parsed.data.features) {
    plan = planFromFeatures({ leads: parsed.data.features?.leads });
  }

  const shouldGenerate = !!parsed.data.generatePassword || (!parsed.data.password && isVouch);
  if (!parsed.data.password && !shouldGenerate) {
    return NextResponse.json({ error: "Provide a password or set generatePassword." }, { status: 400 });
  }
  const plainPassword = shouldGenerate ? generateTempPassword() : parsed.data.password!;
  const passwordHash = await hashPassword(plainPassword);
  const planExpiresAt =
    isVouch && parsed.data.days
      ? new Date(Date.now() + parsed.data.days * 86_400_000)
      : null;

  const user = await prisma.user.create({
    data: {
      email,
      username,
      passwordHash,
      name,
      role: parsed.data.role ?? "USER",
      plan,
      planExpiresAt,
      vouchNote: isVouch
        ? parsed.data.vouchNote?.replace(/[\0-\x1f\x7f]/g, "").trim().slice(0, 500) || null
        : null,
      status: "ACTIVE",
    },
    select: userSelect,
  });

  return NextResponse.json(
    {
      user: enrichUser(user),
      temporaryPassword: shouldGenerate ? plainPassword : undefined,
      loginAs: username || email,
    },
    { status: 201 }
  );
}

export async function PATCH(req: Request) {
  const admin = await requireHiddenAdminApi();
  if (!isAuthUser(admin)) return admin;

  const body = await req.json().catch(() => null);
  const parsed = patchSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid request", details: parsed.error.flatten() }, { status: 400 });
  }

  const existing = await prisma.user.findUnique({ where: { id: parsed.data.id } });
  if (!existing) {
    return NextResponse.json({ error: "User not found." }, { status: 404 });
  }

  const data: {
    status?: string;
    role?: string;
    plan?: string;
    planExpiresAt?: Date | null;
    vouchNote?: string | null;
    passwordHash?: string;
    name?: string | null;
    username?: string | null;
  } = {};

  if (parsed.data.status) data.status = parsed.data.status;
  if (parsed.data.role) data.role = parsed.data.role;
  if (parsed.data.features) {
    data.plan = planFromFeatures(parsed.data.features);
  } else if (parsed.data.plan) {
    data.plan = parsed.data.plan;
  }
  if (parsed.data.days === null) {
    data.planExpiresAt = null;
  } else if (typeof parsed.data.days === "number") {
    data.planExpiresAt = new Date(Date.now() + parsed.data.days * 86_400_000);
    // Re-enable if extending an expired vouch
    if (existing.status === "DISABLED" || existing.status === "ACTIVE") {
      data.status = "ACTIVE";
    }
  }
  if (parsed.data.vouchNote !== undefined) {
    data.vouchNote = parsed.data.vouchNote?.replace(/[\0-\x1f\x7f]/g, "").trim().slice(0, 500) || null;
  }
  if (parsed.data.password) {
    data.passwordHash = await hashPassword(parsed.data.password);
  }
  if (parsed.data.name !== undefined) {
    if (parsed.data.name === null || parsed.data.name === "") {
      data.name = null;
    } else {
      data.name = parsed.data.name.replace(/[\0-\x1f\x7f]/g, "").trim().slice(0, 120) || null;
    }
  }
  if (parsed.data.username !== undefined) {
    if (parsed.data.username === null || parsed.data.username === "") {
      data.username = null;
    } else {
      const u = normalizeUsername(parsed.data.username);
      if (!u) {
        return NextResponse.json({ error: "Invalid username." }, { status: 400 });
      }
      const clash = await prisma.user.findFirst({
        where: { username: u, NOT: { id: existing.id } },
      });
      if (clash) {
        return NextResponse.json({ error: "That username is already taken." }, { status: 409 });
      }
      data.username = u;
    }
  }

  const user = await prisma.user.update({
    where: { id: parsed.data.id },
    data,
    select: userSelect,
  });

  return NextResponse.json({ user: enrichUser(user) });
}
