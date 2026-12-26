import { NextResponse } from "next/server";
import { randomBytes } from "node:crypto";
import { z } from "zod";
import { prisma } from "@/lib/db";
import { isAuthUser, requireUserApi } from "@/lib/auth/guards";
import { SITE_URL } from "@/lib/site";
import { sendEmail } from "@/lib/notify";

export const dynamic = "force-dynamic";

export async function GET() {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;

  let team = await prisma.team.findUnique({
    where: { ownerId: user.userId },
    include: {
      members: { select: { id: true, email: true, name: true, role: true, plan: true } },
      invites: { where: { acceptedAt: null }, orderBy: { createdAt: "desc" } },
    },
  });

  // Also show team if member
  if (!team && user.userId) {
    const me = await prisma.user.findUnique({
      where: { id: user.userId },
      select: { teamId: true },
    });
    if (me?.teamId) {
      team = await prisma.team.findUnique({
        where: { id: me.teamId },
        include: {
          members: { select: { id: true, email: true, name: true, role: true, plan: true } },
          invites: { where: { acceptedAt: null }, orderBy: { createdAt: "desc" } },
        },
      });
    }
  }

  return NextResponse.json({ team, isOwner: team?.ownerId === user.userId });
}

const createSchema = z.object({ name: z.string().min(2).max(80) });
const inviteSchema = z.object({
  email: z.string().email(),
  plan: z.enum(["OPS", "AGENCY"]).optional(),
});

export async function POST(req: Request) {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;
  const body = await req.json().catch(() => null);

  if (body?.action === "create") {
    const parsed = createSchema.safeParse(body);
    if (!parsed.success) return NextResponse.json({ error: "Invalid name" }, { status: 400 });
    const existing = await prisma.team.findUnique({ where: { ownerId: user.userId } });
    if (existing) return NextResponse.json({ error: "You already own a team." }, { status: 400 });
    const team = await prisma.team.create({
      data: {
        name: parsed.data.name,
        ownerId: user.userId,
      },
    });
    await prisma.user.update({ where: { id: user.userId }, data: { teamId: team.id } });
    return NextResponse.json({ team });
  }

  if (body?.action === "invite") {
    const parsed = inviteSchema.safeParse(body);
    if (!parsed.success) return NextResponse.json({ error: "Invalid invite" }, { status: 400 });
    const team = await prisma.team.findUnique({ where: { ownerId: user.userId } });
    if (!team) return NextResponse.json({ error: "Create a team first." }, { status: 400 });
    const token = randomBytes(24).toString("hex");
    const invite = await prisma.teamInvite.create({
      data: {
        teamId: team.id,
        email: parsed.data.email.toLowerCase(),
        token,
        plan: parsed.data.plan || "OPS",
      },
    });
    const link = `${SITE_URL}/login?invite=${token}`;
    await sendEmail({
      to: invite.email,
      subject: `You're invited to ${team.name} on PARASIITE`,
      text: `Join ${team.name}: ${link}\nAn admin will set your password after you reply, or use the invite flow.`,
      html: `<p>You've been invited to <strong>${team.name}</strong> on PARASIITE.</p><p><a href="${link}">Accept invite</a></p><p>Ask your admin to create your login if you don't have one yet.</p>`,
    });
    return NextResponse.json({ invite: { ...invite, link } });
  }

  return NextResponse.json({ error: "Unknown action" }, { status: 400 });
}
