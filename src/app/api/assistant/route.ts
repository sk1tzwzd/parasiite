import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db";
import { chat, type ChatMessage } from "@/lib/claude";
import type { Severity } from "@/lib/types";
import { isAuthUser, requireUserApi } from "@/lib/auth/guards";

export const dynamic = "force-dynamic";

const schema = z.object({
  messages: z
    .array(z.object({ role: z.enum(["user", "assistant"]), content: z.string().min(1).max(8000) }))
    .min(1)
    .max(30),
});

async function buildContext(userId: string): Promise<string> {
  const scope = { target: { userId } };
  const [scans, alerts, findings] = await Promise.all([
    prisma.scan.findMany({
      where: scope,
      orderBy: { createdAt: "desc" },
      take: 15,
      include: { target: { select: { name: true } } },
    }),
    prisma.alert.findMany({
      where: {
        AND: [{ OR: [{ userId }, { target: { userId } }] }, { read: false }],
      },
      orderBy: { createdAt: "desc" },
      take: 15,
    }),
    prisma.finding.groupBy({
      by: ["severity"],
      where: { scan: scope },
      _count: true,
    }),
  ]);

  const sevLine = findings.map((f) => `${f.severity as Severity}: ${f._count}`).join(", ") || "none";
  const scanLines = scans
    .map((s) => `- ${s.target.name} (${s.type}) risk ${s.riskScore}/100 [${s.status}]`)
    .join("\n");
  const alertLines = alerts.map((a) => `- [${a.severity}] ${a.title}`).join("\n") || "no open alerts";

  return `Portfolio overview.
Findings by severity: ${sevLine}

Recent scans:
${scanLines || "none"}

Open alerts:
${alertLines}`;
}

export async function POST(req: Request) {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;

  const body = await req.json().catch(() => null);
  const parsed = schema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid request" }, { status: 400 });
  }
  try {
    const context = await buildContext(user.userId);
    const reply = await chat(context, parsed.data.messages as ChatMessage[]);
    return NextResponse.json({ reply });
  } catch (e) {
    return NextResponse.json({ error: (e as Error).message }, { status: 500 });
  }
}
