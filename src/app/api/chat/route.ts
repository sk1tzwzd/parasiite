import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db";
import { chat, type ChatMessage } from "@/lib/claude";
import type { Severity } from "@/lib/types";
import { isAuthUser, requireUserApi } from "@/lib/auth/guards";

const chatSchema = z.object({
  scanId: z.string(),
  messages: z
    .array(
      z.object({
        role: z.enum(["user", "assistant"]),
        content: z.string().min(1).max(8000),
      })
    )
    .min(1)
    .max(30),
});

async function buildContext(scanId: string, userId: string): Promise<string | null> {
  const scan = await prisma.scan.findFirst({
    where: { id: scanId, target: { userId } },
    include: { target: true, findings: { orderBy: { createdAt: "asc" } } },
  });
  if (!scan) return null;

  const findings = scan.findings
    .map(
      (f, i) =>
        `${i + 1}. [${f.severity as Severity}] ${f.title} (${f.category})\n   ${f.description}${
          f.remediation ? `\n   Fix: ${f.remediation}` : ""
        }`
    )
    .join("\n");

  return `Target: ${scan.target.name} (${scan.type})
Risk score: ${scan.riskScore}/100
Summary: ${scan.summary ?? "n/a"}

Findings:
${findings || "(no findings recorded)"}`;
}

export async function POST(req: Request) {
  const user = await requireUserApi();
  if (!isAuthUser(user)) return user;

  const body = await req.json().catch(() => null);
  const parsed = chatSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Invalid request" }, { status: 400 });
  }

  const context = await buildContext(parsed.data.scanId, user.userId);
  if (!context) {
    return NextResponse.json({ error: "Scan not found" }, { status: 404 });
  }

  try {
    const reply = await chat(context, parsed.data.messages as ChatMessage[]);
    return NextResponse.json({ reply });
  } catch (e) {
    return NextResponse.json({ error: (e as Error).message }, { status: 500 });
  }
}
