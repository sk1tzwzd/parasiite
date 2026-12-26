import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { isExecutionDenied } from "@/lib/campaigns/access-control";
import { recoverGitMetadata } from "@/lib/hunting/git";
import { recoverGitRepository } from "@/lib/hunting/git-objects";

export const maxDuration = 300;

const schema = z.object({
  hostname: z.string().min(1).max(253).regex(/^[a-z0-9.-]+$/i),
  deep: z.boolean().optional(),
});

export async function POST(req: Request) {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  const parsed = schema.safeParse(await req.json().catch(() => ({})));
  if (!parsed.success) return NextResponse.json({ error: "Provide one hostname." }, { status: 400 });
  const hostname = parsed.data.hostname.toLowerCase();
  try {
    const target = await prisma.target.create({
      data: {
        userId: maybe.userId,
        name: `git:${hostname}`.slice(0, 120),
        type: "WEBSITE",
        reference: `https://${hostname}`,
        scanConfig: JSON.stringify({ type: "WEBSITE", url: `https://${hostname}`, authorized: true }),
      },
      select: { id: true },
    });
    const scan = await prisma.scan.create({
      data: { targetId: target.id, status: "DONE", type: "WEBSITE", summary: "git metadata harvest", riskScore: 0 },
      select: { id: true },
    });
    const result = await recoverGitMetadata({ hostname, scanId: scan.id, userId: maybe.userId });
    const repo = parsed.data.deep && result.exposed && result.base
      ? await recoverGitRepository({ base: result.base, hostname, userId: maybe.userId, scanId: scan.id })
      : null;
    await prisma.scan.update({
      where: { id: scan.id },
      data: {
        summary: result.exposed
          ? `Exposed .git metadata: ${result.files.length} file(s), ${result.secrets} secret-shaped value(s)${repo ? `; repo: ${repo.files} source file(s) in dump ${repo.dumpId ?? "none"}` : ""}`
          : "No exposed .git metadata",
        riskScore: result.exposed ? (result.secrets || (repo?.secrets ?? 0) ? 80 : 55) : 0,
      },
    });
    return NextResponse.json({ scanId: scan.id, ...result, repo });
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "Git harvest failed." },
      { status: isExecutionDenied(error) ? 403 : 409 },
    );
  }
}
