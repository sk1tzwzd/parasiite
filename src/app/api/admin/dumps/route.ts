import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { isExecutionDenied } from "@/lib/campaigns/access-control";
import { dumpDiskUsage, listDumps, startSqlDump } from "@/lib/exploits/db-dump";

export const dynamic = "force-dynamic";

export async function GET() {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  return NextResponse.json({ dumps: await listDumps(maybe.userId), usage: await dumpDiskUsage() });
}

const schema = z.object({
  runId: z.string().min(1).max(64),
  profile: z.enum(["CREDENTIALS_ONLY", "FULL", "SCHEMA"]).optional(),
  maxRowsPerTable: z.coerce.number().int().min(1).max(15_000).optional(),
  maxTotalBytes: z.coerce.number().int().min(1024).max(100 * 1024 * 1024).optional(),
  maxTables: z.coerce.number().int().min(1).max(25).optional(),
});

export async function POST(req: Request) {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  const parsed = schema.safeParse(await req.json().catch(() => null));
  if (!parsed.success) return NextResponse.json({ error: "Provide a runId." }, { status: 400 });
  const run = await prisma.exploitRun.findFirst({
    where: { id: parsed.data.runId, userId: maybe.userId, status: "DONE", success: true },
    select: { id: true, kind: true, target: true, scanId: true, findingId: true },
  });
  if (!run) return NextResponse.json({ error: "Run not found or did not succeed." }, { status: 404 });
  if (run.kind !== "SQLI" && run.kind !== "DBTAKEOVER") {
    return NextResponse.json({ error: "Dumps require a proven SQL injection or database-read run." }, { status: 409 });
  }
  let kind: "SQL" | "MONGO" | "ELASTIC" | "REDIS" = "SQL";
  let url: string | undefined;
  let param: string | undefined;
  let host: string | undefined;
  let port: number | undefined;
  let baseUrl: string | undefined;
  if (run.kind === "SQLI") {
    const match = run.target.match(/^(https?:\/\/\S+) \[([^\]]+)\]$/);
    if (!match) return NextResponse.json({ error: "The run target does not carry an exact URL and parameter." }, { status: 409 });
    url = match[1]!;
    param = match[2]!;
  } else {
    const hostMatch = run.target.match(/^([a-z0-9.-]+):(\d{1,5})$/i);
    if (hostMatch) {
      host = hostMatch[1]!.toLowerCase();
      port = Number(hostMatch[2]);
      kind = port === 27017 ? "MONGO" : port === 6379 ? "REDIS" : "SQL";
      if (kind === "SQL") return NextResponse.json({ error: "Only MongoDB (27017) and Redis (6379) dumps are supported for host targets." }, { status: 409 });
    } else {
      const urlMatch = run.target.match(/^https?:\/\/[^\s]+$/i);
      if (!urlMatch) return NextResponse.json({ error: "The run target is not a supported database endpoint." }, { status: 409 });
      baseUrl = new URL(run.target).origin;
      kind = "ELASTIC";
    }
  }
  try {
    const dump = await startSqlDump({
      userId: maybe.userId,
      kind,
      profile: kind === "SQL" ? (parsed.data.profile ?? "CREDENTIALS_ONLY") : "CREDENTIALS_ONLY",
      ...(kind === "SQL" ? { maxRowsPerTable: parsed.data.maxRowsPerTable, maxTotalBytes: parsed.data.maxTotalBytes, maxTables: parsed.data.maxTables } : {}),
      url,
      param,
      host,
      port,
      baseUrl,
      scanId: run.scanId,
      findingId: run.findingId,
      runId: run.id,
      target: run.target,
    });
    return NextResponse.json({ dump }, { status: 202 });
  } catch (error) {
    return NextResponse.json(
      { error: error instanceof Error ? error.message : "Dump could not start." },
      { status: isExecutionDenied(error) ? 403 : 409 }
    );
  }
}
