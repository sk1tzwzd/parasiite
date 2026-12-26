import { NextResponse } from "next/server";
import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { prisma } from "@/lib/db";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { dumpDirectory } from "@/lib/exploits/db-dump";
import { buildStoredZip } from "@/lib/util/zip";

export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  const { id } = await params;
  const dump = await prisma.sqlDump.findFirst({ where: { id, userId: maybe.userId }, select: { id: true, status: true, target: true } });
  if (!dump) return NextResponse.json({ error: "Dump not found." }, { status: 404 });
  if (dump.status !== "DONE" && dump.status !== "PARTIAL") return NextResponse.json({ error: "The dump is not complete yet." }, { status: 409 });

  const dir = path.join(dumpDirectory(), id);
  let entries: string[] = [];
  try {
    entries = (await readdir(dir)).filter((entry) => !entry.includes("/") && !entry.includes("\\"));
  } catch {
    return NextResponse.json({ error: "Dump files are missing on disk." }, { status: 410 });
  }
  const files: Array<{ path: string; content: Buffer }> = [];
  for (const entry of entries.slice(0, 200)) {
    files.push({ path: entry, content: await readFile(path.join(dir, entry)) });
  }
  const zip = buildStoredZip(files);
  const safeName = dump.target.replace(/[^A-Za-z0-9._-]+/g, "_").slice(0, 80) || "dump";
  return new NextResponse(new Uint8Array(zip), {
    headers: {
      "Content-Type": "application/zip",
      "Content-Disposition": `attachment; filename="${safeName}-${id}.zip"`,
      "Cache-Control": "no-store",
    },
  });
}
