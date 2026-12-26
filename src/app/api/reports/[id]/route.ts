/** Single bug bounty report: get, mark reported/dismissed, export markdown. */
import { NextRequest, NextResponse } from "next/server";
import { prisma } from "@/lib/db";
import { requireUserApi } from "@/lib/auth/guards";
import { renderMarkdown } from "@/lib/reports/bugbounty";

function unauthorized(res: unknown): res is NextResponse {
  return res instanceof NextResponse;
}

export async function GET(req: NextRequest, { params }: { params: Promise<{ id: string }> }) {
  const maybe = await requireUserApi();
  if (unauthorized(maybe)) return maybe;
  const user = maybe;
  const { id } = await params;
  const report = await prisma.bugBountyReport.findFirst({
    where: { id, userId: user.userId },
  });
  if (!report) return NextResponse.json({ error: "Not found" }, { status: 404 });
  const url = new URL(req.url);
  if (url.searchParams.get("format") === "markdown") {
    return new NextResponse(renderMarkdown(report), {
      headers: {
        "Content-Type": "text/markdown; charset=utf-8",
        "Content-Disposition": `attachment; filename="report-${id}.md"`,
      },
    });
  }
  return NextResponse.json(report);
}

export async function PATCH(req: NextRequest, { params }: { params: Promise<{ id: string }> }) {
  const maybe = await requireUserApi();
  if (unauthorized(maybe)) return maybe;
  const user = maybe;
  const { id } = await params;
  const body = await req.json().catch(() => null);
  const status = body?.status;
  if (!["DRAFT", "REPORTED", "DISMISSED"].includes(status)) {
    return NextResponse.json({ error: "status must be DRAFT | REPORTED | DISMISSED" }, { status: 400 });
  }
  const report = await prisma.bugBountyReport.findFirst({
    where: { id, userId: user.userId },
    select: { id: true },
  });
  if (!report) return NextResponse.json({ error: "Not found" }, { status: 404 });
  const updated = await prisma.bugBountyReport.update({
    where: { id },
    data: { status, reportedAt: status === "REPORTED" ? new Date() : null },
    select: { id: true, status: true, reportedAt: true },
  });
  return NextResponse.json(updated);
}
