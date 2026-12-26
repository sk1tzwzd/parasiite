import Link from "next/link";
import { notFound } from "next/navigation";
import { ArrowLeft } from "lucide-react";
import { prisma } from "@/lib/db";
import { requireUser } from "@/lib/auth/guards";
import { compareScans } from "@/lib/reports";
import { SeverityBadge } from "@/components/SeverityBadge";
import type { Severity } from "@/lib/types";

export const dynamic = "force-dynamic";

export default async function CompareScanPage({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<{ with?: string }>;
}) {
  const user = await requireUser();
  const { id } = await params;
  const sp = await searchParams;

  const current = await prisma.scan.findFirst({
    where: { id, target: { userId: user.userId } },
    include: { findings: true, target: true },
  });
  if (!current) notFound();

  const previous =
    (sp.with
      ? await prisma.scan.findFirst({
          where: { id: sp.with, targetId: current.targetId, target: { userId: user.userId } },
          include: { findings: true },
        })
      : null) ||
    (await prisma.scan.findFirst({
      where: {
        targetId: current.targetId,
        status: "DONE",
        id: { not: current.id },
        createdAt: { lt: current.createdAt },
      },
      orderBy: { createdAt: "desc" },
      include: { findings: true },
    }));

  const siblings = await prisma.scan.findMany({
    where: { targetId: current.targetId, status: "DONE", target: { userId: user.userId } },
    orderBy: { createdAt: "desc" },
    take: 20,
    select: { id: true, createdAt: true, riskScore: true },
  });

  const diff = previous ? compareScans(previous, current) : null;
  const deltaColor = diff ? (diff.riskDelta > 0 ? "var(--danger)" : diff.riskDelta < 0 ? "var(--success)" : "var(--foreground)") : undefined;

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <Link href={`/app/scans/${id}`} className="inline-flex items-center gap-1.5 text-sm text-[var(--muted)] hover:text-[var(--foreground)]">
        <ArrowLeft size={15} /> Back to scan
      </Link>
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">Compare scans</h1>
        <p className="mt-1 text-sm text-[var(--muted)]">{current.target.name}</p>
      </div>

      <div className="card space-y-2 p-4 text-sm">
        <p className="label">Compare against</p>
        <div className="flex flex-wrap gap-2">
          {siblings
            .filter((s) => s.id !== current.id)
            .map((s) => (
              <Link
                key={s.id}
                href={`/app/scans/${id}/compare?with=${s.id}`}
                className={`chip ${previous?.id === s.id ? "chip-active" : ""}`}
              >
                {new Date(s.createdAt).toLocaleDateString()} · {s.riskScore}
              </Link>
            ))}
        </div>
      </div>

      {!previous || !diff ? (
        <p className="text-sm text-[var(--muted)]">No earlier scan to compare.</p>
      ) : (
        <div className="space-y-4">
          <div className="card grid gap-3 p-4 sm:grid-cols-3">
            <div>
              <p className="label">Previous risk</p>
              <p className="text-2xl font-semibold tracking-tight">{previous.riskScore}</p>
            </div>
            <div>
              <p className="label">Current risk</p>
              <p className="text-2xl font-semibold tracking-tight">{current.riskScore}</p>
            </div>
            <div>
              <p className="label">Change</p>
              <p className="text-2xl font-semibold tracking-tight" style={{ color: deltaColor }}>
                {diff.riskDelta >= 0 ? `+${diff.riskDelta}` : diff.riskDelta}
              </p>
            </div>
          </div>
          <div className="card p-4">
            <h2 className="text-sm font-semibold">New findings ({diff.added.length})</h2>
            <ul className="mt-3 space-y-2">
              {diff.added.map((f) => (
                <li key={`${f.severity}-${f.title}`} className="flex items-center gap-2 text-sm">
                  <SeverityBadge severity={f.severity as Severity} />
                  {f.title}
                </li>
              ))}
              {diff.added.length === 0 && <li className="text-sm text-[var(--muted)]">None</li>}
            </ul>
          </div>
          <div className="card p-4">
            <h2 className="text-sm font-semibold">Resolved ({diff.removed.length})</h2>
            <ul className="mt-3 space-y-2">
              {diff.removed.map((f) => (
                <li key={`${f.severity}-${f.title}`} className="flex items-center gap-2 text-sm text-[var(--muted)]">
                  <SeverityBadge severity={f.severity as Severity} />
                  {f.title}
                </li>
              ))}
              {diff.removed.length === 0 && <li className="text-sm text-[var(--muted)]">None</li>}
            </ul>
          </div>
        </div>
      )}
    </div>
  );
}
