import { NextResponse } from "next/server";
import { prisma } from "@/lib/db";
import { isAuthUser, requireHiddenAdminApi } from "@/lib/auth/guards";
import { credentialRank, credentialValue } from "@/lib/loot/credentials";

export const dynamic = "force-dynamic";

const KINDS = new Set(["LOGIN", "API_KEY", "WALLET", "SSH_KEY", "CONNECTION", "OTHER"]);

export async function GET(req: Request) {
  const maybe = await requireHiddenAdminApi();
  if (!isAuthUser(maybe)) return maybe;
  const url = new URL(req.url);
  const q = (url.searchParams.get("q") ?? "").trim().slice(0, 120);
  const kindParam = url.searchParams.get("kind");
  const kind = kindParam && KINDS.has(kindParam) ? kindParam : null;
  const limit = Math.min(Math.max(Number(url.searchParams.get("limit") ?? 200) || 200, 1), 500);

  const rows = await prisma.lootCredential.findMany({
    where: {
      userId: maybe.userId,
      ...(kind ? { kind } : {}),
      ...(q
        ? {
            OR: [
              { login: { contains: q } },
              { provider: { contains: q } },
              { label: { contains: q } },
              { sourceUrl: { contains: q } },
            ],
          }
        : {}),
    },
    orderBy: [{ lastSeenAt: "desc" }],
    take: limit,
    select: {
      id: true, kind: true, login: true, label: true, provider: true, masked: true,
      sourceUrl: true, sourceKind: true, detectorId: true, validationStatus: true,
      validationDetail: true, lastCheckedAt: true, seenCount: true, confidence: true, sourceCount: true,
      firstSeenAt: true, lastSeenAt: true, hashType: true, crackStatus: true, crackedMasked: true,
    },
  });
  const credentials = rows
    .map((row) => ({ ...row, valueScore: credentialValue(row.kind, row.validationStatus), rank: credentialRank(row) }))
    .sort((a, b) => b.rank - a.rank || b.lastSeenAt.getTime() - a.lastSeenAt.getTime());
  return NextResponse.json({ credentials, limit });
}
