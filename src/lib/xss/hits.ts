/**
 * XSS exfil collector store — hits beamed to /api/xss-collect are stored in a
 * raw-SQL table (created on first use).
 */
import { randomUUID } from "node:crypto";
import { prisma } from "@/lib/db";

export type XssHit = {
  id: string;
  data: string | null;
  ip: string | null;
  ua: string | null;
  referer: string | null;
  createdAt: number;
};

let ensured: Promise<void> | null = null;

export function ensureXssTable(): Promise<void> {
  if (!ensured) {
    ensured = (async () => {
      await prisma.$executeRawUnsafe(
        `CREATE TABLE IF NOT EXISTS "XssHit" (
          "id" TEXT NOT NULL PRIMARY KEY,
          "data" TEXT,
          "ip" TEXT,
          "ua" TEXT,
          "referer" TEXT,
          "createdAt" BIGINT NOT NULL
        )`
      );
      await prisma.$executeRawUnsafe(`CREATE INDEX IF NOT EXISTS "XssHit_createdAt_idx" ON "XssHit" ("createdAt")`);
    })().catch((error) => {
      ensured = null;
      throw error;
    });
  }
  return ensured;
}

export async function recordXssHit(input: { data: string; ip?: string | null; ua?: string | null; referer?: string | null }): Promise<void> {
  await ensureXssTable();
  await prisma.$executeRawUnsafe(
    `INSERT INTO "XssHit" ("id","data","ip","ua","referer","createdAt") VALUES (?,?,?,?,?,?)`,
    randomUUID(),
    input.data.slice(0, 4000),
    input.ip ? input.ip.slice(0, 100) : null,
    input.ua ? input.ua.slice(0, 300) : null,
    input.referer ? input.referer.slice(0, 500) : null,
    Date.now()
  );
}

export async function listXssHits(limit = 200): Promise<XssHit[]> {
  await ensureXssTable();
  const n = Math.max(1, Math.min(Math.floor(limit), 500));
  const rows = await prisma.$queryRawUnsafe<Array<Record<string, unknown>>>(
    `SELECT "id","data","ip","ua","referer","createdAt" FROM "XssHit" ORDER BY "createdAt" DESC LIMIT ${n}`
  );
  return rows.map((r) => ({
    id: String(r.id),
    data: r.data == null ? null : String(r.data),
    ip: r.ip == null ? null : String(r.ip),
    ua: r.ua == null ? null : String(r.ua),
    referer: r.referer == null ? null : String(r.referer),
    createdAt: Number(r.createdAt),
  }));
}
