/**
 * AI agent run store — LLM agent runs + per-item verdicts.
 * Raw SQL tables created on first use (same pattern as the WebAgent store),
 * so no Prisma migration is required.
 */
import { randomUUID } from "node:crypto";
import { prisma } from "../db";

export type AiRun = {
  id: string;
  userId: string;
  agent: string;
  status: string;
  inputSummary: string | null;
  outputJson: string | null;
  error: string | null;
  tokensIn: number;
  tokensOut: number;
  itemsCount: number;
  createdAt: number;
  finishedAt: number | null;
};

export type AiRunItem = {
  id: string;
  runId: string;
  userId: string;
  kind: string;
  refId: string | null;
  label: string | null;
  verdict: string;
  confidence: number;
  reason: string | null;
  action: string | null;
  createdAt: number;
};

let ensured: Promise<void> | null = null;

export function ensureAiTables(): Promise<void> {
  if (!ensured) {
    ensured = (async () => {
      await prisma.$executeRawUnsafe(
        `CREATE TABLE IF NOT EXISTS "AiRun" (
          "id" TEXT NOT NULL PRIMARY KEY,
          "userId" TEXT NOT NULL,
          "agent" TEXT NOT NULL,
          "status" TEXT NOT NULL DEFAULT 'RUNNING',
          "inputSummary" TEXT,
          "outputJson" TEXT,
          "error" TEXT,
          "tokensIn" INTEGER NOT NULL DEFAULT 0,
          "tokensOut" INTEGER NOT NULL DEFAULT 0,
          "itemsCount" INTEGER NOT NULL DEFAULT 0,
          "createdAt" BIGINT NOT NULL,
          "finishedAt" BIGINT
        )`
      );
      await prisma.$executeRawUnsafe(
        `CREATE INDEX IF NOT EXISTS "AiRun_userId_createdAt_idx" ON "AiRun" ("userId", "createdAt")`
      );
      await prisma.$executeRawUnsafe(
        `CREATE TABLE IF NOT EXISTS "AiRunItem" (
          "id" TEXT NOT NULL PRIMARY KEY,
          "runId" TEXT NOT NULL,
          "userId" TEXT NOT NULL,
          "kind" TEXT NOT NULL,
          "refId" TEXT,
          "label" TEXT,
          "verdict" TEXT NOT NULL,
          "confidence" INTEGER NOT NULL DEFAULT 0,
          "reason" TEXT,
          "action" TEXT,
          "createdAt" BIGINT NOT NULL
        )`
      );
      await prisma.$executeRawUnsafe(
        `CREATE INDEX IF NOT EXISTS "AiRunItem_userId_kind_refId_idx" ON "AiRunItem" ("userId", "kind", "refId")`
      );
      await prisma.$executeRawUnsafe(
        `CREATE INDEX IF NOT EXISTS "AiRunItem_runId_idx" ON "AiRunItem" ("runId")`
      );
    })().catch((error) => {
      ensured = null;
      throw error;
    });
  }
  return ensured;
}

function normRun(row: Record<string, unknown>): AiRun {
  return {
    id: String(row.id),
    userId: String(row.userId),
    agent: String(row.agent),
    status: String(row.status),
    inputSummary: row.inputSummary == null ? null : String(row.inputSummary),
    outputJson: row.outputJson == null ? null : String(row.outputJson),
    error: row.error == null ? null : String(row.error),
    tokensIn: Number(row.tokensIn ?? 0),
    tokensOut: Number(row.tokensOut ?? 0),
    itemsCount: Number(row.itemsCount ?? 0),
    createdAt: Number(row.createdAt),
    finishedAt: row.finishedAt == null ? null : Number(row.finishedAt),
  };
}

function normItem(row: Record<string, unknown>): AiRunItem {
  return {
    id: String(row.id),
    runId: String(row.runId),
    userId: String(row.userId),
    kind: String(row.kind),
    refId: row.refId == null ? null : String(row.refId),
    label: row.label == null ? null : String(row.label),
    verdict: String(row.verdict),
    confidence: Number(row.confidence ?? 0),
    reason: row.reason == null ? null : String(row.reason),
    action: row.action == null ? null : String(row.action),
    createdAt: Number(row.createdAt),
  };
}

export async function createRun(userId: string, agent: string, inputSummary: string): Promise<string> {
  await ensureAiTables();
  const id = randomUUID();
  await prisma.$executeRawUnsafe(
    `INSERT INTO "AiRun" ("id","userId","agent","status","inputSummary","createdAt") VALUES (?,?,?,'RUNNING',?,?)`,
    id,
    userId,
    agent,
    inputSummary.slice(0, 500),
    Date.now()
  );
  return id;
}

export async function finishRun(
  id: string,
  patch: { status: "DONE" | "ERROR"; outputJson?: string; error?: string; tokensIn?: number; tokensOut?: number; itemsCount?: number }
): Promise<void> {
  await ensureAiTables();
  await prisma.$executeRawUnsafe(
    `UPDATE "AiRun" SET "status" = ?, "outputJson" = ?, "error" = ?, "tokensIn" = ?, "tokensOut" = ?, "itemsCount" = ?, "finishedAt" = ? WHERE "id" = ?`,
    patch.status,
    patch.outputJson ?? null,
    patch.error ? patch.error.slice(0, 1000) : null,
    patch.tokensIn ?? 0,
    patch.tokensOut ?? 0,
    patch.itemsCount ?? 0,
    Date.now(),
    id
  );
}

export async function addItems(
  runId: string,
  userId: string,
  kind: string,
  items: Array<{ refId?: string | null; label?: string | null; verdict: string; confidence?: number; reason?: string | null; action?: string | null }>
): Promise<number> {
  await ensureAiTables();
  const now = Date.now();
  let inserted = 0;
  for (const item of items.slice(0, 200)) {
    await prisma.$executeRawUnsafe(
      `INSERT INTO "AiRunItem" ("id","runId","userId","kind","refId","label","verdict","confidence","reason","action","createdAt") VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
      randomUUID(),
      runId,
      userId,
      kind,
      item.refId ?? null,
      item.label ? item.label.slice(0, 200) : null,
      item.verdict.slice(0, 40),
      Math.max(0, Math.min(100, Math.round(item.confidence ?? 0))),
      item.reason ? item.reason.slice(0, 600) : null,
      item.action ? item.action.slice(0, 200) : null,
      now
    );
    inserted++;
  }
  return inserted;
}

export async function existingRefIds(userId: string, kind: string): Promise<Set<string>> {
  await ensureAiTables();
  const rows = await prisma.$queryRawUnsafe<Array<{ refId: string }>>(
    `SELECT DISTINCT "refId" FROM "AiRunItem" WHERE "userId" = ? AND "kind" = ? AND "refId" IS NOT NULL`,
    userId,
    kind
  );
  return new Set(rows.map((r) => r.refId));
}

export async function listRuns(userId: string, limit = 20): Promise<AiRun[]> {
  await ensureAiTables();
  const n = Math.max(1, Math.min(Math.floor(limit), 100));
  const rows = await prisma.$queryRawUnsafe<Array<Record<string, unknown>>>(
    `SELECT * FROM "AiRun" WHERE "userId" = ? ORDER BY "createdAt" DESC LIMIT ${n}`,
    userId
  );
  return rows.map(normRun);
}

export async function getRun(runId: string, userId: string): Promise<AiRun | null> {
  await ensureAiTables();
  const rows = await prisma.$queryRawUnsafe<Array<Record<string, unknown>>>(
    `SELECT * FROM "AiRun" WHERE "id" = ? AND "userId" = ? LIMIT 1`,
    runId,
    userId
  );
  return rows[0] ? normRun(rows[0]) : null;
}

export async function listRunItems(runId: string, limit = 100): Promise<AiRunItem[]> {
  await ensureAiTables();
  const n = Math.max(1, Math.min(Math.floor(limit), 500));
  const rows = await prisma.$queryRawUnsafe<Array<Record<string, unknown>>>(
    `SELECT * FROM "AiRunItem" WHERE "runId" = ? ORDER BY "confidence" DESC, "createdAt" ASC LIMIT ${n}`,
    runId
  );
  return rows.map(normItem);
}

export async function latestItems(userId: string, kind: string, limit = 50): Promise<AiRunItem[]> {
  await ensureAiTables();
  const n = Math.max(1, Math.min(Math.floor(limit), 200));
  const rows = await prisma.$queryRawUnsafe<Array<Record<string, unknown>>>(
    `SELECT * FROM "AiRunItem" WHERE "userId" = ? AND "kind" = ? ORDER BY "createdAt" DESC, "confidence" DESC LIMIT ${n}`,
    userId,
    kind
  );
  return rows.map(normItem);
}
