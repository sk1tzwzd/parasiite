/**
 * Web-agent store — lightweight beacon/agent records + task queue, kept in the
 * existing SQLite database through raw SQL (tables are created on first use;
 * no Prisma migration is needed).
 */

import { randomUUID } from "node:crypto";
import { prisma } from "../db";

export type WebAgent = {
  id: string;
  token: string;
  url: string;
  host: string | null;
  os: string | null;
  user: string | null;
  cwd: string | null;
  php: string | null;
  software: string | null;
  extra: string | null;
  scanId: string | null;
  runId: string | null;
  status: string;
  lastSeenAt: number | null;
  createdAt: number;
};

export type WebAgentTask = {
  id: string;
  agentId: string;
  kind: string;
  params: string | null;
  status: string;
  result: string | null;
  createdAt: number;
  finishedAt: number | null;
};

let ensured: Promise<void> | null = null;

export function ensureAgentTables(): Promise<void> {
  if (!ensured) {
    ensured = (async () => {
      await prisma.$executeRawUnsafe(
        `CREATE TABLE IF NOT EXISTS "WebAgent" (
          "id" TEXT NOT NULL PRIMARY KEY,
          "token" TEXT NOT NULL,
          "url" TEXT NOT NULL,
          "host" TEXT,
          "os" TEXT,
          "user" TEXT,
          "cwd" TEXT,
          "php" TEXT,
          "software" TEXT,
          "extra" TEXT,
          "scanId" TEXT,
          "runId" TEXT,
          "status" TEXT NOT NULL DEFAULT 'ONLINE',
          "lastSeenAt" BIGINT,
          "createdAt" BIGINT NOT NULL
        )`
      );
      await prisma.$executeRawUnsafe(
        `CREATE TABLE IF NOT EXISTS "WebAgentTask" (
          "id" TEXT NOT NULL PRIMARY KEY,
          "agentId" TEXT NOT NULL,
          "kind" TEXT NOT NULL,
          "params" TEXT,
          "status" TEXT NOT NULL DEFAULT 'PENDING',
          "result" TEXT,
          "createdAt" BIGINT NOT NULL,
          "finishedAt" BIGINT
        )`
      );
    })().catch((e) => {
      ensured = null;
      throw e;
    });
  }
  return ensured;
}

function normAgent(row: Record<string, unknown>): WebAgent {
  const n = (v: unknown) => (v === null || v === undefined ? null : Number(v));
  return {
    id: String(row.id),
    token: String(row.token),
    url: String(row.url),
    host: row.host == null ? null : String(row.host),
    os: row.os == null ? null : String(row.os),
    user: row.user == null ? null : String(row.user),
    cwd: row.cwd == null ? null : String(row.cwd),
    php: row.php == null ? null : String(row.php),
    software: row.software == null ? null : String(row.software),
    extra: row.extra == null ? null : String(row.extra),
    scanId: row.scanId == null ? null : String(row.scanId),
    runId: row.runId == null ? null : String(row.runId),
    status: String(row.status ?? "ONLINE"),
    lastSeenAt: n(row.lastSeenAt),
    createdAt: Number(row.createdAt),
  };
}

function normTask(row: Record<string, unknown>): WebAgentTask {
  return {
    id: String(row.id),
    agentId: String(row.agentId),
    kind: String(row.kind),
    params: row.params == null ? null : String(row.params),
    status: String(row.status ?? "PENDING"),
    result: row.result == null ? null : String(row.result),
    createdAt: Number(row.createdAt),
    finishedAt: row.finishedAt == null ? null : Number(row.finishedAt),
  };
}

export async function listAgents(): Promise<WebAgent[]> {
  await ensureAgentTables();
  const rows = await prisma.$queryRawUnsafe<Array<Record<string, unknown>>>(
    `SELECT * FROM "WebAgent" ORDER BY "createdAt" DESC LIMIT 200`
  );
  return rows.map(normAgent);
}

export async function getAgent(id: string): Promise<WebAgent | null> {
  await ensureAgentTables();
  const rows = await prisma.$queryRawUnsafe<Array<Record<string, unknown>>>(
    `SELECT * FROM "WebAgent" WHERE "id" = ? LIMIT 1`,
    id
  );
  return rows[0] ? normAgent(rows[0]) : null;
}

export async function getAgentByUrl(url: string): Promise<WebAgent | null> {
  await ensureAgentTables();
  const rows = await prisma.$queryRawUnsafe<Array<Record<string, unknown>>>(
    `SELECT * FROM "WebAgent" WHERE "url" = ? LIMIT 1`,
    url
  );
  return rows[0] ? normAgent(rows[0]) : null;
}

export async function createAgent(input: {
  url: string;
  token: string;
  host?: string | null;
  os?: string | null;
  user?: string | null;
  cwd?: string | null;
  php?: string | null;
  software?: string | null;
  extra?: string | null;
  scanId?: string | null;
  runId?: string | null;
}): Promise<WebAgent> {
  await ensureAgentTables();
  const existing = await getAgentByUrl(input.url);
  const now = Date.now();
  if (existing) {
    await prisma.$executeRawUnsafe(
      `UPDATE "WebAgent" SET "token" = ?, "status" = 'ONLINE', "lastSeenAt" = ? WHERE "id" = ?`,
      input.token,
      now,
      existing.id
    );
    return { ...existing, token: input.token, status: "ONLINE", lastSeenAt: now };
  }
  const id = randomUUID();
  await prisma.$executeRawUnsafe(
    `INSERT INTO "WebAgent" ("id","token","url","host","os","user","cwd","php","software","extra","scanId","runId","status","lastSeenAt","createdAt")
     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,'ONLINE',?,?)`,
    id,
    input.token,
    input.url,
    input.host ?? null,
    input.os ?? null,
    input.user ?? null,
    input.cwd ?? null,
    input.php ?? null,
    input.software ?? null,
    input.extra ?? null,
    input.scanId ?? null,
    input.runId ?? null,
    now,
    now
  );
  return {
    id,
    token: input.token,
    url: input.url,
    host: input.host ?? null,
    os: input.os ?? null,
    user: input.user ?? null,
    cwd: input.cwd ?? null,
    php: input.php ?? null,
    software: input.software ?? null,
    extra: input.extra ?? null,
    scanId: input.scanId ?? null,
    runId: input.runId ?? null,
    status: "ONLINE",
    lastSeenAt: now,
    createdAt: now,
  };
}

export async function touchAgent(
  id: string,
  fields: {
    host?: string | null;
    os?: string | null;
    user?: string | null;
    cwd?: string | null;
    php?: string | null;
    software?: string | null;
    extra?: string | null;
  },
  status: "ONLINE" | "OFFLINE" = "ONLINE"
): Promise<void> {
  await ensureAgentTables();
  await prisma.$executeRawUnsafe(
    `UPDATE "WebAgent" SET "status" = ?, "lastSeenAt" = ?, "host" = COALESCE(?, "host"), "os" = COALESCE(?, "os"),
       "user" = COALESCE(?, "user"), "cwd" = COALESCE(?, "cwd"), "php" = COALESCE(?, "php"),
       "software" = COALESCE(?, "software"), "extra" = COALESCE(?, "extra")
     WHERE "id" = ?`,
    status,
    Date.now(),
    fields.host ?? null,
    fields.os ?? null,
    fields.user ?? null,
    fields.cwd ?? null,
    fields.php ?? null,
    fields.software ?? null,
    fields.extra ?? null,
    id
  );
}

export async function markAgentOffline(id: string): Promise<void> {
  await ensureAgentTables();
  await prisma.$executeRawUnsafe(`UPDATE "WebAgent" SET "status" = 'OFFLINE' WHERE "id" = ?`, id);
}

export async function deleteAgent(id: string): Promise<void> {
  await ensureAgentTables();
  await prisma.$executeRawUnsafe(`DELETE FROM "WebAgentTask" WHERE "agentId" = ?`, id);
  await prisma.$executeRawUnsafe(`DELETE FROM "WebAgent" WHERE "id" = ?`, id);
}

export async function createTask(agentId: string, kind: string, params: Record<string, unknown>): Promise<string> {
  await ensureAgentTables();
  const id = randomUUID();
  await prisma.$executeRawUnsafe(
    `INSERT INTO "WebAgentTask" ("id","agentId","kind","params","status","createdAt") VALUES (?,?,?,?,'PENDING',?)`,
    id,
    agentId,
    kind,
    JSON.stringify(params).slice(0, 4000),
    Date.now()
  );
  return id;
}

export async function finishTask(taskId: string, status: "DONE" | "ERROR", result: string): Promise<void> {
  await ensureAgentTables();
  await prisma.$executeRawUnsafe(
    `UPDATE "WebAgentTask" SET "status" = ?, "result" = ?, "finishedAt" = ? WHERE "id" = ?`,
    status,
    result.slice(0, 2_000_000),
    Date.now(),
    taskId
  );
}

export async function listTasks(agentId: string, limit = 10): Promise<WebAgentTask[]> {
  await ensureAgentTables();
  const rows = await prisma.$queryRawUnsafe<Array<Record<string, unknown>>>(
    `SELECT * FROM "WebAgentTask" WHERE "agentId" = ? ORDER BY "createdAt" DESC LIMIT ${Math.max(1, Math.min(limit, 50))}`,
    agentId
  );
  return rows.map(normTask);
}

export async function recentTasks(limit = 30): Promise<WebAgentTask[]> {
  await ensureAgentTables();
  const rows = await prisma.$queryRawUnsafe<Array<Record<string, unknown>>>(
    `SELECT * FROM "WebAgentTask" ORDER BY "createdAt" DESC LIMIT ${Math.max(1, Math.min(limit, 100))}`
  );
  return rows.map(normTask);
}
