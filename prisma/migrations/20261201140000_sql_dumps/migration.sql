-- Bounded database dumps through confirmed SQLi.
-- ExploitRun is historically schema-first (ensure-schema.mjs), so create it
-- here for fresh template databases before the additive ALTERs.
CREATE TABLE IF NOT EXISTS "ExploitRun" (
  "id" TEXT NOT NULL PRIMARY KEY,
  "findingId" TEXT NOT NULL,
  "scanId" TEXT NOT NULL,
  "userId" TEXT NOT NULL,
  "kind" TEXT NOT NULL,
  "status" TEXT NOT NULL DEFAULT 'RUNNING',
  "success" BOOLEAN NOT NULL DEFAULT false,
  "outcome" TEXT NOT NULL DEFAULT 'DETECTED',
  "sideEffects" TEXT,
  "persistence" BOOLEAN NOT NULL DEFAULT false,
  "autoReport" BOOLEAN NOT NULL DEFAULT true,
  "target" TEXT NOT NULL,
  "evidence" TEXT,
  "listenerToken" TEXT,
  "storeSecrets" BOOLEAN NOT NULL DEFAULT false,
  "advice" TEXT,
  "error" TEXT,
  "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "finishedAt" DATETIME,
  CONSTRAINT "ExploitRun_findingId_fkey" FOREIGN KEY ("findingId") REFERENCES "Finding" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "ExploitRun_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "Scan" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "ExploitRun_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE INDEX IF NOT EXISTS "ExploitRun_scanId_idx" ON "ExploitRun"("scanId");
CREATE INDEX IF NOT EXISTS "ExploitRun_userId_idx" ON "ExploitRun"("userId");
CREATE INDEX IF NOT EXISTS "ExploitRun_findingId_createdAt_idx" ON "ExploitRun"("findingId", "createdAt");

ALTER TABLE "VulnHunt" ADD COLUMN "autoDump" BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE "ExploitCampaign" ADD COLUMN "autoDump" BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE "ExploitRun" ADD COLUMN "autoDump" BOOLEAN NOT NULL DEFAULT false;

CREATE TABLE IF NOT EXISTS "SqlDump" (
  "id" TEXT NOT NULL PRIMARY KEY,
  "userId" TEXT NOT NULL,
  "scanId" TEXT,
  "findingId" TEXT,
  "runId" TEXT,
  "target" TEXT NOT NULL,
  "database" TEXT NOT NULL DEFAULT '?',
  "status" TEXT NOT NULL DEFAULT 'RUNNING',
  "error" TEXT,
  "tablesJson" TEXT NOT NULL DEFAULT '[]',
  "totalTables" INTEGER NOT NULL DEFAULT 0,
  "totalRows" INTEGER NOT NULL DEFAULT 0,
  "credentialRows" INTEGER NOT NULL DEFAULT 0,
  "bytes" INTEGER NOT NULL DEFAULT 0,
  "checksum" TEXT,
  "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "finishedAt" DATETIME,
  CONSTRAINT "SqlDump_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE INDEX IF NOT EXISTS "SqlDump_userId_createdAt_idx" ON "SqlDump"("userId", "createdAt");
CREATE INDEX IF NOT EXISTS "SqlDump_runId_idx" ON "SqlDump"("runId");
