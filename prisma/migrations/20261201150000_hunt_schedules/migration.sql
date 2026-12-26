-- Recurring auto-hunts with interval and daily caps.
ALTER TABLE "VulnHunt" ADD COLUMN "scheduleId" TEXT;

CREATE TABLE IF NOT EXISTS "HuntSchedule" (
  "id" TEXT NOT NULL PRIMARY KEY,
  "userId" TEXT NOT NULL,
  "label" TEXT NOT NULL,
  "keywords" TEXT,
  "targets" TEXT,
  "dorkPreset" TEXT,
  "mode" TEXT NOT NULL DEFAULT 'BOTH',
  "autoScan" BOOLEAN NOT NULL DEFAULT true,
  "autoHack" BOOLEAN NOT NULL DEFAULT true,
  "persistence" BOOLEAN NOT NULL DEFAULT false,
  "autoDump" BOOLEAN NOT NULL DEFAULT true,
  "reportMode" TEXT NOT NULL DEFAULT 'HACK',
  "maxTargets" INTEGER NOT NULL DEFAULT 5,
  "exploitBudget" INTEGER NOT NULL DEFAULT 4,
  "intervalMinutes" INTEGER NOT NULL DEFAULT 360,
  "dailyRunCap" INTEGER NOT NULL DEFAULT 4,
  "enabled" BOOLEAN NOT NULL DEFAULT true,
  "lastRunAt" DATETIME,
  "nextRunAt" DATETIME,
  "lastHuntId" TEXT,
  "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS "HuntSchedule_userId_enabled_nextRunAt_idx" ON "HuntSchedule"("userId", "enabled", "nextRunAt");
CREATE INDEX IF NOT EXISTS "HuntSchedule_userId_createdAt_idx" ON "HuntSchedule"("userId", "createdAt");
