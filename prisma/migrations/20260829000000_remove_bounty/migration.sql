-- Remove the bug-bounty / discovery feature set.
-- Data first (explicit deletes so this also works with foreign_keys=OFF), then tables, then columns.

DELETE FROM "Alert" WHERE "kind" = 'NEW_DISCOVERY';
DELETE FROM "Alert" WHERE "targetId" IN (SELECT "id" FROM "Target" WHERE "type" = 'BOUNTY');
DELETE FROM "ScanShare" WHERE "scanId" IN (SELECT "id" FROM "Scan" WHERE "type" = 'BOUNTY' OR "targetId" IN (SELECT "id" FROM "Target" WHERE "type" = 'BOUNTY'));
DELETE FROM "Finding" WHERE "scanId" IN (SELECT "id" FROM "Scan" WHERE "type" = 'BOUNTY' OR "targetId" IN (SELECT "id" FROM "Target" WHERE "type" = 'BOUNTY'));
DELETE FROM "Scan" WHERE "type" = 'BOUNTY' OR "targetId" IN (SELECT "id" FROM "Target" WHERE "type" = 'BOUNTY');
DELETE FROM "Target" WHERE "type" = 'BOUNTY';
UPDATE "User" SET "plan" = 'AGENCY' WHERE "plan" = 'BOUNTY' AND "role" = 'ADMIN';
UPDATE "User" SET "plan" = 'OPS' WHERE "plan" = 'BOUNTY';
UPDATE "TeamInvite" SET "plan" = 'OPS' WHERE "plan" = 'BOUNTY';
UPDATE "BusinessLead" SET "source" = 'MANUAL' WHERE "source" = 'DISCOVERY';

-- Tables
DROP TABLE IF EXISTS "DiscoveredAsset";
DROP TABLE IF EXISTS "DiscoverySettings";
DROP TABLE IF EXISTS "CrawlAsset";

-- Columns (SQLite: rebuild tables, Prisma style)
PRAGMA defer_foreign_keys=ON;
PRAGMA foreign_keys=OFF;

CREATE TABLE "new_NotificationSettings" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "userId" TEXT NOT NULL,
    "emailEnabled" BOOLEAN NOT NULL DEFAULT false,
    "emailTo" TEXT,
    "slackEnabled" BOOLEAN NOT NULL DEFAULT false,
    "slackWebhookUrl" TEXT,
    "notifyFindings" BOOLEAN NOT NULL DEFAULT true,
    "minSeverity" TEXT NOT NULL DEFAULT 'HIGH',
    "updatedAt" DATETIME NOT NULL,
    CONSTRAINT "NotificationSettings_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);
INSERT INTO "new_NotificationSettings" ("id", "userId", "emailEnabled", "emailTo", "slackEnabled", "slackWebhookUrl", "notifyFindings", "minSeverity", "updatedAt")
SELECT "id", "userId", "emailEnabled", "emailTo", "slackEnabled", "slackWebhookUrl", "notifyFindings", "minSeverity", "updatedAt" FROM "NotificationSettings";
DROP TABLE "NotificationSettings";
ALTER TABLE "new_NotificationSettings" RENAME TO "NotificationSettings";
CREATE UNIQUE INDEX "NotificationSettings_userId_key" ON "NotificationSettings"("userId");

CREATE TABLE "new_BusinessLead" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "userId" TEXT NOT NULL,
    "source" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'NEW',
    "name" TEXT,
    "email" TEXT,
    "phone" TEXT,
    "company" TEXT,
    "website" TEXT,
    "notes" TEXT,
    "scanId" TEXT,
    "targetId" TEXT,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL,
    CONSTRAINT "BusinessLead_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);
INSERT INTO "new_BusinessLead" ("id", "userId", "source", "status", "name", "email", "phone", "company", "website", "notes", "scanId", "targetId", "createdAt", "updatedAt")
SELECT "id", "userId", "source", "status", "name", "email", "phone", "company", "website", "notes", "scanId", "targetId", "createdAt", "updatedAt" FROM "BusinessLead";
DROP TABLE "BusinessLead";
ALTER TABLE "new_BusinessLead" RENAME TO "BusinessLead";
CREATE INDEX "BusinessLead_userId_status_idx" ON "BusinessLead"("userId", "status");
CREATE INDEX "BusinessLead_userId_createdAt_idx" ON "BusinessLead"("userId", "createdAt");

PRAGMA foreign_keys=ON;
PRAGMA defer_foreign_keys=OFF;
