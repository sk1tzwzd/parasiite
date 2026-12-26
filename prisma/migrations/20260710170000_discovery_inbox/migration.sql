-- AlterTable Alert: allow discovery alerts without a target
-- SQLite cannot DROP NOT NULL easily; recreate Alert with nullable targetId + userId.

PRAGMA foreign_keys=OFF;

CREATE TABLE "Alert_new" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "targetId" TEXT,
    "userId" TEXT,
    "scanId" TEXT,
    "severity" TEXT NOT NULL,
    "kind" TEXT NOT NULL DEFAULT 'NEW_FINDING',
    "title" TEXT NOT NULL,
    "message" TEXT NOT NULL,
    "read" BOOLEAN NOT NULL DEFAULT false,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "Alert_targetId_fkey" FOREIGN KEY ("targetId") REFERENCES "Target" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

INSERT INTO "Alert_new" ("id", "targetId", "scanId", "severity", "kind", "title", "message", "read", "createdAt")
SELECT "id", "targetId", "scanId", "severity", "kind", "title", "message", "read", "createdAt" FROM "Alert";

DROP TABLE "Alert";
ALTER TABLE "Alert_new" RENAME TO "Alert";

CREATE INDEX "Alert_targetId_idx" ON "Alert"("targetId");
CREATE INDEX "Alert_userId_idx" ON "Alert"("userId");
CREATE INDEX "Alert_read_idx" ON "Alert"("read");

PRAGMA foreign_keys=ON;

-- CreateTable
CREATE TABLE "DiscoveredAsset" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "userId" TEXT NOT NULL,
    "source" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "url" TEXT NOT NULL,
    "repoFullName" TEXT,
    "hostname" TEXT,
    "snippet" TEXT,
    "signals" TEXT,
    "status" TEXT NOT NULL DEFAULT 'NEW',
    "authorizedAt" DATETIME,
    "targetId" TEXT,
    "firstSeenAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastSeenAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "DiscoveredAsset_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE UNIQUE INDEX "DiscoveredAsset_userId_url_key" ON "DiscoveredAsset"("userId", "url");
CREATE INDEX "DiscoveredAsset_userId_status_idx" ON "DiscoveredAsset"("userId", "status");
CREATE INDEX "DiscoveredAsset_source_idx" ON "DiscoveredAsset"("source");
CREATE INDEX "DiscoveredAsset_firstSeenAt_idx" ON "DiscoveredAsset"("firstSeenAt");

-- CreateTable
CREATE TABLE "DiscoverySettings" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "userId" TEXT NOT NULL,
    "keywords" TEXT NOT NULL DEFAULT '["lovable","bolt.new","v0.dev","cursor","claude","vibe coded","shipped"]',
    "subreddits" TEXT NOT NULL DEFAULT '["SideProject","webdev","InternetIsBeautiful","startups","SaaS","indiehackers"]',
    "ctQueries" TEXT NOT NULL DEFAULT '["%.app","%.dev","%.io"]',
    "githubQueries" TEXT NOT NULL DEFAULT '["lovable","bolt.new","v0","cursor ai","claude"]',
    "enabledSources" TEXT NOT NULL DEFAULT '["GITHUB","CT","REDDIT","HN","BOUNTY_DIR"]',
    "updatedAt" DATETIME NOT NULL,
    CONSTRAINT "DiscoverySettings_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE UNIQUE INDEX "DiscoverySettings_userId_key" ON "DiscoverySettings"("userId");
