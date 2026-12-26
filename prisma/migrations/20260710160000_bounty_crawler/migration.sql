-- AlterTable
ALTER TABLE "User" ADD COLUMN "plan" TEXT NOT NULL DEFAULT 'OPS';

-- CreateTable
CREATE TABLE "CrawlAsset" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "targetId" TEXT NOT NULL,
    "url" TEXT NOT NULL,
    "kind" TEXT NOT NULL DEFAULT 'page',
    "title" TEXT,
    "statusCode" INTEGER,
    "firstSeenAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastSeenAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "CrawlAsset_targetId_fkey" FOREIGN KEY ("targetId") REFERENCES "Target" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- CreateIndex
CREATE INDEX "CrawlAsset_targetId_idx" ON "CrawlAsset"("targetId");

-- CreateIndex
CREATE INDEX "CrawlAsset_firstSeenAt_idx" ON "CrawlAsset"("firstSeenAt");

-- CreateIndex
CREATE UNIQUE INDEX "CrawlAsset_targetId_url_key" ON "CrawlAsset"("targetId", "url");
