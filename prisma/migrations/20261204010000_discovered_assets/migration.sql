-- Passive, deduplicated asset index for preset-driven discovery.
CREATE TABLE "DiscoveredAsset" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "ownerId" TEXT NOT NULL,
    "identityKey" TEXT NOT NULL,
    "hostname" TEXT,
    "ip" TEXT,
    "port" INTEGER NOT NULL,
    "protocol" TEXT,
    "service" TEXT,
    "product" TEXT,
    "banner" TEXT,
    "sources" TEXT NOT NULL DEFAULT '[]',
    "sourceCount" INTEGER NOT NULL DEFAULT 1,
    "confidence" INTEGER NOT NULL DEFAULT 40,
    "status" TEXT NOT NULL DEFAULT 'CANDIDATE',
    "evidence" TEXT,
    "firstSeenAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastSeenAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "DiscoveredAsset_ownerId_fkey" FOREIGN KEY ("ownerId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE UNIQUE INDEX "DiscoveredAsset_ownerId_identityKey_key" ON "DiscoveredAsset"("ownerId", "identityKey");
CREATE INDEX "DiscoveredAsset_ownerId_service_port_idx" ON "DiscoveredAsset"("ownerId", "service", "port");
CREATE INDEX "DiscoveredAsset_ownerId_lastSeenAt_idx" ON "DiscoveredAsset"("ownerId", "lastSeenAt");

-- HuntTarget/VulnHunt/HuntSchedule are created by ensure-schema.mjs on boot
-- (historic runtime patch), not by a Prisma migration. Their additive columns
-- are handled there so this migration also works on a fresh build database.
