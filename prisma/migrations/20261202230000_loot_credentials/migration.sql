-- Normalized credential inventory: one row per owner + kind + secret fingerprint.
CREATE TABLE "LootCredential" (
  "id" TEXT NOT NULL PRIMARY KEY,
  "userId" TEXT NOT NULL,
  "kind" TEXT NOT NULL,
  "login" TEXT,
  "label" TEXT NOT NULL,
  "provider" TEXT NOT NULL,
  "secretCipher" TEXT NOT NULL,
  "fingerprint" TEXT NOT NULL,
  "masked" TEXT NOT NULL,
  "sourceUrl" TEXT NOT NULL,
  "sourceKind" TEXT NOT NULL,
  "sourceId" TEXT,
  "preset" TEXT,
  "validationStatus" TEXT NOT NULL DEFAULT 'UNVALIDATED',
  "seenCount" INTEGER NOT NULL DEFAULT 1,
  "firstSeenAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "lastSeenAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX "LootCredential_userId_kind_fingerprint_key" ON "LootCredential"("userId", "kind", "fingerprint");
CREATE INDEX "LootCredential_userId_lastSeenAt_idx" ON "LootCredential"("userId", "lastSeenAt");
CREATE INDEX "LootCredential_userId_kind_idx" ON "LootCredential"("userId", "kind");
