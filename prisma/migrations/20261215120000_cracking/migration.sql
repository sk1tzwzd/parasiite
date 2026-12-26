-- Hash cracking pipeline: hash-type tagging on credentials, jobs and per-hash items.

ALTER TABLE "LootCredential" ADD COLUMN "hashType" TEXT;
ALTER TABLE "LootCredential" ADD COLUMN "crackStatus" TEXT NOT NULL DEFAULT 'NONE';
ALTER TABLE "LootCredential" ADD COLUMN "crackedMasked" TEXT;

CREATE TABLE "CrackJob" (
  "id" TEXT NOT NULL PRIMARY KEY,
  "userId" TEXT NOT NULL,
  "source" TEXT NOT NULL DEFAULT 'CREDENTIAL',
  "mode" INTEGER NOT NULL,
  "hashType" TEXT NOT NULL,
  "attack" TEXT NOT NULL DEFAULT 'DICT_RULES',
  "strategyJson" TEXT NOT NULL DEFAULT '{}',
  "status" TEXT NOT NULL DEFAULT 'QUEUED',
  "itemCount" INTEGER NOT NULL DEFAULT 0,
  "crackedCount" INTEGER NOT NULL DEFAULT 0,
  "budgetSeconds" INTEGER NOT NULL DEFAULT 120,
  "progressJson" TEXT,
  "sidecarJobId" TEXT,
  "error" TEXT,
  "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "startedAt" DATETIME,
  "finishedAt" DATETIME
);
CREATE INDEX "CrackJob_userId_createdAt_idx" ON "CrackJob"("userId", "createdAt");
CREATE INDEX "CrackJob_status_idx" ON "CrackJob"("status");

CREATE TABLE "CrackItem" (
  "id" TEXT NOT NULL PRIMARY KEY,
  "jobId" TEXT NOT NULL,
  "userId" TEXT NOT NULL,
  "credentialId" TEXT,
  "label" TEXT NOT NULL,
  "hashType" TEXT NOT NULL,
  "hashCipher" TEXT NOT NULL,
  "hashMasked" TEXT NOT NULL,
  "fingerprint" TEXT NOT NULL,
  "status" TEXT NOT NULL DEFAULT 'PENDING',
  "plaintextCipher" TEXT,
  "plaintextMasked" TEXT,
  "crackedAt" DATETIME,
  "error" TEXT,
  "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "CrackItem_jobId_fkey" FOREIGN KEY ("jobId") REFERENCES "CrackJob" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "CrackItem_credentialId_fkey" FOREIGN KEY ("credentialId") REFERENCES "LootCredential" ("id") ON DELETE SET NULL ON UPDATE CASCADE
);
CREATE UNIQUE INDEX "CrackItem_jobId_fingerprint_key" ON "CrackItem"("jobId", "fingerprint");
CREATE INDEX "CrackItem_userId_idx" ON "CrackItem"("userId");
CREATE INDEX "CrackItem_credentialId_idx" ON "CrackItem"("credentialId");
