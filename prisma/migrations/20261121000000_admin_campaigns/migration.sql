-- Approved admin-only exploitation campaigns. Plans never contain plaintext
-- credential material; SecretArtifact is a separate encrypted envelope.
CREATE TABLE "ExploitCampaign" (
  "id" TEXT NOT NULL PRIMARY KEY,
  "creatorId" TEXT NOT NULL,
  "findingId" TEXT NOT NULL,
  "scanId" TEXT NOT NULL,
  "kind" TEXT NOT NULL,
  "connector" TEXT NOT NULL,
  "target" TEXT NOT NULL,
  "status" TEXT NOT NULL DEFAULT 'AWAITING_APPROVAL',
  "planJson" TEXT NOT NULL,
  "planHash" TEXT NOT NULL,
  "approvedById" TEXT,
  "approvedAt" DATETIME,
  "expiresAt" DATETIME NOT NULL,
  "storeSecrets" BOOLEAN NOT NULL DEFAULT false,
  "autoReport" BOOLEAN NOT NULL DEFAULT false,
  "operationBudget" INTEGER NOT NULL DEFAULT 1,
  "operationsUsed" INTEGER NOT NULL DEFAULT 0,
  "responseBytesUsed" INTEGER NOT NULL DEFAULT 0,
  "responseByteCap" INTEGER NOT NULL DEFAULT 8000,
  "leaseUntil" DATETIME,
  "error" TEXT,
  "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "startedAt" DATETIME,
  "finishedAt" DATETIME,
  CONSTRAINT "ExploitCampaign_creatorId_fkey" FOREIGN KEY ("creatorId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "ExploitCampaign_findingId_fkey" FOREIGN KEY ("findingId") REFERENCES "Finding" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "ExploitCampaign_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "Scan" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE INDEX "ExploitCampaign_creatorId_createdAt_idx" ON "ExploitCampaign"("creatorId", "createdAt");
CREATE INDEX "ExploitCampaign_status_leaseUntil_idx" ON "ExploitCampaign"("status", "leaseUntil");
CREATE INDEX "ExploitCampaign_findingId_createdAt_idx" ON "ExploitCampaign"("findingId", "createdAt");
CREATE INDEX "ExploitCampaign_planHash_idx" ON "ExploitCampaign"("planHash");

CREATE TABLE "CampaignStep" (
  "id" TEXT NOT NULL PRIMARY KEY,
  "campaignId" TEXT NOT NULL,
  "status" TEXT NOT NULL DEFAULT 'PREPARED',
  "runId" TEXT UNIQUE,
  "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "startedAt" DATETIME,
  "finishedAt" DATETIME,
  CONSTRAINT "CampaignStep_campaignId_fkey" FOREIGN KEY ("campaignId") REFERENCES "ExploitCampaign" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "CampaignStep_runId_fkey" FOREIGN KEY ("runId") REFERENCES "ExploitRun" ("id") ON DELETE SET NULL ON UPDATE CASCADE
);
CREATE INDEX "CampaignStep_campaignId_status_idx" ON "CampaignStep"("campaignId", "status");

CREATE TABLE "AccessProof" (
  "id" TEXT NOT NULL PRIMARY KEY,
  "stepId" TEXT NOT NULL UNIQUE,
  "runId" TEXT NOT NULL UNIQUE,
  "accessClass" TEXT NOT NULL,
  "principalFingerprint" TEXT,
  "operation" TEXT NOT NULL,
  "resourceAssertion" TEXT NOT NULL,
  "challengeHash" TEXT,
  "responseHash" TEXT,
  "evidenceRef" TEXT NOT NULL,
  "negativeControl" BOOLEAN NOT NULL DEFAULT false,
  "observedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "AccessProof_stepId_fkey" FOREIGN KEY ("stepId") REFERENCES "CampaignStep" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "AccessProof_runId_fkey" FOREIGN KEY ("runId") REFERENCES "ExploitRun" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

CREATE TABLE "SecretArtifact" (
  "id" TEXT NOT NULL PRIMARY KEY,
  "campaignId" TEXT NOT NULL,
  "userId" TEXT NOT NULL,
  "provider" TEXT NOT NULL,
  "fingerprint" TEXT NOT NULL,
  "ciphertext" TEXT NOT NULL,
  "consumedAt" DATETIME,
  "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "SecretArtifact_campaignId_fkey" FOREIGN KEY ("campaignId") REFERENCES "ExploitCampaign" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "SecretArtifact_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE INDEX "SecretArtifact_campaignId_idx" ON "SecretArtifact"("campaignId");
CREATE INDEX "SecretArtifact_userId_provider_fingerprint_idx" ON "SecretArtifact"("userId", "provider", "fingerprint");

CREATE TABLE "CampaignAuditEvent" (
  "id" TEXT NOT NULL PRIMARY KEY,
  "campaignId" TEXT NOT NULL,
  "actorUserId" TEXT,
  "action" TEXT NOT NULL,
  "detail" TEXT,
  "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "CampaignAuditEvent_campaignId_fkey" FOREIGN KEY ("campaignId") REFERENCES "ExploitCampaign" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE INDEX "CampaignAuditEvent_campaignId_createdAt_idx" ON "CampaignAuditEvent"("campaignId", "createdAt");
