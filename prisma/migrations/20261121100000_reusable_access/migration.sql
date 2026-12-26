ALTER TABLE "ExploitCampaign" ADD COLUMN "commandBudget" INTEGER NOT NULL DEFAULT 5;
ALTER TABLE "ExploitCampaign" ADD COLUMN "commandsUsed" INTEGER NOT NULL DEFAULT 0;
ALTER TABLE "CampaignStep" ADD COLUMN "command" TEXT;
ALTER TABLE "AccessProof" ADD COLUMN "accessArtifactId" TEXT;
CREATE INDEX "AccessProof_accessArtifactId_idx" ON "AccessProof"("accessArtifactId");

CREATE TABLE "AccessArtifact" (
  "id" TEXT NOT NULL PRIMARY KEY,
  "userId" TEXT NOT NULL,
  "campaignId" TEXT NOT NULL,
  "sourceRunId" TEXT NOT NULL,
  "sourceProofId" TEXT,
  "provider" TEXT NOT NULL,
  "target" TEXT NOT NULL,
  "label" TEXT NOT NULL,
  "ciphertext" TEXT NOT NULL,
  "fingerprint" TEXT NOT NULL,
  "metadataJson" TEXT,
  "status" TEXT NOT NULL DEFAULT 'ACTIVE',
  "expiresAt" DATETIME,
  "lastVerifiedAt" DATETIME,
  "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "AccessArtifact_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "AccessArtifact_campaignId_fkey" FOREIGN KEY ("campaignId") REFERENCES "ExploitCampaign" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "AccessArtifact_sourceRunId_fkey" FOREIGN KEY ("sourceRunId") REFERENCES "ExploitRun" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE INDEX "AccessArtifact_userId_status_idx" ON "AccessArtifact"("userId", "status");
CREATE INDEX "AccessArtifact_campaignId_provider_idx" ON "AccessArtifact"("campaignId", "provider");
