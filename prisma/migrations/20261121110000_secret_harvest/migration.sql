CREATE TABLE "HarvestedSecret" (
  "id" TEXT NOT NULL PRIMARY KEY,
  "userId" TEXT NOT NULL,
  "scanId" TEXT,
  "sourceUrl" TEXT NOT NULL,
  "detectorId" TEXT NOT NULL,
  "provider" TEXT NOT NULL,
  "label" TEXT NOT NULL,
  "type" TEXT NOT NULL,
  "masked" TEXT NOT NULL,
  "fingerprint" TEXT NOT NULL,
  "ciphertext" TEXT NOT NULL,
  "validationStatus" TEXT NOT NULL DEFAULT 'UNVALIDATED',
  "validationDetail" TEXT,
  "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT "HarvestedSecret_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
  CONSTRAINT "HarvestedSecret_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "Scan" ("id") ON DELETE SET NULL ON UPDATE CASCADE
);
CREATE UNIQUE INDEX "HarvestedSecret_userId_detectorId_fingerprint_key" ON "HarvestedSecret"("userId", "detectorId", "fingerprint");
CREATE INDEX "HarvestedSecret_userId_createdAt_idx" ON "HarvestedSecret"("userId", "createdAt");
CREATE INDEX "HarvestedSecret_scanId_idx" ON "HarvestedSecret"("scanId");
