-- CreateTable
CREATE TABLE "ScanShare" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "scanId" TEXT NOT NULL,
    "token" TEXT NOT NULL,
    "passwordHash" TEXT NOT NULL,
    "expiresAt" DATETIME,
    "revokedAt" DATETIME,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "ScanShare_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "Scan" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- CreateIndex
CREATE UNIQUE INDEX "ScanShare_scanId_key" ON "ScanShare"("scanId");

-- CreateIndex
CREATE UNIQUE INDEX "ScanShare_token_key" ON "ScanShare"("token");

-- CreateIndex
CREATE INDEX "ScanShare_token_idx" ON "ScanShare"("token");
