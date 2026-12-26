-- CreateTable
CREATE TABLE "User" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "email" TEXT NOT NULL,
    "passwordHash" TEXT NOT NULL,
    "name" TEXT,
    "role" TEXT NOT NULL DEFAULT 'USER',
    "status" TEXT NOT NULL DEFAULT 'ACTIVE',
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL
);

-- CreateIndex
CREATE UNIQUE INDEX "User_email_key" ON "User"("email");

-- RedefineTables
PRAGMA defer_foreign_keys=ON;
PRAGMA foreign_keys=OFF;
CREATE TABLE "new_Target" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "userId" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "type" TEXT NOT NULL,
    "reference" TEXT,
    "monitoringEnabled" BOOLEAN NOT NULL DEFAULT false,
    "intervalHours" INTEGER NOT NULL DEFAULT 24,
    "lastScannedAt" DATETIME,
    "scanConfig" TEXT,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "Target_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);

-- Placeholder owner for any pre-auth rows; seed upserts the real admin and reassigns.
INSERT INTO "User" ("id", "email", "passwordHash", "name", "role", "status", "createdAt", "updatedAt")
VALUES ('legacy-owner', 'legacy@parasiite.local', '!', 'Legacy', 'ADMIN', 'DISABLED', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);

INSERT INTO "new_Target" ("id", "userId", "name", "type", "reference", "monitoringEnabled", "intervalHours", "lastScannedAt", "scanConfig", "createdAt")
SELECT "id", 'legacy-owner', "name", "type", "reference", "monitoringEnabled", "intervalHours", "lastScannedAt", "scanConfig", "createdAt" FROM "Target";

DROP TABLE "Target";
ALTER TABLE "new_Target" RENAME TO "Target";
CREATE INDEX "Target_userId_idx" ON "Target"("userId");
PRAGMA foreign_keys=ON;
PRAGMA defer_foreign_keys=OFF;
