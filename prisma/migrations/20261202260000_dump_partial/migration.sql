-- Explicit partial-result reason for capped dump profiles.
ALTER TABLE "SqlDump" ADD COLUMN "truncatedReason" TEXT;
