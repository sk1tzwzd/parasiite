-- Read-only validation provenance for the credential inventory.
ALTER TABLE "LootCredential" ADD COLUMN "detectorId" TEXT;
ALTER TABLE "LootCredential" ADD COLUMN "validationDetail" TEXT;
ALTER TABLE "LootCredential" ADD COLUMN "lastCheckedAt" DATETIME;
