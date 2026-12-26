-- Provenance confidence is separate from heuristic value.
ALTER TABLE "LootCredential" ADD COLUMN "confidence" INTEGER NOT NULL DEFAULT 20;
ALTER TABLE "LootCredential" ADD COLUMN "sourceCount" INTEGER NOT NULL DEFAULT 1;
