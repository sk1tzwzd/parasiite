-- Cooperative hunt cancellation flag.
ALTER TABLE "VulnHunt" ADD COLUMN "cancelRequested" BOOLEAN NOT NULL DEFAULT false;
