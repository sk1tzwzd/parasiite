-- Daily value targets for schedules and per-hunt value counters.
ALTER TABLE "HuntSchedule" ADD COLUMN "dailyCredentialTarget" INTEGER NOT NULL DEFAULT 0;
ALTER TABLE "HuntSchedule" ADD COLUMN "dailyDumpTarget" INTEGER NOT NULL DEFAULT 0;
ALTER TABLE "HuntSchedule" ADD COLUMN "stopReason" TEXT;
ALTER TABLE "VulnHunt" ADD COLUMN "credentialsNew" INTEGER NOT NULL DEFAULT 0;
ALTER TABLE "VulnHunt" ADD COLUMN "dumpsNew" INTEGER NOT NULL DEFAULT 0;
