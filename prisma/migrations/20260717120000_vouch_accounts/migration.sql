-- Time-limited vouch accounts (previously applied on production by prisma/ensure-schema.mjs)
ALTER TABLE "User" ADD COLUMN "planExpiresAt" DATETIME;
ALTER TABLE "User" ADD COLUMN "vouchNote" TEXT;
