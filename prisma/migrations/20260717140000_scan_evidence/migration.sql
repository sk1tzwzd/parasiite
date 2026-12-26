-- Stored scan evidence / audit trail (previously applied on production by prisma/ensure-schema.mjs)
ALTER TABLE "Scan" ADD COLUMN "evidence" TEXT;
