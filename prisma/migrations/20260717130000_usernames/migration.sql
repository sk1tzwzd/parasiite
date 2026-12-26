-- Optional unique login handle (previously applied on production by prisma/ensure-schema.mjs)
ALTER TABLE "User" ADD COLUMN "username" TEXT;
CREATE UNIQUE INDEX "User_username_key" ON "User"("username");
