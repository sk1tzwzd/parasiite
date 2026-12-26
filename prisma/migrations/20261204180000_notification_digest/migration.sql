-- Daily high-signal digest channels.
ALTER TABLE "NotificationSettings" ADD COLUMN "digestEnabled" BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE "NotificationSettings" ADD COLUMN "digestHourUtc" INTEGER NOT NULL DEFAULT 8;
ALTER TABLE "NotificationSettings" ADD COLUMN "lastDigestAt" DATETIME;
ALTER TABLE "NotificationSettings" ADD COLUMN "telegramEnabled" BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE "NotificationSettings" ADD COLUMN "telegramBotToken" TEXT;
ALTER TABLE "NotificationSettings" ADD COLUMN "telegramChatId" TEXT;
