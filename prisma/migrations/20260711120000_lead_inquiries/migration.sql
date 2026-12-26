-- CreateTable
CREATE TABLE "LeadInquiry" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "name" TEXT NOT NULL,
    "email" TEXT NOT NULL,
    "phone" TEXT,
    "company" TEXT,
    "kind" TEXT NOT NULL DEFAULT 'AUDIT',
    "message" TEXT,
    "newsletterOptIn" BOOLEAN NOT NULL DEFAULT false,
    "status" TEXT NOT NULL DEFAULT 'NEW',
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE INDEX "LeadInquiry_email_idx" ON "LeadInquiry"("email");
CREATE INDEX "LeadInquiry_createdAt_idx" ON "LeadInquiry"("createdAt");
CREATE INDEX "LeadInquiry_status_idx" ON "LeadInquiry"("status");
