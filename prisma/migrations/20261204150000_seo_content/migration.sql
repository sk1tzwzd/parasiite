-- Isolated SEO research and editorial publishing pipeline.
CREATE TABLE "SeoQuestion" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "creatorId" TEXT NOT NULL,
    "text" TEXT NOT NULL,
    "fingerprint" TEXT NOT NULL,
    "language" TEXT NOT NULL DEFAULT 'en',
    "region" TEXT NOT NULL DEFAULT 'GLOBAL',
    "sourceKind" TEXT NOT NULL,
    "sourceUrl" TEXT,
    "sourceTitle" TEXT,
    "sourcePublishedAt" DATETIME,
    "signal" INTEGER NOT NULL DEFAULT 0,
    "score" INTEGER NOT NULL DEFAULT 0,
    "status" TEXT NOT NULL DEFAULT 'QUEUED',
    "clusterKey" TEXT,
    "notes" TEXT,
    "articleId" TEXT,
    "firstSeenAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "lastSeenAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX "SeoQuestion_creatorId_fingerprint_language_region_key"
  ON "SeoQuestion"("creatorId", "fingerprint", "language", "region");
CREATE INDEX "SeoQuestion_creatorId_status_score_idx" ON "SeoQuestion"("creatorId", "status", "score");
CREATE INDEX "SeoQuestion_creatorId_clusterKey_idx" ON "SeoQuestion"("creatorId", "clusterKey");

CREATE TABLE "SeoKeywordMetric" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "creatorId" TEXT NOT NULL,
    "keyword" TEXT NOT NULL,
    "normalized" TEXT NOT NULL,
    "language" TEXT NOT NULL DEFAULT 'en',
    "region" TEXT NOT NULL DEFAULT 'GLOBAL',
    "avgMonthlySearches" INTEGER,
    "volumeRange" TEXT,
    "competition" TEXT,
    "competitionIndex" INTEGER,
    "lowBidMicros" INTEGER,
    "highBidMicros" INTEGER,
    "rawJson" TEXT NOT NULL DEFAULT '{}',
    "importedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX "SeoKeywordMetric_creatorId_normalized_language_region_key"
  ON "SeoKeywordMetric"("creatorId", "normalized", "language", "region");
CREATE INDEX "SeoKeywordMetric_creatorId_importedAt_idx" ON "SeoKeywordMetric"("creatorId", "importedAt");

CREATE TABLE "SeoEvidenceSource" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "url" TEXT NOT NULL,
    "canonicalUrl" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "publisher" TEXT NOT NULL,
    "publishedAt" DATETIME,
    "fetchedAt" DATETIME,
    "status" TEXT NOT NULL DEFAULT 'PENDING',
    "contentHash" TEXT,
    "excerpt" TEXT,
    "contentType" TEXT,
    "error" TEXT,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX "SeoEvidenceSource_canonicalUrl_key" ON "SeoEvidenceSource"("canonicalUrl");
CREATE INDEX "SeoEvidenceSource_status_fetchedAt_idx" ON "SeoEvidenceSource"("status", "fetchedAt");

CREATE TABLE "SeoArticle" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "creatorId" TEXT NOT NULL,
    "questionId" TEXT,
    "slug" TEXT NOT NULL,
    "kind" TEXT NOT NULL DEFAULT 'GUIDE',
    "language" TEXT NOT NULL DEFAULT 'en',
    "region" TEXT NOT NULL DEFAULT 'GLOBAL',
    "status" TEXT NOT NULL DEFAULT 'DRAFT',
    "currentVersion" INTEGER NOT NULL DEFAULT 0,
    "qualityScore" INTEGER NOT NULL DEFAULT 0,
    "autoPublished" BOOLEAN NOT NULL DEFAULT false,
    "publishedAt" DATETIME,
    "scheduledFor" DATETIME,
    "lastReviewedAt" DATETIME,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX "SeoArticle_slug_key" ON "SeoArticle"("slug");
CREATE INDEX "SeoArticle_status_publishedAt_idx" ON "SeoArticle"("status", "publishedAt");
CREATE INDEX "SeoArticle_creatorId_status_idx" ON "SeoArticle"("creatorId", "status");
CREATE INDEX "SeoArticle_kind_status_idx" ON "SeoArticle"("kind", "status");

CREATE TABLE "SeoArticleVersion" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "articleId" TEXT NOT NULL,
    "versionNumber" INTEGER NOT NULL,
    "title" TEXT NOT NULL,
    "description" TEXT NOT NULL,
    "directAnswer" TEXT NOT NULL,
    "primaryKeyword" TEXT NOT NULL,
    "keywordsJson" TEXT NOT NULL DEFAULT '[]',
    "blocksJson" TEXT NOT NULL DEFAULT '[]',
    "sourcesJson" TEXT NOT NULL DEFAULT '[]',
    "claimsJson" TEXT NOT NULL DEFAULT '[]',
    "qualityJson" TEXT NOT NULL DEFAULT '{}',
    "model" TEXT,
    "promptVersion" TEXT,
    "contentHash" TEXT NOT NULL,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "SeoArticleVersion_articleId_fkey" FOREIGN KEY ("articleId") REFERENCES "SeoArticle" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE UNIQUE INDEX "SeoArticleVersion_articleId_versionNumber_key" ON "SeoArticleVersion"("articleId", "versionNumber");
CREATE INDEX "SeoArticleVersion_articleId_createdAt_idx" ON "SeoArticleVersion"("articleId", "createdAt");

CREATE TABLE "SeoSchedule" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "userId" TEXT NOT NULL,
    "enabled" BOOLEAN NOT NULL DEFAULT false,
    "timezone" TEXT NOT NULL DEFAULT 'UTC',
    "researchIntervalMinutes" INTEGER NOT NULL DEFAULT 720,
    "dailyCandidateCap" INTEGER NOT NULL DEFAULT 10,
    "dailyPublishCap" INTEGER NOT NULL DEFAULT 1,
    "sourceQueryCap" INTEGER NOT NULL DEFAULT 4,
    "aiDailyCallCap" INTEGER NOT NULL DEFAULT 20,
    "publishWindowStartHour" INTEGER NOT NULL DEFAULT 9,
    "publishWindowEndHour" INTEGER NOT NULL DEFAULT 18,
    "lastResearchAt" DATETIME,
    "nextResearchAt" DATETIME,
    "lastPublishAt" DATETIME,
    "nextPublishAt" DATETIME,
    "lastError" TEXT,
    "stopReason" TEXT,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE UNIQUE INDEX "SeoSchedule_userId_key" ON "SeoSchedule"("userId");
CREATE INDEX "SeoSchedule_enabled_nextResearchAt_idx" ON "SeoSchedule"("enabled", "nextResearchAt");
CREATE INDEX "SeoSchedule_enabled_nextPublishAt_idx" ON "SeoSchedule"("enabled", "nextPublishAt");

CREATE TABLE "SeoRun" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "creatorId" TEXT NOT NULL,
    "scheduleId" TEXT,
    "kind" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'RUNNING',
    "leaseUntil" DATETIME NOT NULL,
    "attempts" INTEGER NOT NULL DEFAULT 1,
    "metricsJson" TEXT NOT NULL DEFAULT '{}',
    "error" TEXT,
    "startedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "finishedAt" DATETIME
);
CREATE INDEX "SeoRun_creatorId_kind_startedAt_idx" ON "SeoRun"("creatorId", "kind", "startedAt");
CREATE INDEX "SeoRun_status_leaseUntil_idx" ON "SeoRun"("status", "leaseUntil");

CREATE TABLE "SeoPlacement" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "articleId" TEXT NOT NULL,
    "creatorId" TEXT NOT NULL,
    "platform" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'DRAFT',
    "targetUrl" TEXT,
    "placementUrl" TEXT,
    "utmCampaign" TEXT NOT NULL,
    "draftText" TEXT NOT NULL,
    "notes" TEXT,
    "publishedAt" DATETIME,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "SeoPlacement_articleId_fkey" FOREIGN KEY ("articleId") REFERENCES "SeoArticle" ("id") ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE INDEX "SeoPlacement_creatorId_status_idx" ON "SeoPlacement"("creatorId", "status");
CREATE INDEX "SeoPlacement_articleId_idx" ON "SeoPlacement"("articleId");

CREATE TABLE "SeoAuditEvent" (
    "id" TEXT NOT NULL PRIMARY KEY,
    "actorId" TEXT,
    "articleId" TEXT,
    "runId" TEXT,
    "action" TEXT NOT NULL,
    "detail" TEXT,
    "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX "SeoAuditEvent_articleId_createdAt_idx" ON "SeoAuditEvent"("articleId", "createdAt");
CREATE INDEX "SeoAuditEvent_runId_createdAt_idx" ON "SeoAuditEvent"("runId", "createdAt");
