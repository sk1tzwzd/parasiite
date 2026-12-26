/**
 * Apply pending schema patches when prisma CLI deps are missing in the slim image.
 * Safe to run repeatedly.
 */
import { PrismaClient } from "@prisma/client";
import { randomBytes } from "node:crypto";

const p = new PrismaClient();

async function tableExists(name) {
  const rows = await p.$queryRawUnsafe(
    "SELECT name FROM sqlite_master WHERE type='table' AND name=?",
    name
  );
  return rows.length > 0;
}

async function columnExists(table, column) {
  const cols = await p.$queryRawUnsafe(`PRAGMA table_info(${table})`);
  return cols.some((c) => c.name === column);
}

async function migrationRecorded(name) {
  const rows = await p.$queryRawUnsafe(
    "SELECT migration_name FROM _prisma_migrations WHERE migration_name=?",
    name
  );
  return rows.length > 0;
}

async function recordMigration(name) {
  if (await migrationRecorded(name)) return;
  const id = `ensure-${randomBytes(8).toString("hex")}`;
  await p.$executeRawUnsafe(
    `INSERT INTO _prisma_migrations (id, checksum, finished_at, migration_name, logs, rolled_back_at, started_at, applied_steps_count)
     VALUES (?, 'ensure-schema', CURRENT_TIMESTAMP, ?, NULL, NULL, CURRENT_TIMESTAMP, 1)`,
    id,
    name
  );
}

// Historic migration name kept so prod's _prisma_migrations stays consistent.
// The bounty crawler tables it used to create are gone (see ensureRemoveBounty);
// only the User.plan column it introduced still matters.
async function ensureBountyCrawler() {
  const name = "20260710160000_bounty_crawler";
  let changed = false;

  if (!(await columnExists("User", "plan"))) {
    await p.$executeRawUnsafe(
      'ALTER TABLE "User" ADD COLUMN "plan" TEXT NOT NULL DEFAULT \'OPS\''
    );
    changed = true;
  }

  await recordMigration(name);
  if (changed) console.log(`[ensure-schema] applied ${name}`);
}

// Historic migration name kept for the same reason. The discovery tables are
// gone; the Alert rebuild (nullable targetId + userId) is still required.
async function ensureDiscoveryInbox() {
  const name = "20260710170000_discovery_inbox";
  let changed = false;

  // Alert.userId + nullable targetId (rebuild if targetId still NOT NULL)
  if (await tableExists("Alert")) {
    const hadUserId = await columnExists("Alert", "userId");
    if (!hadUserId) {
      await p.$executeRawUnsafe('ALTER TABLE "Alert" ADD COLUMN "userId" TEXT');
      changed = true;
    }
    const cols = await p.$queryRawUnsafe('PRAGMA table_info("Alert")');
    const targetCol = cols.find((c) => c.name === "targetId");
    if (targetCol && Number(targetCol.notnull) === 1) {
      await p.$executeRawUnsafe("PRAGMA foreign_keys=OFF");
      await p.$executeRawUnsafe(`
        CREATE TABLE "Alert_new" (
          "id" TEXT NOT NULL PRIMARY KEY,
          "targetId" TEXT,
          "userId" TEXT,
          "scanId" TEXT,
          "severity" TEXT NOT NULL,
          "kind" TEXT NOT NULL DEFAULT 'NEW_FINDING',
          "title" TEXT NOT NULL,
          "message" TEXT NOT NULL,
          "read" BOOLEAN NOT NULL DEFAULT false,
          "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
          CONSTRAINT "Alert_targetId_fkey" FOREIGN KEY ("targetId") REFERENCES "Target" ("id") ON DELETE CASCADE ON UPDATE CASCADE
        )
      `);
      await p.$executeRawUnsafe(`
        INSERT INTO "Alert_new" ("id", "targetId", "userId", "scanId", "severity", "kind", "title", "message", "read", "createdAt")
        SELECT "id", "targetId", "userId", "scanId", "severity", "kind", "title", "message", "read", "createdAt" FROM "Alert"
      `);
      await p.$executeRawUnsafe('DROP TABLE "Alert"');
      await p.$executeRawUnsafe('ALTER TABLE "Alert_new" RENAME TO "Alert"');
      await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "Alert_targetId_idx" ON "Alert"("targetId")');
      await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "Alert_userId_idx" ON "Alert"("userId")');
      await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "Alert_read_idx" ON "Alert"("read")');
      await p.$executeRawUnsafe("PRAGMA foreign_keys=ON");
      changed = true;
    }
  }

  await recordMigration(name);
  if (changed) console.log(`[ensure-schema] applied ${name}`);
}

async function ensurePlatformUpgrades() {
  const name = "20260711010000_platform_upgrades";
  let changed = false;

  const userCols = [
    ["stripeCustomerId", "TEXT"],
    ["stripeSubscriptionId", "TEXT"],
    ["billingInterval", "TEXT"],
    ["teamId", "TEXT"],
  ];
  for (const [col, typ] of userCols) {
    if (!(await columnExists("User", col))) {
      await p.$executeRawUnsafe(`ALTER TABLE "User" ADD COLUMN "${col}" ${typ}`);
      changed = true;
    }
  }
  if (!(await columnExists("User", "onboardingDone"))) {
    await p.$executeRawUnsafe(
      'ALTER TABLE "User" ADD COLUMN "onboardingDone" BOOLEAN NOT NULL DEFAULT false'
    );
    changed = true;
  }

  if (!(await tableExists("NotificationSettings"))) {
    await p.$executeRawUnsafe(`
      CREATE TABLE "NotificationSettings" (
        "id" TEXT NOT NULL PRIMARY KEY,
        "userId" TEXT NOT NULL,
        "emailEnabled" BOOLEAN NOT NULL DEFAULT false,
        "emailTo" TEXT,
        "slackEnabled" BOOLEAN NOT NULL DEFAULT false,
        "slackWebhookUrl" TEXT,
        "notifyFindings" BOOLEAN NOT NULL DEFAULT true,
        "minSeverity" TEXT NOT NULL DEFAULT 'HIGH',
        "updatedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        CONSTRAINT "NotificationSettings_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE
      )
    `);
    await p.$executeRawUnsafe(
      'CREATE UNIQUE INDEX IF NOT EXISTS "NotificationSettings_userId_key" ON "NotificationSettings"("userId")'
    );
    changed = true;
  }

  if (!(await tableExists("Team"))) {
    await p.$executeRawUnsafe(`
      CREATE TABLE "Team" (
        "id" TEXT NOT NULL PRIMARY KEY,
        "name" TEXT NOT NULL,
        "ownerId" TEXT NOT NULL,
        "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
      )
    `);
    await p.$executeRawUnsafe(
      'CREATE UNIQUE INDEX IF NOT EXISTS "Team_ownerId_key" ON "Team"("ownerId")'
    );
    changed = true;
  }

  if (!(await tableExists("TeamInvite"))) {
    await p.$executeRawUnsafe(`
      CREATE TABLE "TeamInvite" (
        "id" TEXT NOT NULL PRIMARY KEY,
        "teamId" TEXT NOT NULL,
        "email" TEXT NOT NULL,
        "token" TEXT NOT NULL,
        "role" TEXT NOT NULL DEFAULT 'USER',
        "plan" TEXT NOT NULL DEFAULT 'OPS',
        "acceptedAt" DATETIME,
        "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        CONSTRAINT "TeamInvite_teamId_fkey" FOREIGN KEY ("teamId") REFERENCES "Team" ("id") ON DELETE CASCADE ON UPDATE CASCADE
      )
    `);
    await p.$executeRawUnsafe(
      'CREATE UNIQUE INDEX IF NOT EXISTS "TeamInvite_token_key" ON "TeamInvite"("token")'
    );
    await p.$executeRawUnsafe(
      'CREATE INDEX IF NOT EXISTS "TeamInvite_teamId_idx" ON "TeamInvite"("teamId")'
    );
    await p.$executeRawUnsafe(
      'CREATE INDEX IF NOT EXISTS "TeamInvite_email_idx" ON "TeamInvite"("email")'
    );
    changed = true;
  }

  await recordMigration(name);
  if (changed) console.log(`[ensure-schema] applied ${name}`);
}

async function ensureLeadInquiries() {
  const name = "20260711120000_lead_inquiries";
  let changed = false;
  if (!(await tableExists("LeadInquiry"))) {
    await p.$executeRawUnsafe(`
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
      )
    `);
    await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "LeadInquiry_email_idx" ON "LeadInquiry"("email")');
    await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "LeadInquiry_createdAt_idx" ON "LeadInquiry"("createdAt")');
    await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "LeadInquiry_status_idx" ON "LeadInquiry"("status")');
    changed = true;
  }
  await recordMigration(name);
  if (changed) console.log(`[ensure-schema] applied ${name}`);
}

async function ensureBusinessLeads() {
  const name = "20260712100000_business_leads";
  let changed = false;
  if (!(await tableExists("BusinessLead"))) {
    await p.$executeRawUnsafe(`
      CREATE TABLE "BusinessLead" (
        "id" TEXT NOT NULL PRIMARY KEY,
        "userId" TEXT NOT NULL,
        "source" TEXT NOT NULL,
        "status" TEXT NOT NULL DEFAULT 'NEW',
        "name" TEXT,
        "email" TEXT,
        "phone" TEXT,
        "company" TEXT,
        "website" TEXT,
        "notes" TEXT,
        "scanId" TEXT,
        "targetId" TEXT,
        "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        "updatedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        CONSTRAINT "BusinessLead_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE
      )
    `);
    await p.$executeRawUnsafe(
      'CREATE INDEX IF NOT EXISTS "BusinessLead_userId_status_idx" ON "BusinessLead"("userId", "status")'
    );
    await p.$executeRawUnsafe(
      'CREATE INDEX IF NOT EXISTS "BusinessLead_userId_createdAt_idx" ON "BusinessLead"("userId", "createdAt")'
    );
    changed = true;
  }
  await recordMigration(name);
  if (changed) console.log(`[ensure-schema] applied ${name}`);
}

async function ensureScanShares() {
  const name = "20260713090000_scan_shares";
  let changed = false;
  if (!(await tableExists("ScanShare"))) {
    await p.$executeRawUnsafe(`
      CREATE TABLE "ScanShare" (
        "id" TEXT NOT NULL PRIMARY KEY,
        "scanId" TEXT NOT NULL,
        "token" TEXT NOT NULL,
        "passwordHash" TEXT NOT NULL,
        "expiresAt" DATETIME,
        "revokedAt" DATETIME,
        "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        CONSTRAINT "ScanShare_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "Scan" ("id") ON DELETE CASCADE ON UPDATE CASCADE
      )
    `);
    await p.$executeRawUnsafe('CREATE UNIQUE INDEX IF NOT EXISTS "ScanShare_scanId_key" ON "ScanShare"("scanId")');
    await p.$executeRawUnsafe('CREATE UNIQUE INDEX IF NOT EXISTS "ScanShare_token_key" ON "ScanShare"("token")');
    await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "ScanShare_token_idx" ON "ScanShare"("token")');
    changed = true;
  }
  await recordMigration(name);
  if (changed) console.log(`[ensure-schema] applied ${name}`);
}

async function ensureVouchAccounts() {
  const name = "20260717120000_vouch_accounts";
  let changed = false;
  if (!(await columnExists("User", "planExpiresAt"))) {
    await p.$executeRawUnsafe('ALTER TABLE "User" ADD COLUMN "planExpiresAt" DATETIME');
    changed = true;
  }
  if (!(await columnExists("User", "vouchNote"))) {
    await p.$executeRawUnsafe('ALTER TABLE "User" ADD COLUMN "vouchNote" TEXT');
    changed = true;
  }
  await recordMigration(name);
  if (changed) console.log(`[ensure-schema] applied ${name}`);
}

async function ensureUsernames() {
  const name = "20260717130000_usernames";
  let changed = false;
  if (!(await columnExists("User", "username"))) {
    await p.$executeRawUnsafe('ALTER TABLE "User" ADD COLUMN "username" TEXT');
    changed = true;
  }
  // Unique index (ignore if already present)
  try {
    await p.$executeRawUnsafe(
      'CREATE UNIQUE INDEX IF NOT EXISTS "User_username_key" ON "User"("username")'
    );
  } catch {
    /* ignore */
  }
  await recordMigration(name);
  if (changed) console.log(`[ensure-schema] applied ${name}`);
}

async function ensureScanEvidence() {
  const name = "20260717140000_scan_evidence";
  let changed = false;
  if (await tableExists("Scan") && !(await columnExists("Scan", "evidence"))) {
    await p.$executeRawUnsafe('ALTER TABLE "Scan" ADD COLUMN "evidence" TEXT');
    changed = true;
  }
  await recordMigration(name);
  if (changed) console.log(`[ensure-schema] applied ${name}`);
}

/**
 * Remove the bug-bounty / discovery feature set: delete bounty rows, drop the
 * three discovery tables and the two columns that only that feature used.
 * Mirrors prisma/migrations/20260829000000_remove_bounty. Idempotent.
 */
async function ensureRemoveBounty() {
  const name = "20260829000000_remove_bounty";
  let changed = false;

  const dataSql = [
    ["Alert", `DELETE FROM "Alert" WHERE "kind" = 'NEW_DISCOVERY'`],
    ["Alert", `DELETE FROM "Alert" WHERE "targetId" IN (SELECT "id" FROM "Target" WHERE "type" = 'BOUNTY')`],
    ["ScanShare", `DELETE FROM "ScanShare" WHERE "scanId" IN (SELECT "id" FROM "Scan" WHERE "type" = 'BOUNTY' OR "targetId" IN (SELECT "id" FROM "Target" WHERE "type" = 'BOUNTY'))`],
    ["Finding", `DELETE FROM "Finding" WHERE "scanId" IN (SELECT "id" FROM "Scan" WHERE "type" = 'BOUNTY' OR "targetId" IN (SELECT "id" FROM "Target" WHERE "type" = 'BOUNTY'))`],
    ["Scan", `DELETE FROM "Scan" WHERE "type" = 'BOUNTY' OR "targetId" IN (SELECT "id" FROM "Target" WHERE "type" = 'BOUNTY')`],
    ["Target", `DELETE FROM "Target" WHERE "type" = 'BOUNTY'`],
    ["User", `UPDATE "User" SET "plan" = 'AGENCY' WHERE "plan" = 'BOUNTY' AND "role" = 'ADMIN'`],
    ["User", `UPDATE "User" SET "plan" = 'OPS' WHERE "plan" = 'BOUNTY'`],
    ["TeamInvite", `UPDATE "TeamInvite" SET "plan" = 'OPS' WHERE "plan" = 'BOUNTY'`],
    ["BusinessLead", `UPDATE "BusinessLead" SET "source" = 'MANUAL' WHERE "source" = 'DISCOVERY'`],
  ];
  for (const [table, sql] of dataSql) {
    if (!(await tableExists(table))) continue;
    try {
      const n = await p.$executeRawUnsafe(sql);
      if (n > 0) {
        changed = true;
        console.log(`[ensure-schema] ${name}: ${n} row(s) — ${sql.slice(0, 48)}…`);
      }
    } catch (e) {
      console.warn(`[ensure-schema] ${name}: ${e.message}`);
    }
  }

  for (const t of ["DiscoverySettings", "CrawlAsset"]) {
    if (await tableExists(t)) {
      await p.$executeRawUnsafe(`DROP TABLE "${t}"`);
      changed = true;
    }
  }

  // Column drops need SQLite >= 3.35 (Prisma's bundled engine). Tolerant: Prisma
  // ignores unknown columns, notifyDiscovery has a default and discoveredAssetId
  // is nullable, so a leftover column is harmless.
  for (const [table, col] of [
    ["NotificationSettings", "notifyDiscovery"],
    ["BusinessLead", "discoveredAssetId"],
  ]) {
    if ((await tableExists(table)) && (await columnExists(table, col))) {
      try {
        await p.$executeRawUnsafe(`ALTER TABLE "${table}" DROP COLUMN "${col}"`);
        changed = true;
      } catch (e) {
        console.warn(`[ensure-schema] could not drop ${table}.${col}: ${e.message}`);
      }
    }
  }

  await recordMigration(name);
  if (changed) console.log(`[ensure-schema] applied ${name}`);
}

async function ensureExploitRuns() {
  const name = "20261102030000_exploit_runs";
  let changed = false;
  if (!(await tableExists("ExploitRun"))) {
    await p.$executeRawUnsafe(`
      CREATE TABLE "ExploitRun" (
        "id" TEXT NOT NULL PRIMARY KEY,
        "findingId" TEXT NOT NULL,
        "scanId" TEXT NOT NULL,
        "userId" TEXT NOT NULL,
        "kind" TEXT NOT NULL,
        "status" TEXT NOT NULL DEFAULT 'RUNNING',
        "success" BOOLEAN NOT NULL DEFAULT false,
        "target" TEXT NOT NULL,
        "evidence" TEXT,
        "listenerToken" TEXT,
        "storeSecrets" BOOLEAN NOT NULL DEFAULT false,
        "error" TEXT,
        "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        "finishedAt" DATETIME,
        CONSTRAINT "ExploitRun_findingId_fkey" FOREIGN KEY ("findingId") REFERENCES "Finding" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
        CONSTRAINT "ExploitRun_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "Scan" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
        CONSTRAINT "ExploitRun_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE
      )
    `);
    await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "ExploitRun_scanId_idx" ON "ExploitRun"("scanId")');
    await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "ExploitRun_userId_idx" ON "ExploitRun"("userId")');
    await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "ExploitRun_findingId_createdAt_idx" ON "ExploitRun"("findingId", "createdAt")');
    changed = true;
  }
  if ((await tableExists("User")) && !(await columnExists("User", "exploitsEnabled"))) {
    await p.$executeRawUnsafe('ALTER TABLE "User" ADD COLUMN "exploitsEnabled" BOOLEAN NOT NULL DEFAULT false');
    changed = true;
  }
  if ((await tableExists("ExploitRun")) && !(await columnExists("ExploitRun", "advice"))) {
    await p.$executeRawUnsafe('ALTER TABLE "ExploitRun" ADD COLUMN "advice" TEXT');
    changed = true;
  }
  if (!(await tableExists("ExploitCallback"))) {
    await p.$executeRawUnsafe(`
      CREATE TABLE "ExploitCallback" (
        "id" TEXT NOT NULL PRIMARY KEY,
        "token" TEXT NOT NULL,
        "kind" TEXT NOT NULL,
        "sourceIp" TEXT,
        "payload" TEXT,
        "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
      )
    `);
    await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "ExploitCallback_token_idx" ON "ExploitCallback"("token")');
    changed = true;
  }
  await recordMigration(name);
  if (changed) console.log(`[ensure-schema] applied ${name}`);
}

// Admin keyword hunts: VulnHunt + HuntTarget.
async function ensureVulnHunts() {
  const name = "20261103030000_vuln_hunts";
  let changed = false;
  if (!(await tableExists("VulnHunt"))) {
    await p.$executeRawUnsafe(`
      CREATE TABLE "VulnHunt" (
        "id" TEXT NOT NULL PRIMARY KEY,
        "keywords" TEXT NOT NULL,
        "status" TEXT NOT NULL DEFAULT 'DISCOVERING',
        "maxTargets" INTEGER NOT NULL DEFAULT 10,
        "autoScan" BOOLEAN NOT NULL DEFAULT true,
        "summary" TEXT,
        "error" TEXT,
        "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
      )
    `);
    changed = true;
  }
  if (!(await tableExists("HuntTarget"))) {
    await p.$executeRawUnsafe(`
      CREATE TABLE "HuntTarget" (
        "id" TEXT NOT NULL PRIMARY KEY,
        "huntId" TEXT NOT NULL,
        "url" TEXT NOT NULL,
        "hostname" TEXT NOT NULL,
        "verified" BOOLEAN NOT NULL DEFAULT false,
        "verifyNote" TEXT,
        "scanId" TEXT,
        "status" TEXT NOT NULL DEFAULT 'DISCOVERED',
        "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        CONSTRAINT "HuntTarget_huntId_fkey" FOREIGN KEY ("huntId") REFERENCES "VulnHunt" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
        CONSTRAINT "HuntTarget_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "Scan" ("id") ON DELETE SET NULL ON UPDATE CASCADE
      )
    `);
    await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "HuntTarget_huntId_idx" ON "HuntTarget"("huntId")');
    changed = true;
  }
  // Targeted hunts: explicit hostname list (bypasses AI discovery).
  if (!(await columnExists("VulnHunt", "explicitTargets"))) {
    await p.$executeRawUnsafe('ALTER TABLE "VulnHunt" ADD COLUMN "explicitTargets" TEXT');
    changed = true;
  }
  // Contact hunts: VULN (default) | CONTACT.
  if (!(await columnExists("VulnHunt", "kind"))) {
    await p.$executeRawUnsafe("ALTER TABLE \"VulnHunt\" ADD COLUMN \"kind\" TEXT NOT NULL DEFAULT 'VULN'");
    changed = true;
  }
  // Auto-hack policy: auto-arm exploits on exploit-grade findings.
  if (!(await columnExists("VulnHunt", "autoHack"))) {
    await p.$executeRawUnsafe("ALTER TABLE \"VulnHunt\" ADD COLUMN \"autoHack\" BOOLEAN NOT NULL DEFAULT 1");
    changed = true;
  }
  if (!(await columnExists("VulnHunt", "reportMode"))) {
    await p.$executeRawUnsafe("ALTER TABLE \"VulnHunt\" ADD COLUMN \"reportMode\" TEXT NOT NULL DEFAULT 'BOTH'");
    changed = true;
  }
  // ContactLead: scraped/extracted contacts per user.
  if (!(await tableExists("ContactLead"))) {
    await p.$executeRawUnsafe(`
      CREATE TABLE "ContactLead" (
        "id" TEXT NOT NULL PRIMARY KEY,
        "userId" TEXT NOT NULL,
        "huntId" TEXT,
        "orgName" TEXT NOT NULL,
        "orgUrl" TEXT NOT NULL,
        "niche" TEXT NOT NULL,
        "contactType" TEXT NOT NULL,
        "value" TEXT NOT NULL,
        "personName" TEXT,
        "source" TEXT NOT NULL,
        "evidence" TEXT,
        "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        CONSTRAINT "ContactLead_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
        CONSTRAINT "ContactLead_huntId_fkey" FOREIGN KEY ("huntId") REFERENCES "VulnHunt" ("id") ON DELETE SET NULL ON UPDATE CASCADE
      )
    `);
    await p.$executeRawUnsafe('CREATE UNIQUE INDEX IF NOT EXISTS "ContactLead_userId_value_contactType_key" ON "ContactLead"("userId", "value", "contactType")');
    await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "ContactLead_userId_idx" ON "ContactLead"("userId")');
    await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "ContactLead_huntId_idx" ON "ContactLead"("huntId")');
    changed = true;
  }
  await recordMigration(name);
  if (changed) console.log(`[ensure-schema] applied ${name}`);
}

// Admin offensive workspace: hunt ownership, explicit exploitation policy,
// multi-scan links, and truthful exploit outcomes.
async function ensureOffensiveWorkspace() {
  const name = "20261118090000_offensive_workspace";
  let changed = false;

  const huntColumns = [
    ["creatorId", "TEXT"],
    ["mode", "TEXT NOT NULL DEFAULT 'WEBSITE'"],
    ["activeInference", "BOOLEAN NOT NULL DEFAULT 0"],
    ["storeSecrets", "BOOLEAN NOT NULL DEFAULT 0"],
    ["persistence", "BOOLEAN NOT NULL DEFAULT 0"],
    ["dorkDiscovery", "BOOLEAN NOT NULL DEFAULT 0"],
    ["dorkPreset", "TEXT"],
    ["dorkExposure", "BOOLEAN NOT NULL DEFAULT 0"],
    ["dorkData", "BOOLEAN NOT NULL DEFAULT 0"],
    ["dorkBudget", "INTEGER NOT NULL DEFAULT 30"],
  ];
  for (const [col, type] of huntColumns) {
    if (!(await columnExists("VulnHunt", col))) {
      await p.$executeRawUnsafe(`ALTER TABLE "VulnHunt" ADD COLUMN "${col}" ${type}`);
      changed = true;
    }
  }

  // Existing hunts predate owner tracking. Backfill from the first admin so
  // they remain visible; new hunts always store their initiating admin.
  if (await columnExists("VulnHunt", "creatorId")) {
    const admins = await p.$queryRawUnsafe(
      `SELECT "id" FROM "User" WHERE "role" = 'ADMIN' ORDER BY "createdAt" ASC LIMIT 1`
    );
    if (admins[0]?.id) {
      const n = await p.$executeRawUnsafe(
        `UPDATE "VulnHunt" SET "creatorId" = ? WHERE "creatorId" IS NULL`,
        admins[0].id
      );
      if (n > 0) changed = true;
      try {
        await p.$executeRawUnsafe(
          'CREATE INDEX IF NOT EXISTS "VulnHunt_creatorId_createdAt_idx" ON "VulnHunt"("creatorId", "createdAt")'
        );
      } catch {
        /* ignore */
      }
    }
  }

  for (const [col, type] of [
    ["discoverySource", "TEXT NOT NULL DEFAULT 'AI'"],
    ["serviceType", "TEXT"],
  ]) {
    if ((await tableExists("HuntTarget")) && !(await columnExists("HuntTarget", col))) {
      await p.$executeRawUnsafe(`ALTER TABLE "HuntTarget" ADD COLUMN "${col}" ${type}`);
      changed = true;
    }
  }

  if (!(await tableExists("HuntScan"))) {
    await p.$executeRawUnsafe(`
      CREATE TABLE "HuntScan" (
        "id" TEXT NOT NULL PRIMARY KEY,
        "huntTargetId" TEXT NOT NULL,
        "scanId" TEXT NOT NULL,
        "purpose" TEXT NOT NULL,
        "status" TEXT NOT NULL DEFAULT 'RUNNING',
        "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        CONSTRAINT "HuntScan_huntTargetId_fkey" FOREIGN KEY ("huntTargetId") REFERENCES "HuntTarget" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
        CONSTRAINT "HuntScan_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "Scan" ("id") ON DELETE CASCADE ON UPDATE CASCADE
      )
    `);
    await p.$executeRawUnsafe('CREATE UNIQUE INDEX IF NOT EXISTS "HuntScan_scanId_key" ON "HuntScan"("scanId")');
    await p.$executeRawUnsafe(
      'CREATE INDEX IF NOT EXISTS "HuntScan_huntTargetId_purpose_idx" ON "HuntScan"("huntTargetId", "purpose")'
    );
    changed = true;
  }

  // Backfill the legacy single-scan link so older hunts keep their scan visible.
  // Runs outside the create guard so it also repairs installs that already had
  // the table before this backfill existed.
  if ((await tableExists("HuntScan")) && (await tableExists("HuntTarget"))) {
    const backfilled = await p.$executeRawUnsafe(`
      INSERT OR IGNORE INTO "HuntScan" ("id", "huntTargetId", "scanId", "purpose", "status")
      SELECT lower(hex(randomblob(16))), t."id", t."scanId", 'WEBSITE',
             CASE WHEN s."status" = 'DONE' THEN 'DONE' ELSE 'ERROR' END
      FROM "HuntTarget" t
      JOIN "Scan" s ON s."id" = t."scanId"
      WHERE t."scanId" IS NOT NULL
    `);
    if (backfilled > 0) changed = true;
  }

  for (const [col, type] of [
    ["outcome", "TEXT NOT NULL DEFAULT 'DETECTED'"],
    ["sideEffects", "TEXT"],
    ["persistence", "BOOLEAN NOT NULL DEFAULT 0"],
    ["autoReport", "BOOLEAN NOT NULL DEFAULT 1"],
  ]) {
    if ((await tableExists("ExploitRun")) && !(await columnExists("ExploitRun", col))) {
      await p.$executeRawUnsafe(`ALTER TABLE "ExploitRun" ADD COLUMN "${col}" ${type}`);
      changed = true;
    }
  }

  if (!(await tableExists("DorkHit"))) {
    await p.$executeRawUnsafe(`
      CREATE TABLE "DorkHit" (
        "id" TEXT NOT NULL PRIMARY KEY,
        "huntId" TEXT,
        "url" TEXT NOT NULL,
        "hostname" TEXT NOT NULL,
        "engine" TEXT NOT NULL,
        "query" TEXT NOT NULL,
        "kind" TEXT NOT NULL,
        "niche" TEXT,
        "fileType" TEXT,
        "snippet" TEXT,
        "fetched" BOOLEAN NOT NULL DEFAULT 0,
        "bytes" INTEGER,
        "findings" INTEGER NOT NULL DEFAULT 0,
        "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        CONSTRAINT "DorkHit_huntId_fkey" FOREIGN KEY ("huntId") REFERENCES "VulnHunt" ("id") ON DELETE CASCADE ON UPDATE CASCADE
      )
    `);
    await p.$executeRawUnsafe('CREATE UNIQUE INDEX IF NOT EXISTS "DorkHit_huntId_url_key" ON "DorkHit"("huntId", "url")');
    await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "DorkHit_huntId_kind_idx" ON "DorkHit"("huntId", "kind")');
    changed = true;
  }

  await recordMigration(name);
  if (changed) console.log(`[ensure-schema] applied ${name}`);
}

// BugBountyReport: disclosure reports generated from findings / exploit runs.
async function ensureBugBountyReports() {
  const name = "20261112120000_bug_bounty_reports";
  let changed = false;
  if (await migrationRecorded(name)) return;
  if (!(await tableExists("BugBountyReport"))) {
    await p.$executeRawUnsafe(`
      CREATE TABLE "BugBountyReport" (
        "id" TEXT NOT NULL PRIMARY KEY,
        "userId" TEXT NOT NULL,
        "findingId" TEXT,
        "exploitRunId" TEXT,
        "scanId" TEXT,
        "title" TEXT NOT NULL,
        "severity" TEXT NOT NULL,
        "vulnClass" TEXT NOT NULL,
        "target" TEXT NOT NULL,
        "asset" TEXT,
        "description" TEXT NOT NULL,
        "reproSteps" TEXT NOT NULL,
        "impact" TEXT NOT NULL,
        "remediation" TEXT NOT NULL,
        "evidence" TEXT,
        "references" TEXT,
        "status" TEXT NOT NULL DEFAULT 'DRAFT',
        "reportedAt" DATETIME,
        "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        "updatedAt" DATETIME NOT NULL,
        CONSTRAINT "BugBountyReport_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
        CONSTRAINT "BugBountyReport_findingId_fkey" FOREIGN KEY ("findingId") REFERENCES "Finding" ("id") ON DELETE SET NULL ON UPDATE CASCADE,
        CONSTRAINT "BugBountyReport_exploitRunId_fkey" FOREIGN KEY ("exploitRunId") REFERENCES "ExploitRun" ("id") ON DELETE SET NULL ON UPDATE CASCADE,
        CONSTRAINT "BugBountyReport_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "Scan" ("id") ON DELETE SET NULL ON UPDATE CASCADE
      )
    `);
    await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "BugBountyReport_userId_status_idx" ON "BugBountyReport"("userId", "status")');
    await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "BugBountyReport_userId_createdAt_idx" ON "BugBountyReport"("userId", "createdAt")');
    await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "BugBountyReport_findingId_idx" ON "BugBountyReport"("findingId")');
    changed = true;
  }
  await recordMigration(name);
  if (changed) console.log(`[ensure-schema] applied ${name}`);
}

// BackdoorAccess: retained access planted by successful exploits.
async function ensureBackdoorAccess() {
  const name = "20261112150000_backdoor_access";
  let changed = false;
  if (await migrationRecorded(name)) return;
  if (!(await tableExists("BackdoorAccess"))) {
    await p.$executeRawUnsafe(`
      CREATE TABLE "BackdoorAccess" (
        "id" TEXT NOT NULL PRIMARY KEY,
        "userId" TEXT NOT NULL,
        "exploitRunId" TEXT,
        "scanId" TEXT,
        "target" TEXT NOT NULL,
        "kind" TEXT NOT NULL,
        "path" TEXT NOT NULL,
        "secret" TEXT NOT NULL,
        "status" TEXT NOT NULL DEFAULT 'ACTIVE',
        "lastCheckedAt" DATETIME,
        "note" TEXT,
        "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        CONSTRAINT "BackdoorAccess_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
        CONSTRAINT "BackdoorAccess_exploitRunId_fkey" FOREIGN KEY ("exploitRunId") REFERENCES "ExploitRun" ("id") ON DELETE SET NULL ON UPDATE CASCADE,
        CONSTRAINT "BackdoorAccess_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "Scan" ("id") ON DELETE SET NULL ON UPDATE CASCADE
      )
    `);
    await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "BackdoorAccess_userId_status_idx" ON "BackdoorAccess"("userId", "status")');
    await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "BackdoorAccess_exploitRunId_idx" ON "BackdoorAccess"("exploitRunId")');
    changed = true;
  }
  await recordMigration(name);
  if (changed) console.log(`[ensure-schema] applied ${name}`);
}

// Explicitly approved admin campaigns, encrypted credential envelopes, and
// non-secret evidence-backed access assertions.
async function ensureAdminCampaigns() {
  const name = "20261121000000_admin_campaigns";
  if (await migrationRecorded(name)) return;
  const statements = [
    `CREATE TABLE "ExploitCampaign" (
      "id" TEXT NOT NULL PRIMARY KEY, "creatorId" TEXT NOT NULL,
      "findingId" TEXT NOT NULL, "scanId" TEXT NOT NULL,
      "kind" TEXT NOT NULL, "connector" TEXT NOT NULL, "target" TEXT NOT NULL,
      "status" TEXT NOT NULL DEFAULT 'AWAITING_APPROVAL', "planJson" TEXT NOT NULL,
      "planHash" TEXT NOT NULL, "approvedById" TEXT, "approvedAt" DATETIME,
      "expiresAt" DATETIME NOT NULL, "storeSecrets" BOOLEAN NOT NULL DEFAULT false,
      "autoReport" BOOLEAN NOT NULL DEFAULT false, "operationBudget" INTEGER NOT NULL DEFAULT 1,
      "operationsUsed" INTEGER NOT NULL DEFAULT 0, "responseBytesUsed" INTEGER NOT NULL DEFAULT 0,
      "responseByteCap" INTEGER NOT NULL DEFAULT 8000,
      "leaseUntil" DATETIME, "error" TEXT, "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      "startedAt" DATETIME, "finishedAt" DATETIME,
      CONSTRAINT "ExploitCampaign_creatorId_fkey" FOREIGN KEY ("creatorId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
      CONSTRAINT "ExploitCampaign_findingId_fkey" FOREIGN KEY ("findingId") REFERENCES "Finding" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
      CONSTRAINT "ExploitCampaign_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "Scan" ("id") ON DELETE CASCADE ON UPDATE CASCADE
    )`,
    `CREATE INDEX "ExploitCampaign_creatorId_createdAt_idx" ON "ExploitCampaign"("creatorId", "createdAt")`,
    `CREATE INDEX "ExploitCampaign_status_leaseUntil_idx" ON "ExploitCampaign"("status", "leaseUntil")`,
    `CREATE INDEX "ExploitCampaign_findingId_createdAt_idx" ON "ExploitCampaign"("findingId", "createdAt")`,
    `CREATE INDEX "ExploitCampaign_planHash_idx" ON "ExploitCampaign"("planHash")`,
    `CREATE TABLE "CampaignStep" (
      "id" TEXT NOT NULL PRIMARY KEY, "campaignId" TEXT NOT NULL,
      "status" TEXT NOT NULL DEFAULT 'PREPARED', "runId" TEXT UNIQUE,
      "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, "startedAt" DATETIME, "finishedAt" DATETIME,
      CONSTRAINT "CampaignStep_campaignId_fkey" FOREIGN KEY ("campaignId") REFERENCES "ExploitCampaign" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
      CONSTRAINT "CampaignStep_runId_fkey" FOREIGN KEY ("runId") REFERENCES "ExploitRun" ("id") ON DELETE SET NULL ON UPDATE CASCADE
    )`,
    `CREATE INDEX "CampaignStep_campaignId_status_idx" ON "CampaignStep"("campaignId", "status")`,
    `CREATE TABLE "AccessProof" (
      "id" TEXT NOT NULL PRIMARY KEY, "stepId" TEXT NOT NULL UNIQUE, "runId" TEXT NOT NULL UNIQUE,
      "accessClass" TEXT NOT NULL, "principalFingerprint" TEXT, "operation" TEXT NOT NULL,
      "resourceAssertion" TEXT NOT NULL, "challengeHash" TEXT, "responseHash" TEXT,
      "evidenceRef" TEXT NOT NULL, "negativeControl" BOOLEAN NOT NULL DEFAULT false,
      "observedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      CONSTRAINT "AccessProof_stepId_fkey" FOREIGN KEY ("stepId") REFERENCES "CampaignStep" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
      CONSTRAINT "AccessProof_runId_fkey" FOREIGN KEY ("runId") REFERENCES "ExploitRun" ("id") ON DELETE CASCADE ON UPDATE CASCADE
    )`,
    `CREATE TABLE "SecretArtifact" (
      "id" TEXT NOT NULL PRIMARY KEY, "campaignId" TEXT NOT NULL, "userId" TEXT NOT NULL,
      "provider" TEXT NOT NULL, "fingerprint" TEXT NOT NULL, "ciphertext" TEXT NOT NULL,
      "consumedAt" DATETIME, "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      CONSTRAINT "SecretArtifact_campaignId_fkey" FOREIGN KEY ("campaignId") REFERENCES "ExploitCampaign" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
      CONSTRAINT "SecretArtifact_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE
    )`,
    `CREATE INDEX "SecretArtifact_campaignId_idx" ON "SecretArtifact"("campaignId")`,
    `CREATE INDEX "SecretArtifact_userId_provider_fingerprint_idx" ON "SecretArtifact"("userId", "provider", "fingerprint")`,
    `CREATE TABLE "CampaignAuditEvent" (
      "id" TEXT NOT NULL PRIMARY KEY, "campaignId" TEXT NOT NULL, "actorUserId" TEXT,
      "action" TEXT NOT NULL, "detail" TEXT, "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      CONSTRAINT "CampaignAuditEvent_campaignId_fkey" FOREIGN KEY ("campaignId") REFERENCES "ExploitCampaign" ("id") ON DELETE CASCADE ON UPDATE CASCADE
    )`,
    `CREATE INDEX "CampaignAuditEvent_campaignId_createdAt_idx" ON "CampaignAuditEvent"("campaignId", "createdAt")`,
  ];
  for (const sql of statements) {
    await p.$executeRawUnsafe(sql.replace('CREATE TABLE "', 'CREATE TABLE IF NOT EXISTS "').replace('CREATE INDEX "', 'CREATE INDEX IF NOT EXISTS "'));
  }
  await recordMigration(name);
  console.log(`[ensure-schema] applied ${name}`);
}

// Reusable encrypted access artifacts and bounded follow-up commands.
async function ensureReusableAccess() {
  const name = "20261121100000_reusable_access";
  let changed = false;
  if (await migrationRecorded(name)) return;
  for (const [table, column, type] of [
    ["ExploitCampaign", "commandBudget", "INTEGER NOT NULL DEFAULT 5"],
    ["ExploitCampaign", "commandsUsed", "INTEGER NOT NULL DEFAULT 0"],
    ["CampaignStep", "command", "TEXT"],
    ["AccessProof", "accessArtifactId", "TEXT"],
  ]) {
    if ((await tableExists(table)) && !(await columnExists(table, column))) {
      await p.$executeRawUnsafe(`ALTER TABLE "${table}" ADD COLUMN "${column}" ${type}`);
      changed = true;
    }
  }
  if ((await tableExists("AccessProof"))) {
    await p.$executeRawUnsafe(
      'CREATE INDEX IF NOT EXISTS "AccessProof_accessArtifactId_idx" ON "AccessProof"("accessArtifactId")'
    );
  }
  if (!(await tableExists("AccessArtifact"))) {
    await p.$executeRawUnsafe(`
      CREATE TABLE "AccessArtifact" (
        "id" TEXT NOT NULL PRIMARY KEY,
        "userId" TEXT NOT NULL,
        "campaignId" TEXT NOT NULL,
        "sourceRunId" TEXT NOT NULL,
        "sourceProofId" TEXT,
        "provider" TEXT NOT NULL,
        "target" TEXT NOT NULL,
        "label" TEXT NOT NULL,
        "ciphertext" TEXT NOT NULL,
        "fingerprint" TEXT NOT NULL,
        "metadataJson" TEXT,
        "status" TEXT NOT NULL DEFAULT 'ACTIVE',
        "expiresAt" DATETIME,
        "lastVerifiedAt" DATETIME,
        "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        CONSTRAINT "AccessArtifact_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
        CONSTRAINT "AccessArtifact_campaignId_fkey" FOREIGN KEY ("campaignId") REFERENCES "ExploitCampaign" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
        CONSTRAINT "AccessArtifact_sourceRunId_fkey" FOREIGN KEY ("sourceRunId") REFERENCES "ExploitRun" ("id") ON DELETE CASCADE ON UPDATE CASCADE
      )
    `);
    await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "AccessArtifact_userId_status_idx" ON "AccessArtifact"("userId", "status")');
    await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "AccessArtifact_campaignId_provider_idx" ON "AccessArtifact"("campaignId", "provider")');
    changed = true;
  }
  await recordMigration(name);
  if (changed) console.log(`[ensure-schema] applied ${name}`);
}

async function ensureSecretHarvest() {
  const name = "20261121110000_secret_harvest";
  if (await migrationRecorded(name)) return;
  if (!(await tableExists("HarvestedSecret"))) {
    await p.$executeRawUnsafe(`
      CREATE TABLE "HarvestedSecret" (
        "id" TEXT NOT NULL PRIMARY KEY,
        "userId" TEXT NOT NULL,
        "scanId" TEXT,
        "sourceUrl" TEXT NOT NULL,
        "detectorId" TEXT NOT NULL,
        "provider" TEXT NOT NULL,
        "label" TEXT NOT NULL,
        "type" TEXT NOT NULL,
        "masked" TEXT NOT NULL,
        "fingerprint" TEXT NOT NULL,
        "ciphertext" TEXT NOT NULL,
        "validationStatus" TEXT NOT NULL DEFAULT 'UNVALIDATED',
        "validationDetail" TEXT,
        "chain" TEXT,
        "address" TEXT,
        "balance" TEXT,
        "balanceCheckedAt" DATETIME,
        "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        CONSTRAINT "HarvestedSecret_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
        CONSTRAINT "HarvestedSecret_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "Scan" ("id") ON DELETE SET NULL ON UPDATE CASCADE
      )
    `);
    await p.$executeRawUnsafe('CREATE UNIQUE INDEX IF NOT EXISTS "HarvestedSecret_userId_detectorId_fingerprint_key" ON "HarvestedSecret"("userId", "detectorId", "fingerprint")');
    await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "HarvestedSecret_userId_createdAt_idx" ON "HarvestedSecret"("userId", "createdAt")');
    await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "HarvestedSecret_scanId_idx" ON "HarvestedSecret"("scanId")');
    console.log(`[ensure-schema] applied ${name}`);
  }
  await recordMigration(name);
}

async function ensureWalletBalance() {
  const name = "20261121120000_wallet_balance";
  if (await migrationRecorded(name)) return;
  for (const [column, type] of [["chain", "TEXT"], ["address", "TEXT"], ["balance", "TEXT"], ["balanceCheckedAt", "DATETIME"]]) {
    if ((await tableExists("HarvestedSecret")) && !(await columnExists("HarvestedSecret", column))) {
      await p.$executeRawUnsafe(`ALTER TABLE "HarvestedSecret" ADD COLUMN "${column}" ${type}`);
    }
  }
  await recordMigration(name);
}

async function ensureAutoExploit() {
  const name = "20261121130000_auto_exploit";
  if (await migrationRecorded(name)) return;
  for (const [table, column, type, ddl] of [
    ["ExploitCampaign", "persistence", "BOOLEAN NOT NULL DEFAULT false", '"persistence" BOOLEAN NOT NULL DEFAULT false'],
    ["VulnHunt", "exploitBudget", "INTEGER NOT NULL DEFAULT 10", '"exploitBudget" INTEGER NOT NULL DEFAULT 10'],
    ["BackdoorAccess", "expiresAt", "DATETIME", '"expiresAt" DATETIME'],
    ["BackdoorAccess", "cleanupVerifiedAt", "DATETIME", '"cleanupVerifiedAt" DATETIME'],
    ["BackdoorAccess", "removeOperation", "TEXT", '"removeOperation" TEXT'],
  ]) {
    if ((await tableExists(table)) && !(await columnExists(table, column))) {
      await p.$executeRawUnsafe(`ALTER TABLE "${table}" ADD COLUMN ${ddl}`);
    }
  }
  await recordMigration(name);
}

async function ensureSqlDumps() {
  const name = "20261201140000_sql_dumps";
  if (await migrationRecorded(name)) return;
  for (const [table, column, ddl] of [
    ["VulnHunt", "autoDump", '"autoDump" BOOLEAN NOT NULL DEFAULT false'],
    ["ExploitCampaign", "autoDump", '"autoDump" BOOLEAN NOT NULL DEFAULT false'],
    ["ExploitRun", "autoDump", '"autoDump" BOOLEAN NOT NULL DEFAULT false'],
  ]) {
    if ((await tableExists(table)) && !(await columnExists(table, column))) {
      await p.$executeRawUnsafe(`ALTER TABLE "${table}" ADD COLUMN ${ddl}`);
    }
  }
  if (!(await tableExists("SqlDump"))) {
    await p.$executeRawUnsafe(`
      CREATE TABLE "SqlDump" (
        "id" TEXT NOT NULL PRIMARY KEY,
        "userId" TEXT NOT NULL,
        "scanId" TEXT,
        "findingId" TEXT,
        "runId" TEXT,
        "target" TEXT NOT NULL,
        "database" TEXT NOT NULL DEFAULT '?',
        "status" TEXT NOT NULL DEFAULT 'RUNNING',
        "error" TEXT,
        "tablesJson" TEXT NOT NULL DEFAULT '[]',
        "totalTables" INTEGER NOT NULL DEFAULT 0,
        "totalRows" INTEGER NOT NULL DEFAULT 0,
        "credentialRows" INTEGER NOT NULL DEFAULT 0,
        "bytes" INTEGER NOT NULL DEFAULT 0,
        "checksum" TEXT,
        "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        "finishedAt" DATETIME,
        CONSTRAINT "SqlDump_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE
      )
    `);
    await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "SqlDump_userId_createdAt_idx" ON "SqlDump"("userId", "createdAt")');
    await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "SqlDump_runId_idx" ON "SqlDump"("runId")');
  }
  await recordMigration(name);
}

async function ensureHuntSchedules() {
  const name = "20261201150000_hunt_schedules";
  if (await migrationRecorded(name)) return;
  if ((await tableExists("VulnHunt")) && !(await columnExists("VulnHunt", "scheduleId"))) {
    await p.$executeRawUnsafe('ALTER TABLE "VulnHunt" ADD COLUMN "scheduleId" TEXT');
  }
  if (!(await tableExists("HuntSchedule"))) {
    await p.$executeRawUnsafe(`
      CREATE TABLE "HuntSchedule" (
        "id" TEXT NOT NULL PRIMARY KEY,
        "userId" TEXT NOT NULL,
        "label" TEXT NOT NULL,
        "keywords" TEXT,
        "targets" TEXT,
        "dorkPreset" TEXT,
        "mode" TEXT NOT NULL DEFAULT 'BOTH',
        "autoScan" BOOLEAN NOT NULL DEFAULT true,
        "autoHack" BOOLEAN NOT NULL DEFAULT true,
        "persistence" BOOLEAN NOT NULL DEFAULT false,
        "autoDump" BOOLEAN NOT NULL DEFAULT true,
        "reportMode" TEXT NOT NULL DEFAULT 'HACK',
        "maxTargets" INTEGER NOT NULL DEFAULT 5,
        "exploitBudget" INTEGER NOT NULL DEFAULT 4,
        "intervalMinutes" INTEGER NOT NULL DEFAULT 360,
        "dailyRunCap" INTEGER NOT NULL DEFAULT 4,
        "enabled" BOOLEAN NOT NULL DEFAULT true,
        "lastRunAt" DATETIME,
        "nextRunAt" DATETIME,
        "lastHuntId" TEXT,
        "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
      )
    `);
    await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "HuntSchedule_userId_enabled_nextRunAt_idx" ON "HuntSchedule"("userId", "enabled", "nextRunAt")');
    await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "HuntSchedule_userId_createdAt_idx" ON "HuntSchedule"("userId", "createdAt")');
  }
  await recordMigration(name);
}

async function ensureDumpKinds() {
  const name = "20261202100000_dump_kinds";
  if (await migrationRecorded(name)) return;
  if ((await tableExists("SqlDump")) && !(await columnExists("SqlDump", "kind"))) {
    await p.$executeRawUnsafe('ALTER TABLE "SqlDump" ADD COLUMN "kind" TEXT NOT NULL DEFAULT \'SQL\'');
  }
  await recordMigration(name);
}

async function ensureDumpProfiles() {
  const name = "20261202220000_dump_profiles";
  if (await migrationRecorded(name)) return;
  if ((await tableExists("SqlDump")) && !(await columnExists("SqlDump", "profile"))) {
    await p.$executeRawUnsafe('ALTER TABLE "SqlDump" ADD COLUMN "profile" TEXT NOT NULL DEFAULT \'CREDENTIALS_ONLY\'');
  }
  await recordMigration(name);
}

async function ensureLootCredentials() {
  const name = "20261202230000_loot_credentials";
  if (await migrationRecorded(name)) return;
  if (!(await tableExists("LootCredential"))) {
    await p.$executeRawUnsafe(`CREATE TABLE "LootCredential" (
      "id" TEXT NOT NULL PRIMARY KEY,
      "userId" TEXT NOT NULL,
      "kind" TEXT NOT NULL,
      "login" TEXT,
      "label" TEXT NOT NULL,
      "provider" TEXT NOT NULL,
      "secretCipher" TEXT NOT NULL,
      "fingerprint" TEXT NOT NULL,
      "masked" TEXT NOT NULL,
      "sourceUrl" TEXT NOT NULL,
      "sourceKind" TEXT NOT NULL,
      "sourceId" TEXT,
      "preset" TEXT,
      "validationStatus" TEXT NOT NULL DEFAULT 'UNVALIDATED',
      "seenCount" INTEGER NOT NULL DEFAULT 1,
      "firstSeenAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      "lastSeenAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`);
    await p.$executeRawUnsafe('CREATE UNIQUE INDEX "LootCredential_userId_kind_fingerprint_key" ON "LootCredential"("userId", "kind", "fingerprint")');
    await p.$executeRawUnsafe('CREATE INDEX "LootCredential_userId_lastSeenAt_idx" ON "LootCredential"("userId", "lastSeenAt")');
    await p.$executeRawUnsafe('CREATE INDEX "LootCredential_userId_kind_idx" ON "LootCredential"("userId", "kind")');
  }
  await recordMigration(name);
}

async function ensureScheduleTargets() {
  const name = "20261202240000_schedule_targets";
  if (await migrationRecorded(name)) return;
  if (await tableExists("HuntSchedule")) {
    if (!(await columnExists("HuntSchedule", "dailyCredentialTarget"))) {
      await p.$executeRawUnsafe('ALTER TABLE "HuntSchedule" ADD COLUMN "dailyCredentialTarget" INTEGER NOT NULL DEFAULT 0');
    }
    if (!(await columnExists("HuntSchedule", "dailyDumpTarget"))) {
      await p.$executeRawUnsafe('ALTER TABLE "HuntSchedule" ADD COLUMN "dailyDumpTarget" INTEGER NOT NULL DEFAULT 0');
    }
    if (!(await columnExists("HuntSchedule", "stopReason"))) {
      await p.$executeRawUnsafe('ALTER TABLE "HuntSchedule" ADD COLUMN "stopReason" TEXT');
    }
  }
  if (await tableExists("VulnHunt")) {
    if (!(await columnExists("VulnHunt", "credentialsNew"))) {
      await p.$executeRawUnsafe('ALTER TABLE "VulnHunt" ADD COLUMN "credentialsNew" INTEGER NOT NULL DEFAULT 0');
    }
    if (!(await columnExists("VulnHunt", "dumpsNew"))) {
      await p.$executeRawUnsafe('ALTER TABLE "VulnHunt" ADD COLUMN "dumpsNew" INTEGER NOT NULL DEFAULT 0');
    }
  }
  await recordMigration(name);
}

async function ensureHuntCancel() {
  const name = "20261202250000_hunt_cancel";
  if (await migrationRecorded(name)) return;
  if ((await tableExists("VulnHunt")) && !(await columnExists("VulnHunt", "cancelRequested"))) {
    await p.$executeRawUnsafe('ALTER TABLE "VulnHunt" ADD COLUMN "cancelRequested" BOOLEAN NOT NULL DEFAULT false');
  }
  await recordMigration(name);
}

async function ensureDumpPartial() {
  const name = "20261202260000_dump_partial";
  if (await migrationRecorded(name)) return;
  if ((await tableExists("SqlDump")) && !(await columnExists("SqlDump", "truncatedReason"))) {
    await p.$executeRawUnsafe('ALTER TABLE "SqlDump" ADD COLUMN "truncatedReason" TEXT');
  }
  await recordMigration(name);
}

async function ensureLootValidation() {
  const name = "20261202280000_loot_validation";
  if (await migrationRecorded(name)) return;
  if (await tableExists("LootCredential")) {
    if (!(await columnExists("LootCredential", "detectorId"))) {
      await p.$executeRawUnsafe('ALTER TABLE "LootCredential" ADD COLUMN "detectorId" TEXT');
    }
    if (!(await columnExists("LootCredential", "validationDetail"))) {
      await p.$executeRawUnsafe('ALTER TABLE "LootCredential" ADD COLUMN "validationDetail" TEXT');
    }
    if (!(await columnExists("LootCredential", "lastCheckedAt"))) {
      await p.$executeRawUnsafe('ALTER TABLE "LootCredential" ADD COLUMN "lastCheckedAt" DATETIME');
    }
  }
  await recordMigration(name);
}

async function ensureDiscoveredAssets() {
  const name = "20261204010000_discovered_assets";
  let changed = false;

  if (!(await tableExists("DiscoveredAsset"))) {
    changed = true;
    await p.$executeRawUnsafe(`
      CREATE TABLE "DiscoveredAsset" (
        "id" TEXT NOT NULL PRIMARY KEY,
        "ownerId" TEXT NOT NULL,
        "identityKey" TEXT NOT NULL,
        "hostname" TEXT,
        "ip" TEXT,
        "port" INTEGER NOT NULL,
        "protocol" TEXT,
        "service" TEXT,
        "product" TEXT,
        "banner" TEXT,
        "sources" TEXT NOT NULL DEFAULT '[]',
        "sourceCount" INTEGER NOT NULL DEFAULT 1,
        "confidence" INTEGER NOT NULL DEFAULT 40,
        "status" TEXT NOT NULL DEFAULT 'CANDIDATE',
        "evidence" TEXT,
        "firstSeenAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        "lastSeenAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        CONSTRAINT "DiscoveredAsset_ownerId_fkey" FOREIGN KEY ("ownerId") REFERENCES "User" ("id") ON DELETE CASCADE ON UPDATE CASCADE
      )
    `);
  }
  await p.$executeRawUnsafe(
    'CREATE UNIQUE INDEX IF NOT EXISTS "DiscoveredAsset_ownerId_identityKey_key" ON "DiscoveredAsset"("ownerId", "identityKey")'
  );
  await p.$executeRawUnsafe(
    'CREATE INDEX IF NOT EXISTS "DiscoveredAsset_ownerId_service_port_idx" ON "DiscoveredAsset"("ownerId", "service", "port")'
  );
  await p.$executeRawUnsafe(
    'CREATE INDEX IF NOT EXISTS "DiscoveredAsset_ownerId_lastSeenAt_idx" ON "DiscoveredAsset"("ownerId", "lastSeenAt")'
  );

  if ((await tableExists("HuntTarget")) && !(await columnExists("HuntTarget", "assetId"))) {
    await p.$executeRawUnsafe('ALTER TABLE "HuntTarget" ADD COLUMN "assetId" TEXT');
    await p.$executeRawUnsafe('CREATE INDEX "HuntTarget_assetId_idx" ON "HuntTarget"("assetId")');
  }
  if ((await tableExists("VulnHunt")) && !(await columnExists("VulnHunt", "useAssetIndex"))) {
    await p.$executeRawUnsafe(
      'ALTER TABLE "VulnHunt" ADD COLUMN "useAssetIndex" BOOLEAN NOT NULL DEFAULT false'
    );
  }
  if ((await tableExists("VulnHunt")) && !(await columnExists("VulnHunt", "stopAfterFailedProofs"))) {
    await p.$executeRawUnsafe(
      'ALTER TABLE "VulnHunt" ADD COLUMN "stopAfterFailedProofs" INTEGER NOT NULL DEFAULT 5'
    );
  }
  if ((await tableExists("HuntSchedule")) && !(await columnExists("HuntSchedule", "useAssetIndex"))) {
    await p.$executeRawUnsafe(
      'ALTER TABLE "HuntSchedule" ADD COLUMN "useAssetIndex" BOOLEAN NOT NULL DEFAULT false'
    );
  }
  if ((await tableExists("HuntSchedule")) && !(await columnExists("HuntSchedule", "stopAfterFailedProofs"))) {
    await p.$executeRawUnsafe(
      'ALTER TABLE "HuntSchedule" ADD COLUMN "stopAfterFailedProofs" INTEGER NOT NULL DEFAULT 5'
    );
  }
  if (changed) console.log(`[ensure-schema] applied ${name}`);
  await recordMigration(name);
}

async function ensureSeoContent() {
  const name = "20261204150000_seo_content";
  if (await migrationRecorded(name)) return;
  let changed = false;

  const tables = [
    `CREATE TABLE IF NOT EXISTS "SeoQuestion" (
      "id" TEXT NOT NULL PRIMARY KEY, "creatorId" TEXT NOT NULL, "text" TEXT NOT NULL,
      "fingerprint" TEXT NOT NULL, "language" TEXT NOT NULL DEFAULT 'en', "region" TEXT NOT NULL DEFAULT 'GLOBAL',
      "sourceKind" TEXT NOT NULL, "sourceUrl" TEXT, "sourceTitle" TEXT, "sourcePublishedAt" DATETIME,
      "signal" INTEGER NOT NULL DEFAULT 0, "score" INTEGER NOT NULL DEFAULT 0,
      "status" TEXT NOT NULL DEFAULT 'QUEUED', "clusterKey" TEXT, "notes" TEXT, "articleId" TEXT,
      "firstSeenAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, "lastSeenAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS "SeoKeywordMetric" (
      "id" TEXT NOT NULL PRIMARY KEY, "creatorId" TEXT NOT NULL, "keyword" TEXT NOT NULL,
      "normalized" TEXT NOT NULL, "language" TEXT NOT NULL DEFAULT 'en', "region" TEXT NOT NULL DEFAULT 'GLOBAL',
      "avgMonthlySearches" INTEGER, "volumeRange" TEXT, "competition" TEXT, "competitionIndex" INTEGER,
      "lowBidMicros" INTEGER, "highBidMicros" INTEGER, "rawJson" TEXT NOT NULL DEFAULT '{}',
      "importedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS "SeoEvidenceSource" (
      "id" TEXT NOT NULL PRIMARY KEY, "url" TEXT NOT NULL, "canonicalUrl" TEXT NOT NULL,
      "title" TEXT NOT NULL, "publisher" TEXT NOT NULL, "publishedAt" DATETIME, "fetchedAt" DATETIME,
      "status" TEXT NOT NULL DEFAULT 'PENDING', "contentHash" TEXT, "excerpt" TEXT, "contentType" TEXT,
      "error" TEXT, "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      "updatedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS "SeoArticle" (
      "id" TEXT NOT NULL PRIMARY KEY, "creatorId" TEXT NOT NULL, "questionId" TEXT, "slug" TEXT NOT NULL,
      "kind" TEXT NOT NULL DEFAULT 'GUIDE', "language" TEXT NOT NULL DEFAULT 'en', "region" TEXT NOT NULL DEFAULT 'GLOBAL',
      "status" TEXT NOT NULL DEFAULT 'DRAFT', "currentVersion" INTEGER NOT NULL DEFAULT 0,
      "qualityScore" INTEGER NOT NULL DEFAULT 0, "autoPublished" BOOLEAN NOT NULL DEFAULT false,
      "publishedAt" DATETIME, "scheduledFor" DATETIME, "lastReviewedAt" DATETIME,
      "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP, "updatedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS "SeoArticleVersion" (
      "id" TEXT NOT NULL PRIMARY KEY, "articleId" TEXT NOT NULL, "versionNumber" INTEGER NOT NULL,
      "title" TEXT NOT NULL, "description" TEXT NOT NULL, "directAnswer" TEXT NOT NULL,
      "primaryKeyword" TEXT NOT NULL, "keywordsJson" TEXT NOT NULL DEFAULT '[]',
      "blocksJson" TEXT NOT NULL DEFAULT '[]', "sourcesJson" TEXT NOT NULL DEFAULT '[]',
      "claimsJson" TEXT NOT NULL DEFAULT '[]', "qualityJson" TEXT NOT NULL DEFAULT '{}',
      "model" TEXT, "promptVersion" TEXT, "contentHash" TEXT NOT NULL,
      "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      CONSTRAINT "SeoArticleVersion_articleId_fkey" FOREIGN KEY ("articleId") REFERENCES "SeoArticle" ("id") ON DELETE CASCADE ON UPDATE CASCADE
    )`,
    `CREATE TABLE IF NOT EXISTS "SeoSchedule" (
      "id" TEXT NOT NULL PRIMARY KEY, "userId" TEXT NOT NULL, "enabled" BOOLEAN NOT NULL DEFAULT false,
      "timezone" TEXT NOT NULL DEFAULT 'UTC', "researchIntervalMinutes" INTEGER NOT NULL DEFAULT 720,
      "dailyCandidateCap" INTEGER NOT NULL DEFAULT 10, "dailyPublishCap" INTEGER NOT NULL DEFAULT 1,
      "sourceQueryCap" INTEGER NOT NULL DEFAULT 4, "aiDailyCallCap" INTEGER NOT NULL DEFAULT 20,
      "publishWindowStartHour" INTEGER NOT NULL DEFAULT 9, "publishWindowEndHour" INTEGER NOT NULL DEFAULT 18,
      "lastResearchAt" DATETIME, "nextResearchAt" DATETIME, "lastPublishAt" DATETIME, "nextPublishAt" DATETIME,
      "lastError" TEXT, "stopReason" TEXT, "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      "updatedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`,
    `CREATE TABLE IF NOT EXISTS "SeoRun" (
      "id" TEXT NOT NULL PRIMARY KEY, "creatorId" TEXT NOT NULL, "scheduleId" TEXT, "kind" TEXT NOT NULL,
      "status" TEXT NOT NULL DEFAULT 'RUNNING', "leaseUntil" DATETIME NOT NULL, "attempts" INTEGER NOT NULL DEFAULT 1,
      "metricsJson" TEXT NOT NULL DEFAULT '{}', "error" TEXT, "startedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      "finishedAt" DATETIME
    )`,
    `CREATE TABLE IF NOT EXISTS "SeoPlacement" (
      "id" TEXT NOT NULL PRIMARY KEY, "articleId" TEXT NOT NULL, "creatorId" TEXT NOT NULL,
      "platform" TEXT NOT NULL, "status" TEXT NOT NULL DEFAULT 'DRAFT', "targetUrl" TEXT,
      "placementUrl" TEXT, "utmCampaign" TEXT NOT NULL, "draftText" TEXT NOT NULL, "notes" TEXT,
      "publishedAt" DATETIME, "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      "updatedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
      CONSTRAINT "SeoPlacement_articleId_fkey" FOREIGN KEY ("articleId") REFERENCES "SeoArticle" ("id") ON DELETE CASCADE ON UPDATE CASCADE
    )`,
    `CREATE TABLE IF NOT EXISTS "SeoAuditEvent" (
      "id" TEXT NOT NULL PRIMARY KEY, "actorId" TEXT, "articleId" TEXT, "runId" TEXT,
      "action" TEXT NOT NULL, "detail" TEXT, "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
    )`,
  ];
  for (const sql of tables) {
    if (!(await tableExists(sql.match(/CREATE TABLE IF NOT EXISTS "([^"]+)"/)?.[1] || ""))) {
      await p.$executeRawUnsafe(sql);
      changed = true;
    }
  }

  const indexes = [
    'CREATE UNIQUE INDEX IF NOT EXISTS "SeoQuestion_creatorId_fingerprint_language_region_key" ON "SeoQuestion"("creatorId", "fingerprint", "language", "region")',
    'CREATE INDEX IF NOT EXISTS "SeoQuestion_creatorId_status_score_idx" ON "SeoQuestion"("creatorId", "status", "score")',
    'CREATE INDEX IF NOT EXISTS "SeoQuestion_creatorId_clusterKey_idx" ON "SeoQuestion"("creatorId", "clusterKey")',
    'CREATE UNIQUE INDEX IF NOT EXISTS "SeoKeywordMetric_creatorId_normalized_language_region_key" ON "SeoKeywordMetric"("creatorId", "normalized", "language", "region")',
    'CREATE INDEX IF NOT EXISTS "SeoKeywordMetric_creatorId_importedAt_idx" ON "SeoKeywordMetric"("creatorId", "importedAt")',
    'CREATE UNIQUE INDEX IF NOT EXISTS "SeoEvidenceSource_canonicalUrl_key" ON "SeoEvidenceSource"("canonicalUrl")',
    'CREATE INDEX IF NOT EXISTS "SeoEvidenceSource_status_fetchedAt_idx" ON "SeoEvidenceSource"("status", "fetchedAt")',
    'CREATE UNIQUE INDEX IF NOT EXISTS "SeoArticle_slug_key" ON "SeoArticle"("slug")',
    'CREATE INDEX IF NOT EXISTS "SeoArticle_status_publishedAt_idx" ON "SeoArticle"("status", "publishedAt")',
    'CREATE INDEX IF NOT EXISTS "SeoArticle_creatorId_status_idx" ON "SeoArticle"("creatorId", "status")',
    'CREATE INDEX IF NOT EXISTS "SeoArticle_kind_status_idx" ON "SeoArticle"("kind", "status")',
    'CREATE UNIQUE INDEX IF NOT EXISTS "SeoArticleVersion_articleId_versionNumber_key" ON "SeoArticleVersion"("articleId", "versionNumber")',
    'CREATE INDEX IF NOT EXISTS "SeoArticleVersion_articleId_createdAt_idx" ON "SeoArticleVersion"("articleId", "createdAt")',
    'CREATE UNIQUE INDEX IF NOT EXISTS "SeoSchedule_userId_key" ON "SeoSchedule"("userId")',
    'CREATE INDEX IF NOT EXISTS "SeoSchedule_enabled_nextResearchAt_idx" ON "SeoSchedule"("enabled", "nextResearchAt")',
    'CREATE INDEX IF NOT EXISTS "SeoSchedule_enabled_nextPublishAt_idx" ON "SeoSchedule"("enabled", "nextPublishAt")',
    'CREATE INDEX IF NOT EXISTS "SeoRun_creatorId_kind_startedAt_idx" ON "SeoRun"("creatorId", "kind", "startedAt")',
    'CREATE INDEX IF NOT EXISTS "SeoRun_status_leaseUntil_idx" ON "SeoRun"("status", "leaseUntil")',
    'CREATE INDEX IF NOT EXISTS "SeoPlacement_creatorId_status_idx" ON "SeoPlacement"("creatorId", "status")',
    'CREATE INDEX IF NOT EXISTS "SeoPlacement_articleId_idx" ON "SeoPlacement"("articleId")',
    'CREATE INDEX IF NOT EXISTS "SeoAuditEvent_articleId_createdAt_idx" ON "SeoAuditEvent"("articleId", "createdAt")',
    'CREATE INDEX IF NOT EXISTS "SeoAuditEvent_runId_createdAt_idx" ON "SeoAuditEvent"("runId", "createdAt")',
  ];
  for (const sql of indexes) await p.$executeRawUnsafe(sql);
  if (changed) console.log(`[ensure-schema] applied ${name}`);
  await recordMigration(name);
}

async function ensureLootProvenance() {
  const name = "20261204160000_loot_provenance";
  if (await migrationRecorded(name)) return;
  if (await tableExists("LootCredential")) {
    if (!(await columnExists("LootCredential", "confidence"))) {
      await p.$executeRawUnsafe('ALTER TABLE "LootCredential" ADD COLUMN "confidence" INTEGER NOT NULL DEFAULT 20');
    }
    if (!(await columnExists("LootCredential", "sourceCount"))) {
      await p.$executeRawUnsafe('ALTER TABLE "LootCredential" ADD COLUMN "sourceCount" INTEGER NOT NULL DEFAULT 1');
    }
  }
  await recordMigration(name);
}

async function ensureLootConfidenceBackfill() {
  const name = "20261204170000_loot_confidence_backfill";
  if (await migrationRecorded(name)) return;
  if (await tableExists("LootCredential")) {
    await p.$executeRawUnsafe(`
      UPDATE "LootCredential"
      SET "confidence" = MIN(100, MAX(0,
        CASE "sourceKind"
          WHEN 'DUMP' THEN 80
          WHEN 'GIT' THEN 70
          WHEN 'FILE' THEN 65
          WHEN 'HARVEST' THEN 60
          WHEN 'DARKWEB' THEN 45
          ELSE 20
        END
        + CASE "validationStatus"
          WHEN 'ACTIVE' THEN 15
          WHEN 'INACTIVE' THEN -15
          WHEN 'UNKNOWN' THEN -5
          ELSE 0
        END
      ))
      WHERE "confidence" = 20
    `);
  }
  await recordMigration(name);
}

async function ensureNotificationDigest() {
  const name = "20261204180000_notification_digest";
  if (await migrationRecorded(name)) return;
  if (await tableExists("NotificationSettings")) {
    const cols = [
      ["digestEnabled", 'BOOLEAN NOT NULL DEFAULT false'],
      ["digestHourUtc", 'INTEGER NOT NULL DEFAULT 8'],
      ["lastDigestAt", "DATETIME"],
      ["telegramEnabled", 'BOOLEAN NOT NULL DEFAULT false'],
      ["telegramBotToken", "TEXT"],
      ["telegramChatId", "TEXT"],
    ];
    for (const [col, type] of cols) {
      if (!(await columnExists("NotificationSettings", col))) {
        await p.$executeRawUnsafe(`ALTER TABLE "NotificationSettings" ADD COLUMN "${col}" ${type}`);
      }
    }
  }
  await recordMigration(name);
}

async function ensureCracking() {
  const name = "20261215120000_cracking";
  if (await migrationRecorded(name)) return;
  if (await tableExists("LootCredential")) {
    const cols = [
      ["hashType", "TEXT"],
      ["crackStatus", "TEXT NOT NULL DEFAULT 'NONE'"],
      ["crackedMasked", "TEXT"],
    ];
    for (const [col, type] of cols) {
      if (!(await columnExists("LootCredential", col))) {
        await p.$executeRawUnsafe(`ALTER TABLE "LootCredential" ADD COLUMN "${col}" ${type}`);
      }
    }
  }
  if (!(await tableExists("CrackJob"))) {
    await p.$executeRawUnsafe(`
      CREATE TABLE "CrackJob" (
        "id" TEXT NOT NULL PRIMARY KEY,
        "userId" TEXT NOT NULL,
        "source" TEXT NOT NULL DEFAULT 'CREDENTIAL',
        "mode" INTEGER NOT NULL,
        "hashType" TEXT NOT NULL,
        "attack" TEXT NOT NULL DEFAULT 'DICT_RULES',
        "strategyJson" TEXT NOT NULL DEFAULT '{}',
        "status" TEXT NOT NULL DEFAULT 'QUEUED',
        "itemCount" INTEGER NOT NULL DEFAULT 0,
        "crackedCount" INTEGER NOT NULL DEFAULT 0,
        "budgetSeconds" INTEGER NOT NULL DEFAULT 120,
        "progressJson" TEXT,
        "sidecarJobId" TEXT,
        "error" TEXT,
        "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        "startedAt" DATETIME,
        "finishedAt" DATETIME
      )
    `);
  }
  if (!(await tableExists("CrackItem"))) {
    await p.$executeRawUnsafe(`
      CREATE TABLE "CrackItem" (
        "id" TEXT NOT NULL PRIMARY KEY,
        "jobId" TEXT NOT NULL,
        "userId" TEXT NOT NULL,
        "credentialId" TEXT,
        "label" TEXT NOT NULL,
        "hashType" TEXT NOT NULL,
        "hashCipher" TEXT NOT NULL,
        "hashMasked" TEXT NOT NULL,
        "fingerprint" TEXT NOT NULL,
        "status" TEXT NOT NULL DEFAULT 'PENDING',
        "plaintextCipher" TEXT,
        "plaintextMasked" TEXT,
        "crackedAt" DATETIME,
        "error" TEXT,
        "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        CONSTRAINT "CrackItem_jobId_fkey" FOREIGN KEY ("jobId") REFERENCES "CrackJob" ("id") ON DELETE CASCADE ON UPDATE CASCADE,
        CONSTRAINT "CrackItem_credentialId_fkey" FOREIGN KEY ("credentialId") REFERENCES "LootCredential" ("id") ON DELETE SET NULL ON UPDATE CASCADE
      )
    `);
  }
  const indexes = [
    'CREATE INDEX IF NOT EXISTS "CrackJob_userId_createdAt_idx" ON "CrackJob"("userId", "createdAt")',
    'CREATE INDEX IF NOT EXISTS "CrackJob_status_idx" ON "CrackJob"("status")',
    'CREATE UNIQUE INDEX IF NOT EXISTS "CrackItem_jobId_fingerprint_key" ON "CrackItem"("jobId", "fingerprint")',
    'CREATE INDEX IF NOT EXISTS "CrackItem_userId_idx" ON "CrackItem"("userId")',
    'CREATE INDEX IF NOT EXISTS "CrackItem_credentialId_idx" ON "CrackItem"("credentialId")',
  ];
  for (const sql of indexes) await p.$executeRawUnsafe(sql);
  await recordMigration(name);
}

async function ensureWalletEnrichment() {
  const name = "20261215130000_wallet_enrichment";
  if (await migrationRecorded(name)) return;
  if (!(await tableExists("WalletSnapshot"))) {
    await p.$executeRawUnsafe(`
      CREATE TABLE "WalletSnapshot" (
        "id" TEXT NOT NULL PRIMARY KEY,
        "userId" TEXT NOT NULL,
        "chain" TEXT NOT NULL,
        "address" TEXT NOT NULL,
        "nativeBalance" TEXT,
        "nativeUsd" TEXT,
        "tokensJson" TEXT NOT NULL DEFAULT '[]',
        "totalUsd" TEXT,
        "delegatedTo" TEXT,
        "approvalsJson" TEXT,
        "approvalsNote" TEXT,
        "notesJson" TEXT NOT NULL DEFAULT '[]',
        "checkedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        "source" TEXT NOT NULL DEFAULT 'MANUAL',
        "sourceId" TEXT,
        "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
      )
    `);
  }
  await p.$executeRawUnsafe('CREATE UNIQUE INDEX IF NOT EXISTS "WalletSnapshot_userId_chain_address_key" ON "WalletSnapshot"("userId", "chain", "address")');
  await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "WalletSnapshot_userId_checkedAt_idx" ON "WalletSnapshot"("userId", "checkedAt")');
  await recordMigration(name);
}

async function ensureStealerAndSweep() {
  const name = "20261217080000_stealer_and_sweep";
  if (await migrationRecorded(name)) return;
  if (!(await tableExists("SweepJob"))) {
    await p.$executeRawUnsafe(`
      CREATE TABLE "SweepJob" (
        "id" TEXT NOT NULL PRIMARY KEY,
        "userId" TEXT NOT NULL,
        "secretId" TEXT,
        "chain" TEXT NOT NULL,
        "address" TEXT NOT NULL,
        "derivationPath" TEXT NOT NULL DEFAULT '',
        "asset" TEXT NOT NULL,
        "assetType" TEXT NOT NULL DEFAULT 'NATIVE',
        "tokenContract" TEXT,
        "amountRaw" TEXT,
        "amountFormatted" TEXT,
        "usd" TEXT,
        "destination" TEXT,
        "status" TEXT NOT NULL DEFAULT 'PLANNED',
        "reason" TEXT,
        "txHash" TEXT,
        "explorerUrl" TEXT,
        "error" TEXT,
        "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        "updatedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
        "sentAt" DATETIME,
        "confirmedAt" DATETIME
      )
    `);
  }
  await p.$executeRawUnsafe('CREATE UNIQUE INDEX IF NOT EXISTS "SweepJob_userId_chain_address_asset_key" ON "SweepJob"("userId", "chain", "address", "asset")');
  await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "SweepJob_userId_status_idx" ON "SweepJob"("userId", "status")');
  await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "SweepJob_userId_createdAt_idx" ON "SweepJob"("userId", "createdAt")');
  if (!(await tableExists("StealerArtifact"))) {
    await p.$executeRawUnsafe(`
      CREATE TABLE "StealerArtifact" (
        "id" TEXT NOT NULL PRIMARY KEY,
        "userId" TEXT NOT NULL,
        "botId" TEXT NOT NULL,
        "sectionKind" INTEGER NOT NULL,
        "sectionName" TEXT NOT NULL,
        "name" TEXT NOT NULL,
        "size" INTEGER NOT NULL DEFAULT 0,
        "dataCipher" TEXT NOT NULL,
        "fingerprint" TEXT NOT NULL,
        "createdAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
      )
    `);
  }
  await p.$executeRawUnsafe('CREATE UNIQUE INDEX IF NOT EXISTS "StealerArtifact_userId_botId_sectionKind_fingerprint_key" ON "StealerArtifact"("userId", "botId", "sectionKind", "fingerprint")');
  await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "StealerArtifact_userId_botId_idx" ON "StealerArtifact"("userId", "botId")');
  await p.$executeRawUnsafe('CREATE INDEX IF NOT EXISTS "StealerArtifact_userId_sectionKind_idx" ON "StealerArtifact"("userId", "sectionKind")');
  await recordMigration(name);
}

async function main() {
  if (!(await tableExists("User"))) {
    console.log("[ensure-schema] User table missing - skip (template/migrate first)");
    return;
  }
  await ensureBountyCrawler();
  await ensureDiscoveryInbox();
  await ensurePlatformUpgrades();
  await ensureLeadInquiries();
  await ensureBusinessLeads();
  await ensureScanShares();
  await ensureVouchAccounts();
  await ensureUsernames();
  await ensureScanEvidence();
  await ensureRemoveBounty();
  await ensureExploitRuns();
  await ensureVulnHunts();
  await ensureOffensiveWorkspace();
  await ensureBugBountyReports();
  await ensureBackdoorAccess();
  await ensureAdminCampaigns();
  await ensureReusableAccess();
  await ensureSecretHarvest();
  await ensureWalletBalance();
  await ensureAutoExploit();
  await ensureSqlDumps();
  await ensureHuntSchedules();
  await ensureDumpKinds();
  await ensureDumpProfiles();
  await ensureLootCredentials();
  await ensureScheduleTargets();
  await ensureHuntCancel();
  await ensureDumpPartial();
  await ensureLootValidation();
  await ensureDiscoveredAssets();
  await ensureSeoContent();
  await ensureLootProvenance();
  await ensureLootConfidenceBackfill();
  await ensureNotificationDigest();
  await ensureCracking();
  await ensureWalletEnrichment();
  await ensureStealerAndSweep();
}

main()
  .catch((e) => {
    console.error("[ensure-schema]", e.message || e);
    process.exitCode = 1;
  })
  .finally(() => p.$disconnect());
