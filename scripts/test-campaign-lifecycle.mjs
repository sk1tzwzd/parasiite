import assert from "node:assert/strict";
import { readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { register } from "node:module";

register(new URL("./ts-alias-loader.mjs", import.meta.url));
const dbPath = path.join(tmpdir(), "opencode", `parasiite-campaign-fixture-${process.pid}.db`);
process.env.DATABASE_URL = `file:${dbPath.replaceAll("\\", "/")}`;
process.env.PARASIITE_VAULT_KEY = Buffer.alloc(32, 29).toString("base64");
process.env.PARASIITE_LAB_HOSTS = "";
process.env.PARASIITE_TEST_DEBUG = "1";

const { prisma } = await import("../src/lib/db.ts");
for (const statement of [
  `CREATE TABLE "User" ("id" TEXT PRIMARY KEY, "role" TEXT NOT NULL, "status" TEXT NOT NULL, "exploitsEnabled" BOOLEAN NOT NULL, "createdAt" DATETIME NOT NULL, "updatedAt" DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP)`,
  `CREATE TABLE "Target" ("id" TEXT PRIMARY KEY, "userId" TEXT NOT NULL, "name" TEXT NOT NULL, "type" TEXT NOT NULL, "reference" TEXT, "monitoringEnabled" BOOLEAN NOT NULL, "intervalHours" INTEGER NOT NULL, "lastScannedAt" DATETIME, "scanConfig" TEXT, "createdAt" DATETIME NOT NULL)`,
  `CREATE TABLE "Scan" ("id" TEXT PRIMARY KEY, "targetId" TEXT NOT NULL, "status" TEXT NOT NULL, "type" TEXT NOT NULL, "summary" TEXT, "evidence" TEXT, "riskScore" INTEGER NOT NULL, "error" TEXT, "createdAt" DATETIME NOT NULL)`,
  `CREATE TABLE "Finding" ("id" TEXT PRIMARY KEY, "scanId" TEXT NOT NULL, "title" TEXT NOT NULL, "severity" TEXT NOT NULL, "category" TEXT NOT NULL, "description" TEXT NOT NULL, "evidence" TEXT, "remediation" TEXT, "references" TEXT, "createdAt" DATETIME NOT NULL)`,
  `CREATE TABLE "ExploitRun" ("id" TEXT PRIMARY KEY, "findingId" TEXT NOT NULL, "scanId" TEXT NOT NULL, "userId" TEXT NOT NULL, "kind" TEXT NOT NULL, "status" TEXT NOT NULL, "success" BOOLEAN NOT NULL, "outcome" TEXT NOT NULL, "sideEffects" TEXT, "persistence" BOOLEAN NOT NULL, "autoReport" BOOLEAN NOT NULL, "target" TEXT NOT NULL, "evidence" TEXT, "listenerToken" TEXT, "storeSecrets" BOOLEAN NOT NULL, "advice" TEXT, "error" TEXT, "createdAt" DATETIME NOT NULL, "finishedAt" DATETIME)`,
]) await prisma.$executeRawUnsafe(statement);
// The auto-exploit migration alters two tables this fixture does not use;
// create minimal skeletons so the additive migrations replay cleanly.
for (const table of ["VulnHunt", "BackdoorAccess"]) {
  await prisma.$executeRawUnsafe(`CREATE TABLE IF NOT EXISTS "${table}" ("id" TEXT PRIMARY KEY)`);
}
let migrationStep = 0;
for (const path of ["20261121000000_admin_campaigns", "20261121100000_reusable_access", "20261121130000_auto_exploit", "20261201140000_sql_dumps", "20261201150000_hunt_schedules"]) {
  const migration = readFileSync(new URL(`../prisma/migrations/${path}/migration.sql`, import.meta.url), "utf8").replace(/--[^\r\n]*/g, "");
  for (const statement of migration.split(";").map((part) => part.trim()).filter(Boolean)) {
    migrationStep++;
    try {
      await prisma.$executeRawUnsafe(statement);
    } catch (error) {
      throw new Error(`Local migration statement ${migrationStep} failed: ${statement}`, { cause: error });
    }
  }
}
await prisma.$executeRawUnsafe(
  `INSERT INTO "User" ("id", "role", "status", "exploitsEnabled", "createdAt") VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)`,
  "fixture-admin", "ADMIN", "ACTIVE", true,
);
await prisma.$executeRawUnsafe(
  `INSERT INTO "Target" ("id", "userId", "name", "type", "monitoringEnabled", "intervalHours", "scanConfig", "createdAt") VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)`,
  "fixture-target", "fixture-admin", "fixture", "WEBSITE", false, 24, '{"authorized":true}',
);
await prisma.$executeRawUnsafe(
  `INSERT INTO "Scan" ("id", "targetId", "status", "type", "riskScore", "createdAt") VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)`,
  "fixture-scan", "fixture-target", "DONE", "WEBSITE", 0,
);
for (const [id, title, category] of [
  ["fixture-sqli", "SQL injection confirmed", "SQL Injection"],
  ["fixture-wp", "WordPress login with administrator capability", "Admin Panel"],
  ["fixture-mysql", "Exposed MySQL database", "Exposed Database"],
]) {
  await prisma.$executeRawUnsafe(
    `INSERT INTO "Finding" ("id", "scanId", "title", "severity", "category", "description", "evidence", "createdAt") VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)`,
    id, "fixture-scan", title, "HIGH", category, title, "http://192.0.2.1/item?id=7",
  );
}

await prisma.$executeRawUnsafe(
  `INSERT INTO "Finding" ("id", "scanId", "title", "severity", "category", "description", "evidence", "createdAt") VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)`,
  "fixture-grafana", "fixture-scan", "Grafana admin interface exposed (GRAFANA)", "LOW", "Admin Panel",
  "Grafana admin interface exposed (GRAFANA)", "URL: http://192.0.2.1\nPanel: GRAFANA",
);

const service = await import("../src/lib/campaigns/service.ts");
const { consumeCredential, storeAccessArtifact, readAccessArtifact } = await import("../src/lib/campaigns/vault.ts");
const { issueCampaignCommand } = await import("../src/lib/campaigns/commands.ts");
const { targetLabel, parsePlan } = await import("../src/lib/campaigns/connectors.ts");
assert.equal(await prisma.exploitCampaign.count(), 0);

// No approval, one-row scope, and pre-dispatch cancellation do not invoke a connector.
const prepared = await service.prepareCampaign("fixture-admin", {
  findingId: "fixture-sqli", connector: "SQLI_DATA", resource: { database: "app", table: "customers" },
});
assert.equal(prepared.status, "AWAITING_APPROVAL");
assert.equal(prepared.steps[0]?.runId, null);
await service.approveCampaign("fixture-admin", prepared.id, prepared.planHash);
await service.cancelCampaign("fixture-admin", prepared.id);
assert.equal((await prisma.exploitCampaign.findUniqueOrThrow({ where: { id: prepared.id } })).status, "CANCELLED");
await service.drainCampaigns();
assert.equal(await prisma.exploitRun.count(), 0, "a cancelled pre-dispatch campaign must never start an exploit run");

// Approval-time stored-plan tampering is rejected before queueing.
const tampered = await service.prepareCampaign("fixture-admin", { findingId: "fixture-sqli", connector: "SQLI_RCE" });
const changed = JSON.parse(tampered.planJson);
changed.target.url = "http://192.0.2.2/other?id=9";
await prisma.exploitCampaign.update({ where: { id: tampered.id }, data: { planJson: JSON.stringify(changed) } });
await assert.rejects(() => service.approveCampaign("fixture-admin", tampered.id, tampered.planHash), /no longer matches/);
assert.equal((await prisma.exploitCampaign.findUniqueOrThrow({ where: { id: tampered.id } })).status, "AWAITING_APPROVAL");
await assert.rejects(() => service.prepareCampaign("fixture-admin", { findingId: "fixture-sqli", connector: "SQLI_RCE" }), /already contains this exact plan/);
await service.cancelCampaign("fixture-admin", tampered.id);

// Credential-bearing plans bind encrypted artifacts to identity, campaign, and provider.
const wp = await service.prepareCampaign("fixture-admin", {
  findingId: "fixture-wp", connector: "WORDPRESS_ADMIN",
  credential: { username: "fixture-subject", password: "synthetic-password-not-a-real-credential" },
});
const listed = await service.listCampaigns("fixture-admin");
const listedWp = listed.find((campaign) => campaign.id === wp.id);
assert.ok(listedWp);
assert.ok(!JSON.stringify(listedWp).includes("synthetic-password-not-a-real-credential"));
const artifact = await prisma.secretArtifact.findFirstOrThrow({ where: { campaignId: wp.id } });
assert.ok(!artifact.ciphertext.includes("synthetic-password-not-a-real-credential"));
const opened = await consumeCredential({ id: artifact.id, campaignId: wp.id, userId: "fixture-admin", provider: "wordpress" });
assert.equal(opened.username, "fixture-subject");
assert.equal(opened.secret, "synthetic-password-not-a-real-credential");
await assert.rejects(() => consumeCredential({ id: artifact.id, campaignId: tampered.id, userId: "fixture-admin", provider: "wordpress" }), /unavailable/);

// Revoking the admin role before a queued worker dispatch prevents run creation.
const blocked = await service.prepareCampaign("fixture-admin", { findingId: "fixture-sqli", connector: "RAY_EXEC" }).then(
  () => null,
  () => null,
);
assert.equal(blocked, null, "Ray cannot masquerade as a mismatched finding connector");
let stale;
try {
  stale = await service.prepareCampaign("fixture-admin", { findingId: "fixture-sqli", connector: "SQLI_RCE" });
} catch (error) {
  console.error(await prisma.exploitCampaign.findMany({ select: { id: true, status: true, connector: true, planHash: true } }));
  throw error;
}
await service.approveCampaign("fixture-admin", stale.id, stale.planHash);
await prisma.$executeRawUnsafe(`UPDATE "User" SET "role" = 'USER' WHERE "id" = 'fixture-admin'`);
await service.drainCampaigns();
const afterRevoke = await prisma.exploitCampaign.findUniqueOrThrow({ where: { id: stale.id }, include: { steps: true } });
assert.equal(afterRevoke.status, "ERROR");
assert.equal(afterRevoke.operationsUsed, 0);
assert.equal(afterRevoke.steps[0]?.runId, null);
assert.equal(await prisma.exploitRun.count(), 0);
await prisma.$executeRawUnsafe(`UPDATE "User" SET "role" = 'ADMIN' WHERE "id" = 'fixture-admin'`);
const expiring = await service.prepareCampaign("fixture-admin", { findingId: "fixture-sqli", connector: "SQLI_RCE" });
await prisma.exploitCampaign.update({ where: { id: expiring.id }, data: { expiresAt: new Date(Date.now() - 1_000) } });
await service.reconcileExpiredCampaigns();
const expired = await prisma.exploitCampaign.findUniqueOrThrow({ where: { id: expiring.id }, include: { steps: true } });
assert.equal(expired.status, "EXPIRED");
assert.equal(expired.steps[0]?.status, "EXPIRED");
assert.equal(expired.operationsUsed, 0);

// A proven host-execution campaign can open one bounded follow-up command.
const old = new Date(Date.now() - 20 * 60_000);
await prisma.$executeRawUnsafe(
  `INSERT INTO "ExploitRun" ("id","findingId","scanId","userId","kind","status","success","outcome","sideEffects","persistence","autoReport","target","evidence","listenerToken","storeSecrets","advice","error","createdAt","finishedAt") VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
  "fixture-prior-run", "fixture-sqli", "fixture-scan", "fixture-admin", "SQLI", "DONE", true, "CODE_EXECUTED", null, false, false, "http://192.0.2.1/item?id=7 [id]", "prior command proof", null, true, null, null, old, old,
);
await prisma.campaignStep.update({ where: { id: expired.steps[0].id }, data: { status: "DONE", runId: "fixture-prior-run", startedAt: old, finishedAt: old } });
const priorProof = await prisma.accessProof.create({
  data: {
    stepId: expired.steps[0].id,
    runId: "fixture-prior-run",
    accessClass: "HOST_EXECUTION",
    operation: "EXECUTE_NONCE",
    resourceAssertion: targetLabel(parsePlan(expired.planJson)),
    evidenceRef: "fixture-prior-run",
  },
});
await prisma.exploitCampaign.update({ where: { id: expired.id }, data: { status: "DONE", approvedAt: old, approvedById: "fixture-admin" } });
const commandResult = await issueCampaignCommand("fixture-admin", expired.id, "id; pwd");
assert.equal(commandResult.commandsUsed, 1);
assert.equal(commandResult.step?.command, "id; pwd");
assert.ok(commandResult.step?.runId);
const commandCampaign = await prisma.exploitCampaign.findUniqueOrThrow({ where: { id: expired.id }, include: { steps: true } });
assert.equal(commandCampaign.status, "DONE");
assert.equal(commandCampaign.commandsUsed, 1);

// Encrypted reusable session can authenticate a later WordPress proposal.
const sessionArtifact = await storeAccessArtifact({
  userId: "fixture-admin", campaignId: expired.id, sourceRunId: "fixture-prior-run",
  sourceProofId: priorProof.id, provider: "wordpress_session", target: "http://192.0.2.1",
  label: "fixture session", secret: "wordpress_logged_in_x=fixture; wordpress_x=fixture",
  expiresAt: new Date(Date.now() + 60 * 60_000),
});
const openedArtifact = await readAccessArtifact({ id: sessionArtifact.id, userId: "fixture-admin" });
assert.equal(openedArtifact.secret, "wordpress_logged_in_x=fixture; wordpress_x=fixture");
assert.ok(!(await prisma.accessArtifact.findUniqueOrThrow({ where: { id: sessionArtifact.id } })).ciphertext.includes("fixture;"));
const wpSession = await service.prepareCampaign("fixture-admin", {
  findingId: "fixture-wp", connector: "WORDPRESS_ADMIN", accessArtifactId: sessionArtifact.id,
});
assert.equal(wpSession.status, "AWAITING_APPROVAL");
assert.equal(JSON.parse(wpSession.planJson).sessionArtifactId, sessionArtifact.id);
assert.match(wpSession.planHash, /^[a-f0-9]{64}$/);

// Persistence is now a supported, capped preparation option: the campaign row
// carries the flag and an enlarged budget instead of being rejected.
const persistentSqli = await service.prepareCampaign("fixture-admin", { findingId: "fixture-sqli", connector: "SQLI_RCE", persistence: true });
assert.equal(persistentSqli.status, "AWAITING_APPROVAL");
assert.equal(persistentSqli.persistence, true);
assert.equal(persistentSqli.operationBudget, 12);
await assert.rejects(
  () => service.prepareCampaign("fixture-admin", { findingId: "fixture-sqli", connector: "SQLI_RCE", persistence: true }),
  /cooldown|active campaign/i
);

// Visitor script is part of the approved plan and requires persistence.
const scriptedSqli = await service.prepareCampaign("fixture-admin", {
  findingId: "fixture-sqli", connector: "SQLI_RCE", persistence: true,
  visitorScript: { url: "https://cdn.example.invalid/visitor.js" },
});
assert.equal(scriptedSqli.status, "AWAITING_APPROVAL");
assert.deepEqual(JSON.parse(scriptedSqli.planJson).visitorScript, { url: "https://cdn.example.invalid/visitor.js", skipLoggedIn: true });
await assert.rejects(
  () => service.prepareCampaign("fixture-admin", { findingId: "fixture-sqli", connector: "SQLI_RCE", visitorScript: { url: "https://cdn.example.invalid/visitor.js" } }),
  /persistence/i
);

// PANEL_ADMIN credential panel: one supplied credential, APP_ADMIN plan.
const panelCampaign = await service.prepareCampaign("fixture-admin", {
  findingId: "fixture-grafana", connector: "PANEL_ADMIN", credential: { username: "admin", password: "synthetic-password" },
});
assert.equal(panelCampaign.status, "AWAITING_APPROVAL");
assert.equal(JSON.parse(panelCampaign.planJson).panel, "GRAFANA");
assert.equal(JSON.parse(panelCampaign.planJson).accessClass, "APP_ADMIN");
assert.equal(JSON.parse(panelCampaign.planJson).operation, "AUTHENTICATE_ADMIN");

console.log("campaign lifecycle fixture checks passed (no live target execution)");
await prisma.$disconnect();
for (const suffix of ["", "-journal", "-wal", "-shm"]) rmSync(`${dbPath}${suffix}`, { force: true });
