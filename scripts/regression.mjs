/**
 * Live regression gate for lab-backed behavior.
 *
 * Required:
 *   REG_ADMIN_EMAIL, REG_ADMIN_PASSWORD
 *   REG_SQLI_RUN_ID       successful SQLi run used for a FULL dump
 *   REG_REDIS_RUN_ID      successful unauthenticated Redis run
 *
 * Optional:
 *   REG_BASE_URL          default http://localhost:3000
 *   REG_FILE_URL          default http://dvwa.hacklab/
 *   REG_XSS_POSITIVE_URL  default http://dvwa.hacklab/xss.php
 *   REG_XSS_NEGATIVE_URL  default http://dvwa.hacklab/xss-csp.php
 *   REG_GIT_HOST          default dvwa.hacklab
 *   REG_DUMP_TIMEOUT_MS   default 300000
 *   REG_FULL_MIN_ROWS     default 1200
 *
 * Tests skipped when their required run ids are absent. Artifacts created by the
 * dump tests are deleted. XSS/chain scans remain as lab audit rows.
 */
import assert from "node:assert/strict";
import process from "node:process";
import { createHash, createHmac } from "node:crypto";

const base = (process.env.REG_BASE_URL || "http://localhost:3000").replace(/\/$/, "");
const email = required("REG_ADMIN_EMAIL");
const password = required("REG_ADMIN_PASSWORD");
const dumpTimeout = Number(process.env.REG_DUMP_TIMEOUT_MS || 300_000);
const fullMinRows = Number(process.env.REG_FULL_MIN_ROWS || 1200);
const sqlRun = process.env.REG_SQLI_RUN_ID?.trim() || "";
const redisRun = process.env.REG_REDIS_RUN_ID?.trim() || "";
const fileUrl = process.env.REG_FILE_URL?.trim() || "http://dvwa.hacklab/";
const xssPositive = process.env.REG_XSS_POSITIVE_URL?.trim() || "http://dvwa.hacklab/xss.php";
const xssNegative = process.env.REG_XSS_NEGATIVE_URL?.trim() || "http://dvwa.hacklab/xss-csp.php";
const xssEvent = process.env.REG_XSS_EVENT_URL?.trim() || "http://dvwa.hacklab/xss-event.html";
const gitHost = process.env.REG_GIT_HOST?.trim() || "dvwa.hacklab";

let cookie = "";
const results = [];

function required(name) {
  const value = process.env[name]?.trim();
  if (!value) throw new Error(`Missing ${name}`);
  return value;
}

async function api(path, init = {}) {
  const headers = new Headers(init.headers);
  headers.set("Accept", "application/json");
  if (cookie) headers.set("Cookie", cookie);
  if (init.body) headers.set("Content-Type", "application/json");
  const response = await fetch(`${base}${path}`, {
    ...init,
    headers,
    redirect: "manual",
    signal: AbortSignal.timeout(60_000),
  });
  const setCookies = response.headers.getSetCookie?.() ?? [];
  if (setCookies.length) cookie = setCookies.map((line) => line.split(";", 1)[0]).join("; ");
  const text = await response.text();
  let data = {};
  try { data = JSON.parse(text); } catch { /* bounded below */ }
  if (!response.ok) throw new Error(`${init.method || "GET"} ${path} -> ${response.status}: ${String(data.error || text).slice(0, 400)}`);
  return data;
}

/** Minimal reader for the stored (uncompressed) ZIPs this app emits. */
function unzipStored(buffer) {
  const files = new Map();
  const eocd = buffer.lastIndexOf(Buffer.from([0x50, 0x4b, 0x05, 0x06]));
  if (eocd < 0) throw new Error("ZIP end record not found.");
  const count = buffer.readUInt16LE(eocd + 10);
  let cursor = buffer.readUInt32LE(eocd + 16);
  for (let index = 0; index < count; index++) {
    assert.equal(buffer.readUInt32LE(cursor), 0x02014b50, "bad central header");
    const method = buffer.readUInt16LE(cursor + 10);
    const compressed = buffer.readUInt32LE(cursor + 20);
    const nameLength = buffer.readUInt16LE(cursor + 28);
    const extraLength = buffer.readUInt16LE(cursor + 30);
    const commentLength = buffer.readUInt16LE(cursor + 32);
    const localOffset = buffer.readUInt32LE(cursor + 42);
    const name = buffer.subarray(cursor + 46, cursor + 46 + nameLength).toString("utf8");
    assert.equal(method, 0, `unexpected compression for ${name}`);
    const localNameLength = buffer.readUInt16LE(localOffset + 26);
    const localExtraLength = buffer.readUInt16LE(localOffset + 28);
    const dataStart = localOffset + 30 + localNameLength + localExtraLength;
    files.set(name, buffer.subarray(dataStart, dataStart + compressed));
    cursor += 46 + nameLength + extraLength + commentLength;
  }
  return files;
}

async function downloadDump(id) {
  const response = await fetch(`${base}/api/admin/dumps/${encodeURIComponent(id)}/download`, {
    headers: cookie ? { Cookie: cookie } : {},
    signal: AbortSignal.timeout(60_000),
  });
  assert.equal(response.status, 200, `download ${id} returned ${response.status}`);
  return unzipStored(Buffer.from(await response.arrayBuffer()));
}

async function startDump(runId, profile, extra = {}) {
  return (await api("/api/admin/dumps", { method: "POST", body: JSON.stringify({ runId, profile, ...extra }) })).dump;
}

async function waitForDump(id) {
  const deadline = Date.now() + dumpTimeout;
  while (Date.now() < deadline) {
    const list = await api("/api/admin/dumps", { cache: "no-store" });
    const row = (list.dumps || []).find((entry) => entry.id === id);
    if (!row) throw new Error(`Dump ${id} disappeared.`);
    if (row.status !== "RUNNING") return row;
    await new Promise((resolve) => setTimeout(resolve, 3_000));
  }
  throw new Error(`Dump ${id} did not finish within ${dumpTimeout} ms.`);
}

async function deleteDump(id) {
  await fetch(`${base}/api/admin/dumps/${encodeURIComponent(id)}`, {
    method: "DELETE",
    headers: cookie ? { Cookie: cookie } : {},
    signal: AbortSignal.timeout(30_000),
  }).catch(() => null);
}

async function test(name, fn) {
  const started = Date.now();
  try {
    const outcome = await fn();
    if (outcome === "skip") return;
    results.push({ name, status: "PASS", ms: Date.now() - started });
    console.log(`[PASS] ${name} (${Date.now() - started} ms)`);
  } catch (error) {
    results.push({ name, status: "FAIL", ms: Date.now() - started, error: error.message });
    console.error(`[FAIL] ${name}: ${error.message}`);
  }
}

async function main() {
  await api("/api/auth/login", { method: "POST", body: JSON.stringify({ email, password }) });

  await test("FULL dump pagination", async () => {
    if (!sqlRun) return skip("FULL dump pagination", "REG_SQLI_RUN_ID not set");
    const dump = await startDump(sqlRun, "FULL", { maxTables: 2 });
    try {
      const row = await waitForDump(dump.id);
      assert.ok(
        row.status === "DONE" || (row.status === "PARTIAL" && row.truncatedReason === "max-tables"),
        row.error || `unexpected status ${row.status}/${row.truncatedReason}`,
      );
      assert.equal(row.profile, "FULL");
      assert.ok(row.totalRows >= fullMinRows, `expected >=${fullMinRows} rows, got ${row.totalRows}; is the bulk_users fixture present?`);
    } finally {
      await deleteDump(dump.id);
    }
  });

  await test("FULL dump partial cap", async () => {
    if (!sqlRun) return skip("FULL dump partial cap", "REG_SQLI_RUN_ID not set");
    const dump = await startDump(sqlRun, "FULL", { maxRowsPerTable: 100, maxTables: 2 });
    try {
      const row = await waitForDump(dump.id);
      assert.equal(row.status, "PARTIAL", row.error || "expected PARTIAL, got " + row.status);
      assert.ok(row.truncatedReason, "partial dump has no cap reason");
      assert.ok(row.totalRows > 0 && row.totalRows < fullMinRows, `unexpected partial row count ${row.totalRows}`);
    } finally {
      await deleteDump(dump.id);
    }
  });

  await test("Redis hash/list shapes", async () => {
    if (!redisRun) return skip("Redis hash/list shapes", "REG_REDIS_RUN_ID not set");
    const dump = await startDump(redisRun, "CREDENTIALS_ONLY");
    try {
      const row = await waitForDump(dump.id);
      assert.equal(row.status, "DONE", row.error || "dump failed");
      const files = await downloadDump(dump.id);
      const content = files.get("redis.keys.jsonl")?.toString("utf8") || "";
      const entries = content.split("\n").filter(Boolean).map((line) => JSON.parse(line));
      const hash = entries.find((entry) => entry.type === "hash" && entry.value && typeof entry.value === "object" && !Array.isArray(entry.value));
      const list = entries.find((entry) => entry.type === "list" && Array.isArray(entry.value));
      assert.ok(hash && Object.keys(hash.value).length > 0, "no hash object found; recreate app:hash fixture");
      assert.ok(list && list.value.length > 1, "no list array with items found; recreate app:list fixture");
    } finally {
      await deleteDump(dump.id);
    }
  });

  await test("Backup file grab accepts .env variants", async () => {
    const dump = (await api("/api/admin/file-grab", { method: "POST", body: JSON.stringify({ url: fileUrl }) })).dump;
    try {
      const row = await waitForDump(dump.id);
      assert.equal(row.status, "DONE", row.error || "file grab failed");
      const files = await downloadDump(dump.id);
      const names = [...files.keys()];
      assert.ok(names.some((name) => name.includes(".env.local")), `no .env.local in ${names.join(", ")}`);
      assert.ok(names.some((name) => name.includes(".env.production")), `no .env.production in ${names.join(", ")}`);
    } finally {
      await deleteDump(dump.id);
    }
  });

  await test("Reflected XSS positive", async () => {
    const result = await api("/api/admin/xss-verify", { method: "POST", body: JSON.stringify({ url: xssPositive, param: "q" }) });
    assert.equal(result.executed, true, result.note);
  });

  await test("Reflected XSS event payload", async () => {
    const result = await api("/api/admin/xss-verify", { method: "POST", body: JSON.stringify({ url: xssEvent, param: "q" }) });
    assert.equal(result.executed, true, result.note);
  });

  await test("Reflected XSS CSP negative", async () => {
    const result = await api("/api/admin/xss-verify", { method: "POST", body: JSON.stringify({ url: xssNegative, param: "q" }) });
    assert.equal(result.executed, false, "CSP fixture unexpectedly executed");
    assert.match(String(result.csp || ""), /script-src/i, "CSP header was not captured");
  });

  await test("Credential validation cooldown", async () => {
    const list = await api("/api/admin/credentials?kind=API_KEY&limit=1");
    const row = (list.credentials || [])[0];
    if (!row) return skip("Credential validation cooldown", "no API_KEY inventory row");
    const first = await api(`/api/admin/credentials/${encodeURIComponent(row.id)}/validate`, { method: "POST", body: JSON.stringify({ force: true }) });
    assert.equal(first.sent, true, "forced validation did not send a request");
    assert.ok(["ACTIVE", "INACTIVE", "UNKNOWN", "SKIPPED"].includes(first.status));
    const second = await api(`/api/admin/credentials/${encodeURIComponent(row.id)}/validate`, { method: "POST", body: JSON.stringify({}) });
    assert.equal(second.sent, false, "cooldown did not suppress a duplicate provider call");
  });

  await test("Wallet mnemonic derivation", async () => {
    const list = await api("/api/admin/secret-harvest");
    const row = (list.secrets || []).find((entry) => entry.detectorId === "mnemonic");
    if (!row) return skip("Wallet mnemonic derivation", "no lab mnemonic secret");
    const result = await api(`/api/admin/secret-harvest/${encodeURIComponent(row.id)}/derive`, { method: "POST" });
    const first = (result.addresses || []).find((entry) => entry.chain === "evm");
    assert.equal(first?.address?.toLowerCase(), "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266");
    assert.ok((result.addresses || []).some((entry) => entry.chain === "btc" && entry.address.startsWith("bc1q")));
    assert.ok((result.addresses || []).some((entry) => entry.chain === "tron" && entry.address.startsWith("T")));
    const solana = (result.addresses || []).find((entry) => entry.chain === "solana");
    assert.equal(solana?.path, "m/44'/501'/0'/0'");
    assert.match(solana?.address ?? "", /^[1-9A-HJ-NP-Za-km-z]{32,44}$/);
    assert.ok(!JSON.stringify(result).includes("test test test"), "mnemonic leaked in response");
  });

  await test("Credential bundle filters", async () => {
    const apiKeys = await api("/api/admin/credentials/export?preview=1&kind=API_KEY");
    const wallets = await api("/api/admin/credentials/export?preview=1&kind=WALLET");
    assert.ok(apiKeys.total > 0, "no API-key bundle sample");
    assert.deepEqual(Object.keys(apiKeys.counts || {}), ["API_KEY"]);
    assert.ok(!("WALLET" in (apiKeys.counts || {})), "API bundle leaked wallets");
    assert.deepEqual(Object.keys(wallets.counts || {}), wallets.total > 0 ? ["WALLET"] : []);
    assert.ok((apiKeys.sample || []).every((entry) => typeof entry.masked === "string"));
  });

  await test("Bundle checksums and signature", async () => {
    const wallets = await api("/api/admin/credentials/export?preview=1&kind=WALLET");
    if (!wallets.total) return skip("Bundle checksums and signature", "no wallet bundle sample");
    const response = await fetch(`${base}/api/admin/credentials/export?kind=WALLET`, {
      headers: cookie ? { Cookie: cookie } : {},
      signal: AbortSignal.timeout(60_000),
    });
    assert.equal(response.status, 200);
    const files = unzipStored(Buffer.from(await response.arrayBuffer()));
    const manifest = JSON.parse(files.get("manifest.json")?.toString("utf8") || "{}");
    assert.equal(manifest.signatureAlgorithm, "HMAC-SHA256");
    assert.equal(String(manifest.signature || "").length, 64);
    assert.ok(files.has("checksums.sha256"));
    const walletFile = files.get("wallets.csv");
    assert.ok(walletFile);
    assert.equal(manifest.checksums["wallets.csv"], createHash("sha256").update(walletFile).digest("hex"));
  });

  await test("Git -> Postgres chain", async () => {
    const result = await api("/api/admin/git-chain", { method: "POST", body: JSON.stringify({ hostname: gitHost }) });
    assert.equal(result.stage, "chained", result.note || result.error || "chain did not reach PostgreSQL");
    assert.equal(result.credential?.host, "postgres.hacklab");
    assert.ok(result.campaignId, "campaignId missing");
    assert.ok(result.run?.id, "runId missing from chain response");
    assert.equal(result.run.outcome, "DATA_ACCESSED", `unexpected outcome ${result.run.outcome}`);
    assert.ok(result.step?.proof?.accessClass === "DATA_READ", "DATA_READ proof missing");
  });

  await test("Git -> S3 listing", async () => {
    const result = await api("/api/admin/git-cloud-chain", { method: "POST", body: JSON.stringify({ hostname: gitHost }) });
    assert.equal(result.stage, "listed", result.note || result.error || "cloud chain did not list the bucket");
    assert.equal(result.bucket, "lab-loot");
    assert.ok(Array.isArray(result.keys) && result.keys.length >= 2, "expected lab bucket keys");
    assert.ok(result.keys.every((entry) => typeof entry.key === "string" && typeof entry.size === "number"));
  });

  await test("Stored XSS execution", async () => {
    const result = await api("/api/admin/xss-stored-verify", {
      method: "POST",
      body: JSON.stringify({ submitUrl: "http://dvwa.hacklab/xss-stored.php", viewUrl: "http://dvwa.hacklab/xss-stored.php", param: "comment" }),
    });
    assert.equal(result.stored, true, result.note);
    assert.equal(result.executed, true, result.note);
  });

  await test("CORS reflection with credentials", async () => {
    const result = await api("/api/admin/cors-check", { method: "POST", body: JSON.stringify({ url: "http://dvwa.hacklab/cors.php" }) });
    assert.equal(result.reflective, true, "lab Origin was not reflected");
    assert.equal(result.allowCredentials, "true");
    assert.ok(result.issue, "no CORS issue reported");
  });

  await test("GraphQL introspection", async () => {
    const result = await api("/api/admin/graphql-check", { method: "POST", body: JSON.stringify({ url: "http://dvwa.hacklab/graphql.php" }) });
    assert.equal(result.introspection, true, result.note);
    assert.ok(result.typeCount >= 3);
  });

  await test("Anonymous numeric-ID probe", async () => {
    const result = await api("/api/admin/idor-check", { method: "POST", body: JSON.stringify({ template: "http://dvwa.hacklab/idor.php?id={id}" }) });
    assert.equal(result.distinct, true, result.note);
  });

  await test("Two-identity IDOR control", async () => {
    const scans = await api("/api/scans");
    const ids = (Array.isArray(scans) ? scans : []).slice(0, 2).map((scan) => scan.id);
    if (ids.length < 2) return skip("Two-identity IDOR control", "need two scans");
    const result = await api("/api/admin/idor-check", {
      method: "POST",
      body: JSON.stringify({
        template: `${base}/api/scans/{id}`,
        identities: [
          { label: "A", cookie },
          { label: "B", cookie },
        ],
        objects: [
          { id: ids[0], owner: 0 },
          { id: ids[1], owner: 1 },
        ],
      }),
    });
    assert.equal(result.controlPassed, true, result.note);
    assert.ok(result.requests <= 10);
    assert.equal(result.objects.length, 2);
    assert.ok(result.objects.every((entry) => ["CROSS_SAME_BODY", "CROSS_DIFFERENT_BODY", "BLOCKED"].includes(entry.verdict)));
    assert.ok(!JSON.stringify(result).includes(cookie), "session cookie leaked");
  });

  await test("JWT weak secret inspection", async () => {
    const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
    const payload = Buffer.from(JSON.stringify({ sub: "lab", exp: Math.floor(Date.now() / 1000) + 3600 })).toString("base64url");
    const signature = createHmac("sha256", "secret").update(`${header}.${payload}`).digest("base64url");
    const result = await api("/api/admin/jwt-inspect", { method: "POST", body: JSON.stringify({ token: `${header}.${payload}.${signature}` }) });
    assert.equal(result.weakSecret, "secret");
    assert.equal(result.signatureValid, true);
  });

  await test("Asset index dedupe and delete", async () => {
    const identity = `reg-asset-${Date.now()}.example.com:443`;
    const seeded = await api("/api/admin/assets", {
      method: "POST",
      body: JSON.stringify({ action: "seed", targets: identity, authorized: true }),
    });
    assert.ok(seeded.accepted >= 1);
    const list = await api("/api/admin/assets?limit=500");
    const asset = (list.assets || []).find((entry) => entry.identityKey === identity);
    assert.ok(asset, "seeded asset missing");
    assert.deepEqual(asset.sources, ["MANUAL"]);
    assert.equal(asset.sourceCount, 1);
    await api(`/api/admin/assets?id=${encodeURIComponent(asset.id)}`, { method: "DELETE" });
    const after = await api("/api/admin/assets?limit=500");
    assert.ok(!(after.assets || []).some((entry) => entry.identityKey === identity));
  });

  await test("Storage listing scan", async () => {
    const name = `storage-reg:${Date.now()}`;
    const created = await api("/api/scans", {
      method: "POST",
      body: JSON.stringify({
        type: "STORAGE",
        name,
        url: "https://storage.googleapis.com/gcp-public-data-landsat",
        authorized: true,
      }),
    });
    const scan = await api(`/api/scans/${created.id}`);
    assert.equal(scan.status, "DONE", scan.error || "storage scan failed");
    assert.ok((scan.findings || []).some((entry) => /Public GCS bucket listing/i.test(entry.title)));
    assert.ok(String(scan.evidence || "").includes("No object bodies downloaded"));
  });

  await test("Digest settings available", async () => {
    const settings = await api("/api/notifications");
    assert.equal(typeof settings.settings?.digestEnabled, "boolean");
    assert.equal(typeof settings.settings?.digestHourUtc, "number");
    assert.ok(settings.settings.digestHourUtc >= 0 && settings.settings.digestHourUtc <= 23);
  });

  await test("Daily summary", async () => {
    const summary = await api("/api/admin/summary?hours=24");
    assert.ok(typeof summary.credentials?.new === "number");
    assert.ok(typeof summary.dumps?.count === "number");
    assert.ok(typeof summary.runs?.succeeded === "number");
    assert.ok(typeof summary.findings?.total === "number");
    assert.ok(typeof summary.disk?.bytes === "number");
    assert.ok((summary.credentials?.top || []).every((entry) => typeof entry.masked === "string"));
  });

  const skipped = results.filter((entry) => entry.status === "SKIP");
  if (process.env.REG_CLEANUP === "1") {
    try {
      const cleaned = await api("/api/admin/regression/cleanup", { method: "POST" });
      console.log(`[cleanup] targets=${cleaned.targets} scans=${cleaned.scans} dumps=${cleaned.dumps} campaigns=${cleaned.campaigns}`);
    } catch (error) {
      console.error(`[cleanup] failed: ${error.message}`);
      results.push({ name: "cleanup", status: "FAIL", error: error.message });
    }
  }
  const failed = results.filter((entry) => entry.status === "FAIL");
  console.log(`\nRegression summary: ${results.filter((r) => r.status === "PASS").length} passed, ${failed.length} failed, ${skipped.length} skipped.`);
  if (skipped.length) for (const entry of skipped) console.log(`  SKIP ${entry.name}: ${entry.reason}`);
  if (failed.length) process.exitCode = 1;
}

function skip(name, reason) {
  results.push({ name, status: "SKIP", reason });
  console.log(`[SKIP] ${name}: ${reason}`);
  return "skip";
}

main().catch((error) => {
  console.error(`[FATAL] ${error.message}`);
  process.exitCode = 1;
});
