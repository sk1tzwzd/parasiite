import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";import { register } from "node:module";

register(new URL("./ts-alias-loader.mjs", import.meta.url));

// Synthetic fixtures only. No production DB scan, target request, or credential.
process.env.DATABASE_URL = "file:./prisma/__campaign_unit_never_opened__.db";
process.env.PARASIITE_VAULT_KEY = Buffer.alloc(32, 17).toString("base64");
const { sealSecret, openSecret, packCredential, secretFingerprint } = await import("../src/lib/campaigns/vault.ts");
const { candidatePlan, parsePlan, hashPlan, targetLabel, operationBudget, responseByteCap } = await import("../src/lib/campaigns/connectors.ts");
const { assertActiveAdmin, assertAuthorizedScanConfig } = await import("../src/lib/campaigns/access-control.ts");
const { validatedAccessProof } = await import("../src/lib/exploits/index.ts");
const { validateCommand } = await import("../src/lib/campaigns/commands.ts");
const { extractCombos } = await import("../src/lib/campaigns/darkweb.ts");
const { sameOriginAllowed, buildAttemptPayloads } = await import("../src/lib/xss/verify.ts");
const { lootKindFor, maskCredential, credentialCsvCell, credentialValue, provenanceConfidence, freshnessFactor, credentialRank, buyerPresetFor } = await import("../src/lib/loot/credentials.ts");
const { parseGitObject, parseTree, parseCommitTree } = await import("../src/lib/hunting/git-objects.ts");
const { dailyTargetReached } = await import("../src/lib/hunting/schedules.ts");
const { keyMatchesHost } = await import("../src/lib/hunting/ssh-match.ts");
const { deriveMnemonicAddresses } = await import("../src/lib/wallets/derive.ts");
const { lamportsToSol, solanaBalance } = await import("../src/lib/wallets/solana-balance.ts");
const { detectSecrets } = await import("../src/lib/scanners/secrets.ts");
const { inspectJwt } = await import("../src/lib/web/jwt.ts");
const { presetFor, DORK_PRESETS } = await import("../src/lib/hunting/dork-presets.ts");
const { dumpProfileSpec } = await import("../src/lib/exploits/db-dump.ts");

const secret = "synthetic-password-not-a-real-secret";
const envelope = sealSecret(packCredential("administrator", secret));
assert.equal(openSecret(envelope), `administrator\0${secret}`);
assert.ok(!envelope.includes(secret), "vault envelope must not embed plaintext");
assert.throws(() => openSecret(envelope, Buffer.alloc(32, 99)), /cannot be decrypted/);
const fingerprint = secretFingerprint("wordpress", "administrator", secret);
assert.equal(fingerprint.length, 24);
assert.ok(presetFor("runpod")?.discovery.some((query) => query.includes("proxy.runpod.net")));
assert.ok(presetFor("crypto-meme")?.data.some((query) => query.includes("seed phrase")));
assert.ok(presetFor("game-account-shop")?.discovery.some((query) => query.includes("buy account")));
assert.ok(presetFor("git-exposed")?.discovery.some((query) => query.includes(".git")));
assert.equal(new Set(DORK_PRESETS.map((p) => p.id)).size, DORK_PRESETS.length);
assert.equal(validateCommand("  id; pwd  "), "id; pwd");
assert.equal(validateCommand("printf 'x' | tr a-z A-Z"), "printf 'x' | tr a-z A-Z");
assert.throws(() => validateCommand("id\npwd"), /single-line/);
assert.throws(() => validateCommand("x".repeat(201)), /1-200/);
const jupyter = candidatePlan("JUPYTER_EXEC", { title: "Exposed Jupyter", description: "", evidence: "http://192.0.2.5:8888" });
assert.ok(jupyter && jupyter.connector === "JUPYTER_EXEC");
assert.equal(parsePlan(JSON.stringify(jupyter)).accessClass, "HOST_EXECUTION");
const docker = candidatePlan("DOCKER_EXEC", { title: "Docker Engine API", description: "", evidence: "http://192.0.2.6:2375" });
assert.ok(docker && docker.connector === "DOCKER_EXEC");
const ollama = candidatePlan("OLLAMA_HOST", { title: "Exposed Ollama", description: "", evidence: "http://192.0.2.7:11434" });
assert.ok(ollama && ollama.connector === "OLLAMA_HOST");
const ollamaPlan = parsePlan(JSON.stringify({ ...ollama, model: "huihui_ai/qwen2.5-abliterate:0.5b" }));
assert.equal(ollamaPlan.model, "huihui_ai/qwen2.5-abliterate:0.5b");
assert.equal(operationBudget("WORDPRESS_ADMIN"), 5);
assert.equal(operationBudget("WORDPRESS_ADMIN", true), 14);
assert.equal(operationBudget("RAY_EXEC"), 16);
assert.equal(operationBudget("RAY_EXEC", true), 18);
assert.equal(operationBudget("JUPYTER_EXEC", true), 12);
assert.equal(operationBudget("DOCKER_EXEC", true), 12);
assert.equal(operationBudget("SQLI_RCE"), 1);
assert.equal(operationBudget("SQLI_RCE", true), 12);
assert.equal(operationBudget("SQLI_DATA"), 1);
assert.equal(responseByteCap("WORDPRESS_ADMIN"), 65_536);
assert.equal(responseByteCap("WORDPRESS_ADMIN", true), 1_048_576);
const { scoreTableName, isPasswordColumn, isLoginColumn } = await import("../src/lib/exploits/db-dump.ts");
assert.ok(scoreTableName("users") > scoreTableName("orders"));
assert.ok(scoreTableName("customers") >= 7);
assert.equal(scoreTableName("orders"), 4);
assert.ok(isPasswordColumn("password_hash"));
assert.ok(isLoginColumn("user_email"));
assert.ok(!isPasswordColumn("id"));
const { computeNextRun } = await import("../src/lib/hunting/schedules.ts");
const base = new Date("2026-12-01T00:00:00Z");
assert.equal(computeNextRun(base, 60).toISOString(), "2026-12-01T01:00:00.000Z");
assert.equal(computeNextRun(base, 5).toISOString(), "2026-12-01T01:00:00.000Z"); // clamped to 60
assert.equal(computeNextRun(base, 5000).toISOString(), "2026-12-02T00:00:00.000Z"); // clamped to 1440
assert.equal(operationBudget("REDIS_READ"), 8);
assert.equal(operationBudget("LFI_READ"), 3);
assert.equal(operationBudget("POSTGRES_READ"), 5);
assert.equal(operationBudget("SSH_EXEC"), 3);
const sshCandidate = candidatePlan("SSH_EXEC", { title: "Exposed SSH service", description: "", evidence: "ssh://192.0.2.20:22" });
assert.ok(sshCandidate && sshCandidate.connector === "SSH_EXEC");
const sshPlan = parsePlan(JSON.stringify({ ...sshCandidate, mode: "KEY", credentialArtifactId: "x" }));
assert.equal(sshPlan.mode, "KEY");
const redisCandidate = candidatePlan("REDIS_READ", { title: "Exposed Redis service", description: "", evidence: "redis://192.0.2.8:6379" });
assert.ok(redisCandidate && redisCandidate.connector === "REDIS_READ");
const mongoCandidate = candidatePlan("MONGO_READ", { title: "Exposed MongoDB", description: "", evidence: "mongodb://192.0.2.9:27017" });
assert.ok(mongoCandidate && mongoCandidate.connector === "MONGO_READ");
const pgCandidate = candidatePlan("POSTGRES_READ", { title: "Exposed PostgreSQL", description: "", evidence: "postgres://192.0.2.10:5432" });
assert.ok(pgCandidate && pgCandidate.connector === "POSTGRES_READ");
const elasticCandidate = candidatePlan("ELASTIC_READ", { title: "Elasticsearch open", description: "", evidence: "http://192.0.2.11:9200" });
assert.ok(elasticCandidate && elasticCandidate.connector === "ELASTIC_READ");
const lfiCandidate = candidatePlan("LFI_READ", { title: "Local file inclusion", description: "", evidence: "http://192.0.2.12/view.php?file=1" });
assert.ok(lfiCandidate && lfiCandidate.connector === "LFI_READ");
assert.equal(parsePlan(JSON.stringify({ ...lfiCandidate, file: "../../etc/passwd" })).file, "../../etc/passwd");
const redisPlan = parsePlan(JSON.stringify(redisCandidate));
assert.equal(redisPlan.operation, "READ_ONE_KEY");
assert.ok(responseByteCap("WORDPRESS_ADMIN") > responseByteCap("MYSQL_READ"));

const finding = {
  title: "SQL injection confirmed",
  description: "Synthetic proof only",
  evidence: "GET https://example.invalid/item?id=7",
};
const candidate = candidatePlan("SQLI_DATA", finding);
assert.ok(candidate && candidate.connector === "SQLI_DATA");
const plan = parsePlan(JSON.stringify({ ...candidate, database: "app", table: "customers" }));
assert.equal(parsePlan(JSON.stringify(plan)).database, "app");
assert.equal(hashPlan(plan), hashPlan(parsePlan(JSON.stringify(plan))));
assert.ok(!targetLabel(plan).includes(secret));
const reordered = JSON.parse(`{"table":"customers","database":"app","target":{"param":"id","url":"https://example.invalid/item?id=7"},"accessClass":"DATA_READ","operation":"READ_PROTECTED_SAMPLE","connector":"SQLI_DATA"}`);
assert.equal(hashPlan(parsePlan(JSON.stringify(reordered))), hashPlan(plan), "canonical approval hashes cannot depend on JSON key order");
assert.throws(() => parsePlan(JSON.stringify({ ...plan, target: { ...plan.target, url: "not-a-url" } })), /invalid/);
const wp = candidatePlan("WORDPRESS_ADMIN", { title: "WordPress login", description: "", evidence: "https://example.invalid/wp-login.php" });
assert.ok(wp && wp.connector === "WORDPRESS_ADMIN");
const wpPlan = parsePlan(JSON.stringify({ ...wp, credentialArtifactId: "synthetic-artifact" }));
// PANEL_ADMIN: credential panels are APP_ADMIN, open-service panels are SERVICE_ACCESS.
const grafana = candidatePlan("PANEL_ADMIN", { title: "Grafana admin interface exposed (GRAFANA)", description: "", evidence: "URL: https://grafana.example.invalid\nPanel: GRAFANA" });
assert.ok(grafana && grafana.connector === "PANEL_ADMIN" && grafana.panel === "GRAFANA");
assert.equal(grafana.accessClass, "APP_ADMIN");
assert.equal(grafana.operation, "AUTHENTICATE_ADMIN");
assert.equal(grafana.target.baseUrl, "https://grafana.example.invalid");
const grafanaPlan = parsePlan(JSON.stringify({ ...grafana, credentialArtifactId: "synthetic-artifact" }));
assert.equal(grafanaPlan.panel, "GRAFANA");
assert.equal(operationBudget("PANEL_ADMIN"), 4);
assert.throws(() => parsePlan(JSON.stringify({ ...grafana, panel: "ETCD", credentialArtifactId: "x" })), /operation is invalid/);
assert.throws(() => parsePlan(JSON.stringify({ ...grafana, target: { baseUrl: "https://grafana.example.invalid/" }, credentialArtifactId: "x" })), /target is invalid/);
const etcd = candidatePlan("PANEL_ADMIN", { title: "etcd admin interface exposed (ETCD)", description: "", evidence: "URL: http://etcd.example.invalid:2379" });
assert.ok(etcd && etcd.panel === "ETCD" && etcd.accessClass === "SERVICE_ACCESS" && etcd.operation === "CHECK_SERVICE");
assert.equal(parsePlan(JSON.stringify({ ...etcd, credentialArtifactId: "x" })).accessClass, "SERVICE_ACCESS");
const jenkinsPanel = candidatePlan("PANEL_ADMIN", { title: "Jenkins admin interface exposed (JENKINS)", description: "", evidence: "URL: https://ci.example.invalid/jenkins\nPanel: JENKINS" });
assert.ok(jenkinsPanel && jenkinsPanel.panel === "JENKINS" && jenkinsPanel.target.baseUrl === "https://ci.example.invalid/jenkins");
assert.equal(candidatePlan("PANEL_ADMIN", { title: "Generic finding", description: "", evidence: "https://example.invalid" }), null);
// Visitor script (PAGE_SCRIPT) is part of the approved plan and therefore its hash.
const vsPlan = parsePlan(JSON.stringify({ ...wp, credentialArtifactId: "synthetic-artifact", visitorScript: { url: "https://cdn.example.invalid/visitor.js", skipLoggedIn: true } }));
assert.deepEqual(vsPlan.visitorScript, { url: "https://cdn.example.invalid/visitor.js", skipLoggedIn: true });
assert.notEqual(hashPlan(vsPlan), hashPlan(wpPlan));
assert.equal(hashPlan(parsePlan(JSON.stringify(vsPlan))), hashPlan(vsPlan));
assert.throws(() => parsePlan(JSON.stringify({ ...wp, credentialArtifactId: "synthetic-artifact", visitorScript: { url: "javascript:alert(1)" } })), /visitor script is invalid/);
assert.throws(() => parsePlan(JSON.stringify({ ...wp, credentialArtifactId: "synthetic-artifact", visitorScript: { url: "https://user:pass@cdn.example.invalid/x.js" } })), /visitor script is invalid/);
assert.equal(parsePlan(JSON.stringify({ ...wp, credentialArtifactId: "synthetic-artifact", visitorScript: { url: "https://cdn.example.invalid/v.js" } })).visitorScript.skipLoggedIn, true);
const sqlRce = candidatePlan("SQLI_RCE", finding);
assert.ok(sqlRce && sqlRce.connector === "SQLI_RCE");
const sqlVs = parsePlan(JSON.stringify({ ...sqlRce, visitorScript: { url: "https://cdn.example.invalid/v.js", skipLoggedIn: false } }));
assert.equal(sqlVs.visitorScript.skipLoggedIn, false);
const { pluginSource } = await import("../src/lib/exploits/wp-shell.ts");
const { visitorScriptPhp } = await import("../src/lib/exploits/backdoor.ts");
const pluginWithScript = pluginSource("synthetic-secret", { url: "https://cdn.example.invalid/v.js?a=1&b=\"x\"", skipLoggedIn: true, nonce: "abc123def456" });
assert.ok(pluginWithScript.includes("wp_footer"));
assert.ok(pluginWithScript.includes('data-vs="abc123def456"'));
assert.ok(pluginWithScript.includes("&amp;b=&quot;x&quot;"));
assert.ok(pluginWithScript.includes("is_user_logged_in"));
assert.ok(!pluginSource("synthetic-secret").includes("wp_footer"));
const php = visitorScriptPhp({ url: "https://cdn.example.invalid/v.js", nonce: "abc123def456", skipLoggedIn: true });
assert.ok(php.startsWith("<?php"));
assert.ok(php.includes("data-vs="));
assert.ok(php.includes("wordpress_logged_in_"));
assert.ok(!visitorScriptPhp({ url: "https://cdn.example.invalid/v.js", nonce: "a", skipLoggedIn: false }).includes("wordpress_logged_in_"));
const my = parsePlan(JSON.stringify({
  connector: "MYSQL_READ", operation: "READ_ONE_ROW", accessClass: "DATA_READ",
  target: { host: "example.invalid", port: 3306 }, database: "app", table: "customers", credentialArtifactId: "synthetic-artifact",
}));

let lookups = 0;
await assert.rejects(() => assertActiveAdmin("synthetic-user", async () => {
  lookups++;
  return { role: "USER", status: "ACTIVE", exploitsEnabled: true };
}), /administrator/);
assert.equal(lookups, 1, "role denial must occur before any execution");
await assert.rejects(() => assertActiveAdmin("synthetic-admin", async () => ({ role: "ADMIN", status: "ACTIVE", exploitsEnabled: false })), /enablement/);
assert.throws(() => assertAuthorizedScanConfig('{"authorized":"true"}'), /explicitly authorized/);

const baseResult = {
  success: true,
  outcome: "DATA_ACCESSED",
  kind: "SQLI",
  target: targetLabel(plan),
  evidence: "bounded evidence",
  notes: "synthetic",
};
const row = "synthetic-row-content-over-sixteen-characters";
const assertion = { operation: plan.operation, resourceAssertion: targetLabel(plan), challenge: fingerprint, response: row, negativeControl: false };
const proof = validatedAccessProof({ ...baseResult, accessProof: assertion }, plan, "synthetic-run", "synthetic-step");
assert.ok(proof);
assert.equal(proof.accessClass, "DATA_READ");
assert.equal(proof.challengeHash.length, 64);
assert.ok(!JSON.stringify(proof).includes(row), "proof must not persist returned row content");
assert.ok(!JSON.stringify(proof).includes(secret));
assert.equal(validatedAccessProof({ ...baseResult, outcome: "VALIDATED", accessProof: assertion }, plan, "run", "step"), null);
assert.equal(validatedAccessProof({ ...baseResult, accessProof: { ...assertion, response: "short" } }, plan, "run", "step"), null);
assert.equal(validatedAccessProof({ ...baseResult, accessProof: assertion }, my, "run", "step"), null, "DB access requires a principal fingerprint");
assert.equal(validatedAccessProof({ ...baseResult, accessProof: { ...assertion, principalFingerprint: fingerprint, negativeControl: false } }, wpPlan, "run", "step"), null, "admin access requires an anonymous negative control");
assert.equal(validatedAccessProof({ ...baseResult, accessProof: { ...assertion, operation: "READ_ONE_ROW" } }, plan, "run", "step"), null, "operations cannot be swapped");

const comboText = [
  "alice@example.com:Passw0rd!",
  "bob@example.com | hunter2",
  "carol@example.com: short",
  "dave@example.com\tS3cretPass",
  "erin@example.com:P@ssw0rd!",
  "Email: alice@example.com",
  "noise line without any address",
  "alice@example.com:Passw0rd!",
].join("\n");
const combos = extractCombos(comboText);
assert.deepEqual(combos.map((c) => c.login), ["alice@example.com", "bob@example.com", "dave@example.com", "erin@example.com"]);
assert.equal(combos[0].password, "Passw0rd!");
assert.ok(sameOriginAllowed("http://t.test/a.js", "http://t.test"));
assert.ok(sameOriginAllowed("data:image/png;base64,x", "http://t.test"));
assert.ok(!sameOriginAllowed("https://evil.test/x.js", "http://t.test"));
const payloads = buildAttemptPayloads();
assert.equal(payloads.length, 2);
assert.ok(payloads.every((p) => p.payload.includes("window.__vsxss") && p.payload.includes(p.nonce)));
assert.notEqual(payloads[0].nonce, payloads[1].nonce);
assert.equal(lootKindFor("api_key"), "API_KEY");
assert.equal(lootKindFor("private_key"), "SSH_KEY");
assert.equal(lootKindFor("credential", "a@b.test"), "LOGIN");
assert.equal(lootKindFor("unexpected"), "OTHER");
assert.equal(maskCredential("secret"), "s*****");
assert.equal(credentialCsvCell('a,"b'), '"a,""b"');
assert.equal(credentialCsvCell("=1+1"), "'=1+1");
assert.equal(credentialCsvCell("+cmd"), "'+cmd");
assert.equal(credentialCsvCell("@user"), "'@user");
assert.equal(credentialValue("WALLET", "UNVALIDATED"), 50);
assert.equal(credentialValue("WALLET", "ACTIVE"), 100);
assert.equal(credentialValue("LOGIN", "UNVALIDATED"), 10);
assert.equal(credentialValue("mystery", "UNVALIDATED"), 5);
assert.equal(provenanceConfidence("DUMP", "ACTIVE"), 95);
assert.equal(provenanceConfidence("DARKWEB", "UNVALIDATED"), 45);
assert.equal(provenanceConfidence("UNKNOWN", "UNVALIDATED"), 20);
const now = Date.parse("2026-12-05T00:00:00Z");
assert.equal(freshnessFactor(new Date("2026-12-05T00:00:00Z"), now), 1);
assert.ok(freshnessFactor(new Date("2026-06-01T00:00:00Z"), now) < 1);
assert.equal(freshnessFactor(new Date("2026-01-01T00:00:00Z"), now), 0.55);
assert.ok(
  credentialRank({ kind: "WALLET", validationStatus: "ACTIVE", confidence: 90, lastSeenAt: new Date(now) }, now) >
    credentialRank({ kind: "LOGIN", validationStatus: "UNVALIDATED", confidence: 20, lastSeenAt: new Date(now) }, now)
);
assert.equal(buyerPresetFor("wallets")?.match({ kind: "WALLET", provider: "x", label: "x" }), true);
assert.equal(buyerPresetFor("wallets")?.match({ kind: "LOGIN", provider: "x", label: "x" }), false);
assert.equal(
  buyerPresetFor("exchange-api")?.match({ kind: "API_KEY", provider: "Binance", label: "key", login: null }),
  true
);
const blobContent = Buffer.from("secret fixture");
const blobObject = parseGitObject(Buffer.concat([Buffer.from(`blob ${blobContent.length}\0`), blobContent]));
assert.equal(blobObject?.type, "blob");
assert.equal(blobObject?.content.toString(), "secret fixture");
assert.equal(parseGitObject(Buffer.from("blob 99\nshort")), null);
const treeContent = Buffer.concat([
  Buffer.from("100644 app.js\0"), Buffer.from("a".repeat(40), "hex"),
  Buffer.from("40000 src\0"), Buffer.from("b".repeat(40), "hex"),
]);
const treeEntries = parseTree(treeContent);
assert.equal(treeEntries.length, 2);
assert.equal(treeEntries[0].mode, "100644");
assert.equal(treeEntries[0].name, "app.js");
assert.equal(treeEntries[1].mode, "40000");
assert.equal(parseCommitTree(Buffer.from(`tree ${"c".repeat(40)}\nauthor x\n`)), "c".repeat(40));
assert.equal(dailyTargetReached({ credentialsNew: 3, dumpsNew: 0, credentialTarget: 3, dumpTarget: 0 }), true);
assert.equal(dailyTargetReached({ credentialsNew: 1, dumpsNew: 2, credentialTarget: 5, dumpTarget: 2 }), true);
assert.equal(dailyTargetReached({ credentialsNew: 1, dumpsNew: 1, credentialTarget: 5, dumpTarget: 2 }), false);
assert.equal(dailyTargetReached({ credentialsNew: 999, dumpsNew: 999, credentialTarget: 0, dumpTarget: 0 }), false);
assert.equal(keyMatchesHost("https://wp.hacklab/.env", "ssh.hacklab"), true);
assert.equal(keyMatchesHost("https://hacklab/.env", "ssh.hacklab"), true);
assert.equal(keyMatchesHost("lab://ssh-key", "ssh.hacklab"), true);
assert.equal(keyMatchesHost("https://example.com/.env", "ssh.example.com"), true);
assert.equal(keyMatchesHost("https://example.com/.env", "other.test"), false);
assert.equal(keyMatchesHost("https://deploy.example.com/.env", "app.example.com"), true);
const mnemonic = "test test test test test test test test test test test junk";
const derived = deriveMnemonicAddresses(mnemonic, 1);
assert.equal(derived[0]?.address.toLowerCase(), "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266");
assert.ok(derived.some((entry) => entry.chain === "btc" && entry.address.startsWith("bc1q")));
assert.ok(derived.some((entry) => entry.chain === "tron" && entry.address.startsWith("T")));
assert.match(derived.find((entry) => entry.chain === "solana")?.address ?? "", /^[1-9A-HJ-NP-Za-km-z]{32,44}$/);
const solanaVector = deriveMnemonicAddresses(
  "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
  1
);
assert.equal(
  solanaVector.find((entry) => entry.chain === "solana")?.address,
  "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk"
);
assert.equal(lamportsToSol("1000000000"), "1");
assert.equal(lamportsToSol("1500000000"), "1.5");
assert.equal(lamportsToSol("1"), "0.000000001");
assert.equal(lamportsToSol("0"), "0");
assert.equal(lamportsToSol("invalid"), null);
const solBalance = await solanaBalance(
  "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk",
  async () => new Response(JSON.stringify({ jsonrpc: "2.0", result: { value: 1500000000 } }), { status: 200 })
);
assert.equal(solBalance, "1.5");
assert.equal(
  await solanaBalance("not-an-address", async () => {
    throw new Error("must not be called");
  }),
  null
);
const keystoreSecrets = detectSecrets('{"version":3,"crypto":{"cipher":"aes-128-ctr","ciphertext":"abcdef","kdf":"scrypt"}}');
assert.ok(keystoreSecrets.some((entry) => entry.detectorId === "keystore"));
const providerSecrets = detectSecrets(
  [
    `AIza${"A".repeat(35)}`,
    `M${"a".repeat(23)}.${"b".repeat(6)}.${"c".repeat(27)}`,
    `dop_v1_${"a".repeat(64)}`,
    `key-${"b".repeat(32)}`,
    `CF_API_TOKEN=${"c".repeat(40)}`,
  ].join("\n")
);
for (const id of ["google_api", "discord", "digitalocean", "mailgun", "cloudflare"]) {
  assert.ok(providerSecrets.some((entry) => entry.detectorId === id), `missing detector ${id}`);
}
const { createHmac } = await import("node:crypto");
const jwtHeader = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
const jwtPayload = Buffer.from(JSON.stringify({ sub: "lab", exp: Math.floor(Date.now() / 1000) + 3600 })).toString("base64url");
const jwtSignature = createHmac("sha256", "secret").update(`${jwtHeader}.${jwtPayload}`).digest("base64url");
const jwt = inspectJwt(`${jwtHeader}.${jwtPayload}.${jwtSignature}`);
assert.equal(jwt.weakSecret, "secret");
assert.equal(jwt.signatureValid, true);
assert.equal(jwt.expired, false);
assert.equal(dumpProfileSpec("CREDENTIALS_ONLY").maxRowsPerTable, 750);
assert.ok(dumpProfileSpec("FULL").maxRowsPerTable > 750);
assert.equal(dumpProfileSpec("SCHEMA").maxRowsPerTable, 0);
assert.equal(dumpProfileSpec("not-a-profile").maxRowsPerTable, 750);

console.log("campaign safety unit checks passed (no live target execution)");
