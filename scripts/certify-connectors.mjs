/**
 * Live, explicit connector certification. This is separate from unit tests:
 * it creates approved campaigns through the real admin API against lab findings.
 *
 * Required:
 *   CERT_BASE_URL, CERT_ADMIN_EMAIL, CERT_ADMIN_PASSWORD
 *   CERT_SQLI_RCE_FINDING, CERT_SQLI_DATA_FINDING,
 *   CERT_SQLI_DATABASE, CERT_SQLI_TABLE
 *   CERT_WP_FINDING, CERT_WP_USER, CERT_WP_PASSWORD
 *   CERT_DB_FINDING, CERT_DB_DATABASE, CERT_DB_TABLE,
 *   CERT_DB_USER, CERT_DB_PASSWORD
 *   CERT_RAY_FINDING, CERT_JUPYTER_FINDING, CERT_DOCKER_FINDING
 *   CERT_OLLAMA_FINDING, CERT_OLLAMA_MODEL
 *
 * Optional: CERT_TIMEOUT_MS (default 15 minutes per case)
 * Optional: CERT_ONLY comma-separated case names
 * Optional: CERT_EXPECT_FAIL=1 for deliberate negative cases
 * Optional: CERT_COMMANDS=1 to issue one follow-up command for host-execution cases
 * Optional: CERT_SESSIONS=1 to reveal and live-verify retained WordPress sessions
 * Findings, database/table names and credentials are never printed.
 */
import process from "node:process";

const base = required("CERT_BASE_URL").replace(/\/$/, "");
const timeoutMs = Number(process.env.CERT_TIMEOUT_MS || 15 * 60_000);
let cookie = "";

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
  const response = await fetch(`${base}${path}`, { ...init, headers, redirect: "manual" });
  const setCookies = response.headers.getSetCookie?.() ?? [];
  if (setCookies.length) cookie = setCookies.map((line) => line.split(";", 1)[0]).join("; ");
  const text = await response.text();
  let data = {};
  try { data = JSON.parse(text); } catch { /* bounded error below */ }
  if (!response.ok) throw new Error(`${init.method || "GET"} ${path} -> ${response.status}: ${String(data.error || text).slice(0, 500)}`);
  return data;
}

const only = new Set((process.env.CERT_ONLY || "").split(",").map((part) => part.trim()).filter(Boolean));
const wantPersistence = process.env.CERT_PERSISTENCE === "1";
const cases = [
  {
    name: "SQLI_RCE",
    findingId: required("CERT_SQLI_RCE_FINDING"),
    connector: "SQLI_RCE",
    accessClass: "HOST_EXECUTION",
    persistence: wantPersistence,
  },
  {
    name: "SQLI_DATA",
    findingId: required("CERT_SQLI_DATA_FINDING"),
    connector: "SQLI_DATA",
    accessClass: "DATA_READ",
    resource: { database: required("CERT_SQLI_DATABASE"), table: required("CERT_SQLI_TABLE") },
  },
  {
    name: "WORDPRESS_ADMIN",
    findingId: required("CERT_WP_FINDING"),
    connector: "WORDPRESS_ADMIN",
    accessClass: "APP_ADMIN",
    credential: { username: required("CERT_WP_USER"), password: required("CERT_WP_PASSWORD") },
    persistence: wantPersistence,
  },
  {
    name: "MYSQL_READ",
    findingId: required("CERT_DB_FINDING"),
    connector: "MYSQL_READ",
    accessClass: "DATA_READ",
    credential: {
      username: required("CERT_DB_USER"),
      password: required("CERT_DB_PASSWORD"),
      database: required("CERT_DB_DATABASE"),
      table: required("CERT_DB_TABLE"),
    },
  },
  {
    name: "RAY_EXEC",
    findingId: required("CERT_RAY_FINDING"),
    connector: "RAY_EXEC",
    accessClass: "HOST_EXECUTION",
    persistence: wantPersistence,
  },
  {
    name: "JUPYTER_EXEC",
    findingId: required("CERT_JUPYTER_FINDING"),
    connector: "JUPYTER_EXEC",
    accessClass: "HOST_EXECUTION",
    persistence: wantPersistence,
  },
  {
    name: "DOCKER_EXEC",
    findingId: required("CERT_DOCKER_FINDING"),
    connector: "DOCKER_EXEC",
    accessClass: "HOST_EXECUTION",
    persistence: wantPersistence,
  },
  {
    name: "OLLAMA_HOST",
    findingId: required("CERT_OLLAMA_FINDING"),
    connector: "OLLAMA_HOST",
    accessClass: "SERVICE_ACCESS",
    model: required("CERT_OLLAMA_MODEL"),
  },
  {
    name: "MONGO_READ",
    findingId: required("CERT_MONGO_FINDING"),
    connector: "MONGO_READ",
    accessClass: "DATA_READ",
  },
  {
    name: "REDIS_READ",
    findingId: required("CERT_REDIS_FINDING"),
    connector: "REDIS_READ",
    accessClass: "DATA_READ",
  },
  {
    name: "ELASTIC_READ",
    findingId: required("CERT_ELASTIC_FINDING"),
    connector: "ELASTIC_READ",
    accessClass: "DATA_READ",
  },
  {
    name: "POSTGRES_READ",
    findingId: required("CERT_PG_FINDING"),
    connector: "POSTGRES_READ",
    accessClass: "DATA_READ",
    credential: {
      username: required("CERT_PG_USER"),
      password: required("CERT_PG_PASSWORD"),
      database: required("CERT_PG_DB"),
    },
  },
  {
    name: "LFI_READ",
    findingId: required("CERT_LFI_FINDING"),
    connector: "LFI_READ",
    accessClass: "DATA_READ",
    file: required("CERT_LFI_FILE"),
  },
  {
    name: "SSH_EXEC",
    findingId: required("CERT_SSH_FINDING"),
    connector: "SSH_EXEC",
    accessClass: "HOST_EXECUTION",
    credential: { username: required("CERT_SSH_USER"), password: required("CERT_SSH_PASSWORD") },
  },
];

function terminal(status) {
  return ["DONE", "CANCELLED", "ERROR", "RECONCILE_REQUIRED", "EXPIRED"].includes(status);
}

async function runCase(test) {
  console.log(`\n[${test.name}] preparing`);
  const prepared = await api("/api/admin/campaigns", {
    method: "POST",
    body: JSON.stringify({
      findingId: test.findingId,
      connector: test.connector,
      resource: test.resource,
      credential: test.credential,
      model: test.model,
      file: test.file,
      privateKey: test.privateKey,
      storeSecrets: true,
      autoReport: false,
      persistence: test.persistence === true,
    }),
  });
  const campaign = prepared.campaign;
  if (!campaign?.id || !/^[a-f0-9]{64}$/.test(campaign.planHash || "")) throw new Error("Preparation returned no exact plan hash");

  console.log(`[${test.name}] prepared ${campaign.operationBudget} operation(s); approving exact hash`);
  await api("/api/admin/campaigns", {
    method: "PUT",
    body: JSON.stringify({ campaignId: campaign.id, planHash: campaign.planHash }),
  });

  const deadline = Date.now() + timeoutMs;
  let current;
  while (Date.now() < deadline) {
    const list = await api("/api/admin/campaigns");
    current = list.campaigns?.find((row) => row.id === campaign.id);
    if (!current) throw new Error("Campaign disappeared from returned list");
    if (terminal(current.status)) break;
    await new Promise((resolve) => setTimeout(resolve, 3_000));
  }
  if (!current || !terminal(current.status)) throw new Error(`Campaign did not settle within ${timeoutMs}ms`);
  if (current.status !== "DONE") throw new Error(`Campaign settled ${current.status}: ${current.error || "no returned error"}`);

  const step = current.steps?.[0];
  const proof = step?.proof;
  if (!step?.runId) throw new Error("DONE campaign has no operator run ID");
  if (!proof) {
    const run = await api(`/api/exploits/runs/${encodeURIComponent(step.runId)}`);
    throw new Error(`No typed access proof. Run outcome=${run.run?.outcome}; evidence=${String(run.run?.evidence || "").slice(0, 500)}`);
  }
  if (proof.accessClass !== test.accessClass) throw new Error(`Proof class ${proof.accessClass}, expected ${test.accessClass}`);

  if (process.env.CERT_COMMANDS === "1" && ["SQLI_RCE", "RAY_EXEC", "JUPYTER_EXEC", "DOCKER_EXEC", "SSH_EXEC"].includes(test.connector)) {
    const command = test.connector === "SQLI_RCE" ? "id; pwd" : "hostname";
    const followed = await api(`/api/admin/campaigns/${encodeURIComponent(campaign.id)}/commands`, {
      method: "POST",
      body: JSON.stringify({ command }),
    });
    if (followed.step?.proof?.accessClass !== "HOST_EXECUTION") throw new Error("Follow-up command did not return HOST_EXECUTION proof");
    console.log(`[${test.name}] COMMAND PASS \`${command}\` step=${followed.step.id}`);
  }

  if (process.env.CERT_SESSIONS === "1") {
    for (const artifact of current.accessArtifacts ?? []) {
      if (artifact.provider !== "wordpress_session" || artifact.status !== "ACTIVE") continue;
      const revealed = await api(`/api/admin/access-artifacts/${encodeURIComponent(artifact.id)}?reveal=1`);
      if (!revealed.artifact?.secret) throw new Error("Retained session reveal returned no secret");
      const verified = await api(`/api/admin/access-artifacts/${encodeURIComponent(artifact.id)}/verify`, { method: "POST" });
      if (!verified.verification?.verified) throw new Error("Retained session did not re-verify");
      console.log(`[${test.name}] SESSION PASS artifact=${artifact.id}`);
    }
  }

  console.log(`[${test.name}] PASS class=${proof.accessClass} operations=${current.operationsUsed}/${current.operationBudget} responseBytes=${current.responseBytesUsed}/${current.responseByteCap} run=${step.runId}`);
  return { name: test.name, proof: proof.accessClass, operations: current.operationsUsed };
}

await api("/api/auth/login", {
  method: "POST",
  body: JSON.stringify({ email: required("CERT_ADMIN_EMAIL"), password: required("CERT_ADMIN_PASSWORD") }),
});

const results = [];
for (const test of cases.filter((item) => only.size === 0 || only.has(item.name))) {
  try {
    results.push(await runCase(test));
  } catch (error) {
    console.error(`[${test.name}] FAIL ${error instanceof Error ? error.message : String(error)}`);
    results.push({ name: test.name, error: true });
  }
}

console.log("\nCertification summary:");
for (const result of results) console.log(`- ${result.name}: ${result.error ? "FAIL" : `PASS (${result.proof})`}`);
if (results.some((result) => result.error) && process.env.CERT_EXPECT_FAIL !== "1") process.exitCode = 1;
if (process.env.CERT_EXPECT_FAIL === "1") console.log("Negative run: failed cases are expected.");
