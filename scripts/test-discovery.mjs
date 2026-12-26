import assert from "node:assert/strict";
import { register } from "node:module";

register(new URL("./ts-alias-loader.mjs", import.meta.url));

// Synthetic fixtures only. No target request, production DB or real credential.
process.env.DATABASE_URL = "file:./prisma/__discovery_unit_never_opened__.db";

const {
  normalizeAsset,
  normalizeHostname,
  parseAssetList,
  dedupeAssetCandidates,
  assetQueryMatches,
  assetToSourceCandidate,
  serviceForPort,
  serviceFromBanner,
} = await import("../src/lib/hunting/assets.ts");
const { hostnamesFromCtRows, discoverDomainAssets } = await import("../src/lib/hunting/passive.ts");
const { presetFor, DORK_PRESETS } = await import("../src/lib/hunting/dork-presets.ts");
const { parseOpenApi, urlsFromSitemap } = await import("../src/lib/scanners/api-inventory.ts");
const {
  parseRegistryCatalog,
  parseRegistryTags,
  parseK8sNames,
  registryRepoPath,
} = await import("../src/lib/scanners/infra-metadata.ts");
const { parseStorageUrl, parseS3Listing, parseGcsListing, parseAzureListing } = await import("../src/lib/scanners/storage.ts");
const {
  jwtRole,
  extractBaasConfigs,
  parseFirebaseKeys,
  parseFirestoreDocuments,
  parseSupabaseTables,
  parseSupabaseRowShape,
} = await import("../src/lib/scanners/baas.ts");
const {
  sstiCanary,
  sstiEvaluated,
  xxeCanary,
  xxeEvaluated,
  protoCanary,
  protoReflected,
  noSqlPair,
  noSqlLikely,
} = await import("../src/lib/scanners/canary.ts");
const { classifyIdorReads } = await import("../src/lib/web/idor.ts");
const { digestText } = await import("../src/lib/digest.ts");

assert.equal(normalizeHostname("https://WWW.Example.com/path"), "example.com");
assert.equal(normalizeHostname("203.0.113.10"), "203.0.113.10");
assert.equal(normalizeHostname("not a host"), null);

const one = normalizeAsset({
  hostname: "https://www.example.com/login",
  port: 27017,
  source: "CT",
  evidence: "certificate name",
});
assert.ok(one);
assert.equal(one.identityKey, "example.com:27017");
assert.equal(one.service, "mongo");
assert.equal(one.protocol, "http");

const two = normalizeAsset({
  hostname: "example.com",
  ip: "203.0.113.10",
  port: 27017,
  source: "INTERNETDB",
  evidence: "internetdb indexed (database)",
});
assert.ok(two);
const deduped = dedupeAssetCandidates([one, two]);
assert.equal(deduped.assets.size, 1, "same host:port must produce one asset");
assert.deepEqual([...deduped.sources.get("example.com:27017")].sort(), ["CT", "INTERNETDB"]);
assert.equal(deduped.assets.get("example.com:27017")?.ip, "203.0.113.10");

const parsed = parseAssetList(
  "https://Example.com/login\ndb.example.com:27017\n203.0.113.10\nexample.com:443\ninvalid host"
);
assert.equal(parsed.length, 3);
assert.equal(parsed.find((c) => c.port === 27017)?.service, "mongo");
assert.equal(parsed.find((c) => c.port === 443)?.source, "MANUAL");

assert.equal(serviceForPort(6379), "redis");
assert.equal(serviceFromBanner(9200, "cpe:/a:elastic:elasticsearch"), "elastic");
assert.equal(serviceFromBanner(12345, "cpe:/a:acme:widget"), "http");

const ct = JSON.stringify([
  { name_value: "www.example.com\napi.example.com", common_name: "example.com" },
  { name_value: "*.example.com" },
  { name_value: "not-example.com" },
  { name_value: "api.example.com" },
]);
assert.deepEqual(hostnamesFromCtRows(ct, "example.com"), ["example.com", "api.example.com"]);

assert.ok(presetFor("mongo-open")?.assetQuery?.ports?.includes(27017));
assert.ok(presetFor("redis-open")?.assetQuery?.services?.includes("redis"));
assert.ok(presetFor("mongo-open")?.sourceQueries?.shodan?.includes("port:27017"));
assert.equal(new Set(DORK_PRESETS.map((p) => p.id)).size, DORK_PRESETS.length);

assert.equal(assetQueryMatches({ service: "mongo", port: 27017 }, { services: ["mongo"], ports: [27017] }), true);
assert.equal(assetQueryMatches({ service: "redis", port: 6379 }, { services: ["mongo"], ports: [27017] }), false);
assert.equal(assetQueryMatches({ service: "redis", port: 6379 }, { ports: [6379] }), true);

const candidate = assetToSourceCandidate({
  id: "asset_test",
  hostname: "db.example.com",
  ip: "203.0.113.10",
  port: 27017,
  protocol: "http",
  service: "mongo",
  banner: "internetdb",
});
assert.ok(candidate);
assert.equal(candidate.source, "ASSET");
assert.equal(candidate.assetId, "asset_test");
assert.equal(candidate.url, "http://db.example.com:27017/");

const ctResponse = new Response(
  JSON.stringify([{ name_value: "www.example.com\napi.example.com", common_name: "example.com" }]),
  { status: 200, headers: { "content-type": "application/json" } }
);
let lookupIp = "";
const passive = await discoverDomainAssets("example.com", {
  fetchImpl: async () => ctResponse,
  resolveImpl: async () => ({ ips: ["203.0.113.10"], hostnames: [] }),
  internetDbImpl: async (ip) => {
    lookupIp = ip;
    return {
      ip,
      ports: [80, 27017],
      hostnames: ["example.com"],
      tags: ["database"],
      vulns: [],
      aiPorts: [],
      cpes: ["cpe:/a:mongodb:mongodb"],
    };
  },
});
assert.equal(lookupIp, "203.0.113.10");
assert.ok(passive.candidates.some((c) => c.port === 27017 && c.service === "mongo"));
assert.ok(passive.candidates.some((c) => c.source === "CT" && c.port === 443));
assert.equal(passive.warnings.length, 0);
assert.equal(passive.stats.resolved, 2);

const failed = await discoverDomainAssets("example.com", {
  fetchImpl: async () => {
    throw new Error("synthetic certificate transparency outage");
  },
  resolveImpl: async () => {
    throw new Error("synthetic no DNS");
  },
  internetDbImpl: async () => null,
});
assert.ok(failed.warnings.some((w) => w.includes("certificate transparency failed")));
assert.ok(failed.candidates.some((c) => c.hostname === "example.com" && c.port === 443));

const openapi = parseOpenApi(
  JSON.stringify({
    openapi: "3.1.0",
    servers: [{ url: "https://api.example.com" }],
    components: { securitySchemes: { bearer: { type: "http" } } },
    paths: { "/v1/users": {}, "/v1/orders/{id}": {} },
  }),
  "/openapi.json"
);
assert.ok(openapi);
assert.deepEqual(openapi.endpoints, ["/v1/users", "/v1/orders/{id}"]);
assert.deepEqual(openapi.auth, ["bearer:http"]);
assert.deepEqual(openapi.servers, ["https://api.example.com"]);
assert.equal(parseOpenApi("<html>login</html>", "/openapi.json"), null);
assert.equal(parseOpenApi(JSON.stringify({ paths: {} }), "/swagger.json"), null);
assert.deepEqual(
  urlsFromSitemap("<urlset><url><loc>https://example.com/a</loc></url><url><loc>https://example.com/b</loc></url></urlset>"),
  ["https://example.com/a", "https://example.com/b"]
);
assert.deepEqual(urlsFromSitemap("<html>not a sitemap</html>"), []);

assert.deepEqual(
  parseRegistryCatalog(JSON.stringify({ repositories: ["app/api", "db", "app/api", "x"] })),
  ["app/api", "db", "app/api", "x"]
);
assert.deepEqual(parseRegistryCatalog("<html>login</html>"), []);
assert.deepEqual(parseRegistryCatalog(JSON.stringify({ repositories: [] })), []);
assert.deepEqual(parseRegistryTags(JSON.stringify({ name: "app/api", tags: ["latest", "v1"] })), ["latest", "v1"]);
assert.deepEqual(parseRegistryTags(JSON.stringify({ tags: null })), []);
assert.equal(registryRepoPath("team/app/api"), "team/app/api");
assert.equal(registryRepoPath("team/app name"), "team/app%20name");
assert.deepEqual(
  parseK8sNames(
    JSON.stringify({ kind: "NamespaceList", items: [{ metadata: { name: "default" } }, { metadata: { name: "prod" } }] })
  ),
  ["default", "prod"]
);
assert.deepEqual(parseK8sNames(JSON.stringify({ kind: "PodList", items: [{ metadata: {} }] })), []);
assert.deepEqual(parseK8sNames("<html>unauthorized</html>"), []);

const s3 = parseStorageUrl("https://my-loot.s3.us-east-1.amazonaws.com");
assert.equal(s3?.provider, "S3");
assert.equal(s3?.bucket, "my-loot");
assert.ok(s3?.listingUrl.includes("list-type=2"));
const s3path = parseStorageUrl("https://s3.amazonaws.com/my-loot");
assert.equal(s3path?.bucket, "my-loot");
const gcs = parseStorageUrl("https://storage.googleapis.com/my-loot");
assert.equal(gcs?.provider, "GCS");
assert.ok(gcs?.listingUrl.includes("maxResults=20"));
const azure = parseStorageUrl("https://acct.blob.core.windows.net/container");
assert.equal(azure?.provider, "AZURE");
assert.ok(azure?.listingUrl.includes("comp=list"));
assert.equal(parseStorageUrl("https://example.com/bucket"), null);
assert.equal(parseStorageUrl("https://s3.amazonaws.com/INVALID_BUCKET"), null);

const s3Listing = parseS3Listing(
  "<ListBucketResult><IsTruncated>true</IsTruncated><Contents><Key>backups/db.sql</Key><Size>42</Size></Contents></ListBucketResult>"
);
assert.deepEqual(s3Listing?.keys, [{ name: "backups/db.sql", size: 42 }]);
assert.equal(s3Listing?.truncated, true);
assert.equal(parseS3Listing("<html>denied</html>"), null);
const gcsListing = parseGcsListing(
  JSON.stringify({ items: [{ name: "customers.csv", size: "128" }, { name: "config.json" }] })
);
assert.deepEqual(gcsListing?.keys, [{ name: "customers.csv", size: 128 }, { name: "config.json", size: null }]);
assert.equal(parseGcsListing("{}"), null);
assert.deepEqual(parseGcsListing(JSON.stringify({ kind: "storage#objects" }))?.keys, []);
const azureListing = parseAzureListing(
  "<EnumerationResults><Blobs><Blob><Name>dump.sql</Name><Content-Length>64</Content-Length></Blob></Blobs></EnumerationResults>"
);
assert.deepEqual(azureListing?.keys, [{ name: "dump.sql", size: 64 }]);
assert.equal(parseAzureListing("<html>denied</html>"), null);

const anonJwt = `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify({ role: "anon" })).toString("base64url")}.c2lnbmF0dXJlY2FuYXJ5`;
const serviceJwt = `eyJhbGciOiJIUzI1NiJ9.${Buffer.from(JSON.stringify({ role: "service_role" })).toString("base64url")}.c2lnbmF0dXJlY2FuYXJ5`;
assert.equal(jwtRole(anonJwt), "anon");
assert.equal(jwtRole(serviceJwt), "service_role");
assert.equal(jwtRole("not-a-jwt"), null);
const baas = extractBaasConfigs(
  [
    `const firebaseConfig = { projectId: "demo-project", databaseURL: "https://demo-project.firebaseio.com", authDomain: "demo-project.firebaseapp.com" };`,
    `const supabaseUrl = "https://abcdefgh.supabase.co"; const key = "${anonJwt}";`,
  ],
  new URL("https://app.example.com")
);
assert.equal(baas.length, 2);
assert.equal(baas[0]?.firebase?.projectId, "demo-project");
assert.equal(baas[1]?.supabase?.anonKey, anonJwt);
const noService = extractBaasConfigs([`https://zzzzzzzz.supabase.co "${serviceJwt}"`], new URL("https://app.example.com"));
assert.equal(noService[0]?.supabase?.anonKey, undefined);
assert.deepEqual(parseFirebaseKeys(JSON.stringify({ users: { a: 1 }, sessions: true })), ["users", "sessions"]);
assert.deepEqual(parseFirebaseKeys("[]"), []);
assert.deepEqual(
  parseFirestoreDocuments(JSON.stringify({ documents: [{ name: "projects/demo/databases/(default)/documents/users/1" }] })),
  ["projects/demo/databases/(default)/documents/users/1"]
);
assert.deepEqual(parseSupabaseTables(JSON.stringify({ definitions: { users: {}, orders: {} } })), ["users", "orders"]);
assert.deepEqual(parseSupabaseTables(JSON.stringify({ paths: { "/users": {}, "/orders": {} } })), ["users", "orders"]);
assert.deepEqual(parseSupabaseRowShape(JSON.stringify([{ id: 1, email: "masked", created_at: "x" }])), ["id", "email", "created_at"]);
assert.equal(parseSupabaseRowShape("[]"), null);

const ssti = sstiCanary(1000);
assert.equal(ssti.products[0], "7000");
assert.ok(ssti.payload.includes("1000*7"));
assert.equal(sstiEvaluated("rendered: 7000", ssti), true);
assert.equal(sstiEvaluated("literal {{1000*7}}", ssti), false);
const xxe = xxeCanary("vsxxe-test");
assert.ok(xxe.xml.includes("<!ENTITY vscanary \"vsxxe-test\">"));
assert.ok(!xxe.xml.includes("SYSTEM"));
assert.equal(xxeEvaluated("expanded vsxxe-test", xxe), true);
assert.equal(xxeEvaluated("literal &vscanary;", xxe), false);
const proto = protoCanary("vspp-test");
assert.equal(protoReflected("marker vspp-test", proto, "baseline"), true);
assert.equal(protoReflected("baseline", proto, "baseline"), false);
const nosql = noSqlPair("vsnosql-test");
assert.equal(nosql.neKey, "$ne");
assert.equal(noSqlLikely(1000, 500, 600, 200, 200), true);
assert.equal(noSqlLikely(1000, 900, 600, 200, 200), false);

const objects = [{ id: "a", owner: 0 }, { id: "b", owner: 1 }];
const cross = classifyIdorReads(
  [
    { id: "a", owner: 0, status: 200, bytes: 10, hash: "same" },
    { id: "b", owner: 0, status: 200, bytes: 10, hash: "same-b" },
    { id: "a", owner: 1, status: 200, bytes: 10, hash: "same" },
    { id: "b", owner: 1, status: 200, bytes: 10, hash: "same-b" },
  ],
  objects
);
assert.equal(cross.controlPassed, true);
assert.equal(cross.crossSame, 2);
assert.equal(cross.verdicts.every((v) => v.verdict === "CROSS_SAME_BODY"), true);
const isolated = classifyIdorReads(
  [
    { id: "a", owner: 0, status: 200, bytes: 10, hash: "owner-a" },
    { id: "b", owner: 0, status: 401, bytes: 0, hash: "denied" },
    { id: "a", owner: 1, status: 403, bytes: 0, hash: "denied-a" },
    { id: "b", owner: 1, status: 200, bytes: 10, hash: "owner-b" },
  ],
  objects
);
assert.equal(isolated.controlPassed, true);
assert.equal(isolated.blocked, 2);
assert.equal(isolated.crossSame, 0);
const noControl = classifyIdorReads(
  [
    { id: "a", owner: 0, status: 302, bytes: 0, hash: "x" },
    { id: "b", owner: 0, status: 200, bytes: 10, hash: "b0" },
    { id: "a", owner: 1, status: 200, bytes: 10, hash: "a" },
    { id: "b", owner: 1, status: 200, bytes: 10, hash: "b1" },
  ],
  objects
);
assert.equal(noControl.controlPassed, false);
const different = classifyIdorReads(
  [
    { id: "a", owner: 0, status: 200, bytes: 10, hash: "a0" },
    { id: "b", owner: 0, status: 200, bytes: 10, hash: "b0" },
    { id: "a", owner: 1, status: 200, bytes: 10, hash: "a1" },
    { id: "b", owner: 1, status: 200, bytes: 10, hash: "b1" },
  ],
  objects
);
assert.equal(different.crossDifferent, 2);
assert.equal(different.crossSame, 0);

const digest = digestText({
  since: new Date("2026-12-04T00:00:00Z"),
  reads: [{ id: "r1", kind: "SQLI", target: "db.example.com", outcome: "DATA_ACCESSED", scanId: "scan1" }],
  dumps: [{ id: "d1", kind: "SQL", profile: "CREDENTIALS_ONLY", target: "db.example.com", status: "DONE", totalRows: 10, credentialRows: 2, scanId: "scan1" }],
  wallets: [{ provider: "Ethereum", address: "0xabc", balance: "0.5" }],
  failures: [{ id: "f1", kind: "LFI", target: "app.example.com", scanId: "scan2" }],
});
assert.ok(digest.includes("Verified data/code reads"));
assert.ok(digest.includes("/app/scans/scan1"));
assert.ok(digest.includes("/app/loot"));
assert.ok(digest.includes("0.5"));
assert.ok(digest.includes("Failed runs"));
assert.ok(digestText({ since: new Date(), reads: [], dumps: [], wallets: [], failures: [] }).includes("No high-signal"));

console.log("discovery unit tests passed");
