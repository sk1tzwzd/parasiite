import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import { register } from "node:module";

register(new URL("./ts-alias-loader.mjs", import.meta.url));

// Synthetic fixtures only: local mock servers, no real targets or credentials.
process.env.DATABASE_URL = "file:./prisma/__connector_test_never_opened__.db";

const { exploitWebmin } = await import("../src/lib/exploits/webmin.ts");
const { exploitDaptin } = await import("../src/lib/exploits/daptin.ts");
const { validatedAccessProof } = await import("../src/lib/exploits/index.ts");
const { candidatePlan } = await import("../src/lib/campaigns/connectors.ts");
const { probeWebmin } = await import("../src/lib/scanners/webmin.ts");
const { probeDaptin, probeDaptinHttp, probeOlric } = await import("../src/lib/scanners/daptin.ts");

function makeControl() {
  const controller = new AbortController();
  const state = { ops: 0, bytes: 0 };
  return {
    state,
    control: {
      signal: controller.signal,
      beforeOperation: async () => {
        state.ops++;
      },
      accountResponseBytes: async (bytes) => {
        state.bytes += bytes;
      },
    },
  };
}

function listenHttp(handler, host = "127.0.0.1", port = 0) {
  return new Promise((resolve, reject) => {
    const server = http.createServer(handler);
    server.once("error", reject);
    server.listen(port, host, () => {
      const addr = server.address();
      resolve({
        port: addr.port,
        url: `http://${host}:${addr.port}`,
        close: () => new Promise((done) => server.close(() => done())),
      });
    });
  });
}

let passed = 0;
function ok(name, condition, extra = "") {
  assert.ok(condition, `${name}${extra ? ` — ${extra}` : ""}`);
  passed++;
  console.log(`PASS ${name}`);
}

function escapeHtml(text) {
  return text.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
}

// ---------------------------------------------------------------------------
// Webmin (CVE-2026-156569).
// Mock mirrors miniserv: unauthenticated `/` redirects to pam_login.cgi when
// pam_conv is on, the PAM login creates a 32-hex sid when the answer contains
// whitespace (`root x`), and /shell/index.cgi only runs commands with that sid.
// ---------------------------------------------------------------------------
function webminHandler({ vuln = true, pamConv = true, version = "2.680" } = {}) {
  const sid = "0123456789abcdef0123456789abcdef";
  return async (req, res) => {
    const url = new URL(req.url, "http://mock.local");
    res.setHeader("Server", `MiniServ/${version}`);
    if (url.pathname === "/") {
      res.writeHead(302, {
        Location: pamConv ? "/pam_login.cgi?initial=1&question=Username" : "/session_login.cgi?page=%2F",
      });
      res.end();
      return;
    }
    if (url.pathname === "/pam_login.cgi") {
      const answer = url.searchParams.get("answer") ?? "";
      const words = answer.split(" ");
      if (vuln && words.length >= 2 && words[0] === "root") {
        if (!/(?:^|;\s*)testing=1/.test(req.headers.cookie ?? "") && url.searchParams.get("notestingcookie") !== "1") {
          res.writeHead(500, { "content-type": "text/html" });
          res.end("Cache issue or no cookies support");
          return;
        }
        res.writeHead(302, { Location: "/", "Set-Cookie": `sid=${sid}; path=/; httpOnly` });
        res.end();
        return;
      }
      res.writeHead(401, { "content-type": "text/html" });
      res.end("<html><body>Invalid username</body></html>");
      return;
    }
    if (url.pathname === "/shell/index.cgi") {
      if (!new RegExp(`(?:^|;\\s*)sid=${sid}`).test(req.headers.cookie ?? "")) {
        res.writeHead(302, { Location: "/session_login.cgi" });
        res.end();
        return;
      }
      const cmd = url.searchParams.get("cmd") ?? "";
      let out;
      if (cmd.startsWith("echo VSLW-$(echo ") && cmd.endsWith(")")) {
        out = `VSLW-${cmd.slice("echo VSLW-$(echo ".length, -1)}\n`;
      } else {
        out = `${cmd}\n`;
      }
      res.writeHead(200, { "content-type": "text/html" });
      res.end(`<html><body><pre><b>&gt; ${escapeHtml(cmd)}</b>\n${escapeHtml(out)}</pre></body></html>`);
      return;
    }
    res.writeHead(404);
    res.end();
  };
}

{
  const webmin = await listenHttp(webminHandler({}));
  const probe = await probeWebmin("127.0.0.1", webmin.port);
  ok("webmin: probe finds PAM conversation login on <= 2.680", !!probe && probe.pamConversation && probe.version === "2.680" && probe.findings.length === 1, probe?.evidenceLines[0]);
  const finding = probe.findings[0];
  ok("webmin: finding names the CVE and requires pamany confirmation", /CVE-2026-156569/.test(finding.title) && /pamany/.test(finding.description));
  const plan = candidatePlan("WEBMIN_PAM_RCE", { title: finding.title, description: finding.description, evidence: finding.evidence });
  ok("webmin: candidate plan targets the Webmin origin", !!plan && plan.connector === "WEBMIN_PAM_RCE" && plan.target.baseUrl === `http://127.0.0.1:${webmin.port}`, JSON.stringify(plan));

  const run = makeControl();
  const result = await exploitWebmin(plan, run.control);
  ok("webmin: exploit proves root session + code execution", result.success === true && result.outcome === "CODE_EXECUTED", JSON.stringify(result.notes));
  ok("webmin: access proof validates", !!validatedAccessProof(result, plan, "run-webmin", "step-webmin"));
  ok("webmin: within operation budget", run.state.ops <= 4, `ops=${run.state.ops}`);
  ok("webmin: sid cookie retained as encrypted artifact and not printed", result.accessArtifact?.provider === "webmin_session" && result.accessArtifact.secret === "sid=0123456789abcdef0123456789abcdef" && !result.evidence.includes("0123456789abcdef0123456789abcdef"));
  ok("webmin: evidence shows the whitespace username bypass and nonce output", /answer=root%20x/.test(result.evidence) && /VSLW-[0-9a-f]{16}/.test(result.evidence));

  const custom = await exploitWebmin(plan, makeControl().control, "id");
  ok("webmin: follow-up shell command accepted", custom.success === true && custom.outcome === "CODE_EXECUTED", custom.notes);
  await webmin.close();

  const noPam = await listenHttp(webminHandler({ pamConv: false }));
  const noPamProbe = await probeWebmin("127.0.0.1", noPam.port);
  ok("webmin: session-login-only server is not flagged", !!noPamProbe && !noPamProbe.pamConversation && noPamProbe.findings.length === 0, noPamProbe?.evidenceLines[0]);
  await noPam.close();

  const patched = await listenHttp(webminHandler({ version: "2.690" }));
  const patchedProbe = await probeWebmin("127.0.0.1", patched.port);
  ok("webmin: version above 2.680 is not flagged", !!patchedProbe && patchedProbe.findings.length === 0 && /not affected/.test(patchedProbe.evidenceLines[0]), patchedProbe?.evidenceLines[0]);
  await patched.close();

  const safe = await listenHttp(webminHandler({ vuln: false }));
  const safeProbe = await probeWebmin("127.0.0.1", safe.port);
  const safePlan = candidatePlan("WEBMIN_PAM_RCE", { title: safeProbe.findings[0].title, description: safeProbe.findings[0].description, evidence: safeProbe.findings[0].evidence });
  const safeResult = await exploitWebmin(safePlan, makeControl().control);
  ok("webmin: non-vulnerable pam_login fails without claiming success", safeResult.success === false && safeResult.outcome === "DETECTED", safeResult.notes);
  await safe.close();

  const other = await listenHttp((req, res) => {
    res.writeHead(404, { "content-type": "text/html" });
    res.end("<html><title>Other</title></html>");
  });
  ok("webmin: unrelated HTTP server returns no probe result", (await probeWebmin("127.0.0.1", other.port)) === null);
  await other.close();
}

// ---------------------------------------------------------------------------
// Daptin (CVE-2026-156554): mock Olric RESP listener + Daptin /openapi.yaml.
// ---------------------------------------------------------------------------
function parseRespCommand(buf) {
  if (buf.length === 0 || buf[0] !== 0x2a) return null;
  const firstNl = buf.indexOf("\r\n");
  if (firstNl < 0) return null;
  const argc = Number(buf.subarray(1, firstNl).toString("ascii"));
  const args = [];
  let offset = firstNl + 2;
  for (let i = 0; i < argc; i++) {
    const nl = buf.indexOf("\r\n", offset);
    if (nl < 0) return null;
    if (buf[offset] !== 0x24) return null;
    const len = Number(buf.subarray(offset + 1, nl).toString("ascii"));
    const start = nl + 2;
    if (buf.length < start + len + 2) return null;
    args.push(buf.subarray(start, start + len));
    offset = start + len + 2;
  }
  return { args, rest: buf.subarray(offset) };
}

function listenResp(store, seed = {}) {
  for (const [k, v] of Object.entries(seed)) store.set(k, Buffer.from(v, "latin1"));
  return new Promise((resolve, reject) => {
    const server = net.createServer((socket) => {
      let buf = Buffer.alloc(0);
      socket.on("data", (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        for (;;) {
          const parsed = parseRespCommand(buf);
          if (!parsed) break;
          buf = parsed.rest;
          const [cmdRaw, ...rest] = parsed.args;
          const cmd = cmdRaw.toString("utf8").toLowerCase();
          const arg = (i) => rest[i]?.toString("utf8") ?? "";
          if (cmd === "ping") {
            socket.write(`+${rest.length ? arg(0) : "PONG"}\r\n`);
          } else if (cmd === "dm.put") {
            store.set(`${arg(0)}\u0000${arg(1)}`, Buffer.from(rest[2] ?? []));
            socket.write("+OK\r\n");
          } else if (cmd === "dm.get") {
            const value = store.get(`${arg(0)}\u0000${arg(1)}`);
            if (!value) socket.write("-KEYNOTFOUND key not found\r\n");
            else socket.write(Buffer.concat([Buffer.from(`$${value.length}\r\n`), value, Buffer.from("\r\n")]));
          } else if (cmd === "dm.del") {
            let deleted = 0;
            for (let i = 1; i < rest.length; i++) {
              if (store.delete(`${arg(0)}\u0000${arg(i)}`)) deleted++;
            }
            socket.write(`:${deleted}\r\n`);
          } else {
            socket.write(`-ERR unknown command ${cmd}\r\n`);
          }
        }
      });
      socket.on("error", () => {});
    });
    server.once("error", reject);
    server.listen(7080, "127.0.0.1", () => {
      resolve({
        port: 7080,
        close: () => new Promise((done) => server.close(() => done())),
      });
    });
  });
}

{
  const store = new Map();
  // Seed the admin map cache the way Daptin's GetAdminReferenceIdWithTransaction stores it: 16-byte uuid + 0x01.
  const adminUuid = "01a29e23effe70d8843242df3a9c7578";
  const olric = await listenResp(store, { "default-cache\u0000administrator_reference_id": Buffer.concat([Buffer.from(adminUuid, "hex"), Buffer.from([1])]).toString("latin1") });
  const daptin = await listenHttp((req, res) => {
    if (req.url === "/openapi.yaml") {
      res.writeHead(200, { "content-type": "application/yaml" });
      res.end("openapi: 3.0.0\ninfo:\n  title: Daptin API endpoint\n  version: 1.0.0\n");
      return;
    }
    res.writeHead(404);
    res.end();
  }, "127.0.0.1", 8080);

  ok("daptin: HTTP fingerprint requires the OpenAPI title", (await probeDaptinHttp("127.0.0.1", 8080)).ok === true);
  const olricProbe = await probeOlric("127.0.0.1", 7080);
  ok("daptin: Olric RESP probe requires PING + DMap command", !!olricProbe && olricProbe.port === 7080, olricProbe?.evidence);

  const probe = await probeDaptin("127.0.0.1", new Set([8080]));
  ok("daptin: probe finds Daptin on 8080 + Olric on HTTP-1000 (7080)", !!probe && probe.findings.length === 1 && /tcp 127\.0\.0\.1:7080/.test(probe.evidenceLines[0]), probe?.evidenceLines[0]);
  const finding = probe.findings[0];
  const plan = candidatePlan("DAPTIN_OLRIC_CACHE", { title: finding.title, description: finding.description, evidence: finding.evidence });
  ok("daptin: candidate plan keeps the Olric port from evidence", !!plan && plan.connector === "DAPTIN_OLRIC_CACHE" && plan.target.olricPort === 7080 && plan.target.baseUrl === "http://127.0.0.1:8080", JSON.stringify(plan));

  const run = makeControl();
  const result = await exploitDaptin(plan, run.control);
  ok("daptin: exploit proves unauthenticated cache write/read/delete", result.success === true && result.outcome === "DATA_ACCESSED", JSON.stringify(result.notes));
  ok("daptin: access proof validates with SERVICE_ACCESS", !!validatedAccessProof(result, plan, "run-daptin", "step-daptin"));
  ok("daptin: within operation budget", run.state.ops <= 6, `ops=${run.state.ops}`);
  ok("daptin: cached admin map entry read and nonce cleaned up", /01a29e23-effe-70d8-8432-42df3a9c7578/.test(result.evidence) && /DEL default-cache vsl-proof-[0-9a-f]{16} → :1/.test(result.evidence));
  ok("daptin: own proof key was deleted from default-cache", [...store.keys()].filter((k) => k.startsWith("default-cache\u0000vsl-proof-")).length === 0);
  ok("daptin: real Daptin cache entries untouched", store.has("default-cache\u0000administrator_reference_id"));
  await daptin.close();
  await olric.close();
}

console.log(`\n${passed} checks passed`);
