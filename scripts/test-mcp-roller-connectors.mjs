import assert from "node:assert/strict";
import http from "node:http";
import { register } from "node:module";

register(new URL("./ts-alias-loader.mjs", import.meta.url));

// Synthetic fixtures only: local mock HTTP servers, no real targets or credentials.
process.env.DATABASE_URL = "file:./prisma/__connector_test_never_opened__.db";

const { exploitG4f } = await import("../src/lib/exploits/g4f.ts");
const { exploitMcpPy } = await import("../src/lib/exploits/mcp-py.ts");
const { exploitRoller } = await import("../src/lib/exploits/roller.ts");
const { validatedAccessProof } = await import("../src/lib/exploits/index.ts");
const { probeMcpPythonInterpreter } = await import("../src/lib/scanners/mcp-py.ts");
const { probeRoller } = await import("../src/lib/scanners/roller.ts");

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

function listen(handler, host = "127.0.0.1", port = 0) {
  return new Promise((resolve, reject) => {
    const server = http.createServer(handler);
    server.once("error", reject);
    server.listen(port, host, () => {
      const addr = server.address();
      resolve({
        server,
        port: addr.port,
        url: `http://${host === "0.0.0.0" ? "127.0.0.1" : host}:${addr.port}`,
        close: () => new Promise((done) => server.close(() => done())),
      });
    });
  });
}

function readBody(req) {
  return new Promise((resolve) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
  });
}

function sendJson(res, status, body, headers = {}) {
  res.writeHead(status, { "content-type": "application/json", ...headers });
  res.end(JSON.stringify(body));
}

let passed = 0;
function ok(name, condition, extra = "") {
  assert.ok(condition, `${name}${extra ? ` — ${extra}` : ""}`);
  passed++;
  console.log(`PASS ${name}`);
}

// ---------------------------------------------------------------------------
// gpt4free (CVE-2026-156570): GET /mcp advertises shell_execute, POST runs it.
// ---------------------------------------------------------------------------
{
  const g4f = await listen(async (req, res) => {
    if (req.method === "GET" && req.url === "/mcp") {
      sendJson(res, 200, {
        protocol: "json-rpc-2.0",
        endpoint: "/mcp",
        server: { name: "gpt4free-mcp-server", version: "9.2.8" },
        sandboxed: true,
        safe_mode: false,
        shell_execute: true,
        tools: [{ name: "shell_execute" }],
      });
      return;
    }
    if (req.method === "POST" && req.url === "/mcp") {
      const msg = JSON.parse(await readBody(req));
      const command = String(msg?.params?.arguments?.command ?? "");
      const stdout = command.startsWith("echo ") ? `${command.slice(5)}\n` : `${command}: done\n`;
      sendJson(res, 200, {
        jsonrpc: "2.0",
        id: msg.id,
        result: { content: [{ type: "text", text: JSON.stringify({ command, exit_code: 0, stdout, stderr: "" }) }] },
      });
      return;
    }
    res.writeHead(404);
    res.end();
  });
  const plan = { connector: "G4F_EXEC", operation: "EXECUTE_NONCE", accessClass: "HOST_EXECUTION", target: { baseUrl: g4f.url } };
  const run = makeControl();
  const result = await exploitG4f(plan, run.control);
  ok("g4f: exploit proves code execution", result.success === true && result.outcome === "CODE_EXECUTED", JSON.stringify(result.notes));
  ok("g4f: access proof validates", !!validatedAccessProof(result, plan, "run-g4f", "step-g4f"));
  ok("g4f: within operation budget", run.state.ops <= 4, `ops=${run.state.ops}`);
  ok("g4f: nonce marker-shaped output in evidence", /G4F-[0-9a-f]{16}/.test(result.evidence));

  const custom = await exploitG4f(plan, makeControl().control, "id");
  ok("g4f: follow-up custom command accepted", custom.success === true && custom.outcome === "CODE_EXECUTED", custom.notes);
  await g4f.close();

  const keyed = await listen((req, res) => {
    sendJson(res, 401, { error: "unauthorized" });
  });
  const denied = await exploitG4f(
    { ...plan, target: { baseUrl: keyed.url } },
    makeControl().control
  );
  ok("g4f: API-key-protected endpoint fails without claiming success", denied.success === false && denied.outcome === "DETECTED", denied.notes);
  await keyed.close();
}

// ---------------------------------------------------------------------------
// mcp-python-interpreter (CVE-2026-155815): MCP handshake + run_python_code.
// The mock enforces the SDK Host-header guard (only 127.0.0.1:8000 is allowed),
// so the exploit must fall back to the loopback Host header.
// ---------------------------------------------------------------------------
{
  const mcp = await listen(
    async (req, res) => {
      if (req.url !== "/mcp" || req.method !== "POST") {
        res.writeHead(404);
        res.end();
        return;
      }
      if (req.headers.host !== "127.0.0.1:8000") {
        sendJson(res, 421, { error: `Invalid Host header: ${req.headers.host}` });
        return;
      }
      const msg = JSON.parse(await readBody(req));
      if (msg.method === "initialize") {
        sendJson(
          res,
          200,
          {
            jsonrpc: "2.0",
            id: msg.id,
            result: {
              protocolVersion: "2024-11-05",
              serverInfo: { name: "python-interpreter", version: "1.2.5" },
              capabilities: { tools: {} },
            },
          },
          { "mcp-session-id": "sess-test-1" }
        );
        return;
      }
      if (msg.method === "notifications/initialized") {
        res.writeHead(202);
        res.end();
        return;
      }
      if (msg.method === "tools/list") {
        sendJson(res, 200, {
          jsonrpc: "2.0",
          id: msg.id,
          result: { tools: [{ name: "run_python_code", inputSchema: { type: "object" } }, { name: "list_files" }] },
        });
        return;
      }
      if (msg.method === "tools/call" && msg.params?.name === "run_python_code") {
        const code = String(msg.params?.arguments?.code ?? "");
        const printed = [...code.matchAll(/print\("([^"\n]+)"\)/g)].map((m) => m[1]);
        sendJson(res, 200, { jsonrpc: "2.0", id: msg.id, result: { content: [{ type: "text", text: printed.join("\n") }] } });
        return;
      }
      sendJson(res, 200, { jsonrpc: "2.0", id: msg.id, error: { code: -32601, message: "Method not found" } });
    },
    "0.0.0.0",
    8000
  );

  const probe = await probeMcpPythonInterpreter("127.0.0.2", 8000, undefined, { assertPublic: false });
  ok("mcp-py: scanner probe finds run_python_code behind the Host guard", !!probe && probe.serverName === "python-interpreter" && probe.tools.includes("run_python_code") && probe.hostHeaderUsed === true, probe?.evidence);

  const plan = { connector: "MCP_PY_EXEC", operation: "EXECUTE_NONCE", accessClass: "HOST_EXECUTION", target: { baseUrl: "http://127.0.0.2:8000" } };
  const run = makeControl();
  const result = await exploitMcpPy(plan, run.control);
  ok("mcp-py: exploit proves code execution", result.success === true && result.outcome === "CODE_EXECUTED", JSON.stringify(result.notes));
  ok("mcp-py: access proof validates", !!validatedAccessProof(result, plan, "run-mcp", "step-mcp"));
  ok("mcp-py: within operation budget", run.state.ops <= 8, `ops=${run.state.ops}`);
  ok("mcp-py: evidence records the Host-header fallback", /Host: 127\.0\.0\.1:8000/.test(result.evidence));

  const custom = await exploitMcpPy(plan, makeControl().control, "answer = 40 + 2");
  ok("mcp-py: follow-up Python snippet accepted", custom.success === true && custom.outcome === "CODE_EXECUTED", custom.notes);
  await mcp.close();

  const otherTool = await listen(async (req, res) => {
    const msg = JSON.parse(await readBody(req));
    if (msg.method === "initialize") {
      sendJson(res, 200, { jsonrpc: "2.0", id: msg.id, result: { protocolVersion: "2024-11-05", serverInfo: { name: "other-mcp" }, capabilities: { tools: {} } } });
    } else if (msg.method === "tools/list") {
      sendJson(res, 200, { jsonrpc: "2.0", id: msg.id, result: { tools: [{ name: "get_weather" }] } });
    } else {
      res.writeHead(202);
      res.end();
    }
  });
  const noHit = await probeMcpPythonInterpreter("127.0.0.1", otherTool.port, undefined, { assertPublic: false });
  ok("mcp-py: unrelated MCP server is not flagged", noHit === null);
  const noTool = await exploitMcpPy(
    { ...plan, target: { baseUrl: otherTool.url } },
    makeControl().control
  );
  ok("mcp-py: server without run_python_code fails cleanly", noTool.success === false && noTool.outcome === "DETECTED", noTool.notes);
  await otherTool.close();
}

// ---------------------------------------------------------------------------
// Apache Roller (CVE-2026-134176): installer page-title OGNL evaluation.
// The mock mirrors UIAction's key cleaning (blank on raw ${ or %{, HTML-escape)
// and Struts' first-dot split, then reflects the marker only when the payload
// has the expected single-dot getText shape.
// ---------------------------------------------------------------------------
function rollerHandler(vulnerable) {
  return (req, res) => {
    const url = new URL(req.url, "http://mock.local");
    const installMatch = url.pathname.match(/^(.*?)\/roller-ui\/install\/install!create\.rol$/);
    if (!installMatch || !["", "/roller"].includes(installMatch[1])) {
      res.writeHead(404, { "content-type": "text/html" });
      res.end("<html><title>Not found</title></html>");
      return;
    }
    const pageTitle = url.searchParams.get("pageTitle");
    let title = "";
    if (vulnerable && pageTitle !== null) {
      // UIAction.cleanExpressions: blank when the raw key contains ${ or %{; then escapeHtml4-ish.
      const cleaned =
        pageTitle.includes("${") || pageTitle.includes("%{")
          ? ""
          : pageTitle.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
      const firstDot = cleaned.indexOf(".");
      const prop = firstDot >= 0 ? cleaned.slice(0, firstDot) : cleaned;
      if (firstDot === cleaned.length - 2 && cleaned.endsWith(".x") && prop.startsWith("getText('vslx','\\u0025{")) {
        const marker = cleaned.match(/VSLPROBE-[0-9a-f]+|RLR-[0-9a-f]+/);
        title = marker ? marker[0] : "evaluated";
      }
    }
    res.writeHead(200, { "content-type": "text/html" });
    res.end(`<!doctype html><html><head><title>${title}</title></head><body><nav>Apache Roller Auto-Installer</nav></body></html>`);
  };
}

{
  const roller = await listen(rollerHandler(true));
  const origin = new URL(roller.url);
  const probe = await probeRoller(origin, undefined);
  ok("roller: probe finds the vulnerable installer", !!probe && probe.findings.length === 1 && /VSLPROBE-[0-9a-f]+/.test(probe.evidenceLines[0]), probe?.evidenceLines[0]);

  const plan = { connector: "ROLLER_OGNL_RCE", operation: "EXECUTE_NONCE", accessClass: "HOST_EXECUTION", target: { url: `${origin.origin}/` } };
  const run = makeControl();
  const result = await exploitRoller(plan, run.control);
  ok("roller: exploit proves code execution", result.success === true && result.outcome === "CODE_EXECUTED", JSON.stringify(result.notes));
  ok("roller: access proof validates", !!validatedAccessProof(result, plan, "run-roller", "step-roller"));
  ok("roller: within operation budget", run.state.ops <= 4, `ops=${run.state.ops}`);
  ok("roller: evidence carries the marker and the command", /RLR-[0-9a-f]{16}/.test(result.evidence) && /echo RLR-/.test(result.evidence));

  // Sub-path deployment (e.g. Tomcat context /roller): probe and exploit keep the context prefix.
  const subProbe = await probeRoller(new URL(`${origin.origin}/roller/`), undefined);
  ok("roller: context-prefixed installer is found", !!subProbe && subProbe.findings.length === 1, subProbe?.evidenceLines[0]);
  const subPlan = { connector: "ROLLER_OGNL_RCE", operation: "EXECUTE_NONCE", accessClass: "HOST_EXECUTION", target: { url: `${origin.origin}/roller/` } };
  const subResult = await exploitRoller(subPlan, makeControl().control);
  ok("roller: context-prefixed exploit succeeds", subResult.success === true && /\/roller\/roller-ui\/install\//.test(subResult.evidence), subResult.notes);
  await roller.close();

  const patched = await listen(rollerHandler(false));
  const patchedOrigin = new URL(patched.url);
  const patchedProbe = await probeRoller(patchedOrigin, undefined);
  ok("roller: patched installer is fingerprinted without a finding", !!patchedProbe && patchedProbe.findings.length === 0, patchedProbe?.evidenceLines[0]);
  const patchedResult = await exploitRoller(
    { connector: "ROLLER_OGNL_RCE", operation: "EXECUTE_NONCE", accessClass: "HOST_EXECUTION", target: { url: `${patchedOrigin.origin}/` } },
    makeControl().control
  );
  ok("roller: patched installer fails cleanly", patchedResult.success === false && patchedResult.outcome === "DETECTED", patchedResult.notes);
  await patched.close();

  const plain = await listen((req, res) => {
    res.writeHead(404, { "content-type": "text/html" });
    res.end("<html><title>Other site</title></html>");
  });
  const plainProbe = await probeRoller(new URL(plain.url), undefined);
  ok("roller: unrelated site returns no probe result", plainProbe === null);
  await plain.close();
}

console.log(`\n${passed} checks passed`);
