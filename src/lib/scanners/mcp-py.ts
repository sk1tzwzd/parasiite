/**
 * mcp-python-interpreter (CVE-2026-155815) — unauthenticated MCP HTTP probe.
 *
 * Versions 1.2.4–1.2.5 expose the MCP `run_python_code` tool (eval/exec with
 * full builtins) over the streamable-HTTP transport on 0.0.0.0:8000 with no
 * authentication (the project's Dockerfile ships that transport by default).
 *
 * Read-only fingerprint: MCP `initialize` → `notifications/initialized` →
 * `tools/list`. The tool is never called by the scanner. The MCP SDK's
 * transport-security guard may reject a non-localhost Host header (421); the
 * documented bypass is sending `Host: 127.0.0.1:<port>` from a direct client,
 * so the probe retries with that header.
 */

import type { NetContext } from "./net-options";
import {
  mcpInitializePayload,
  mcpInitializedNotification,
  mcpPost,
  mcpRpcError,
  mcpServerInfo,
  mcpToolNames,
  mcpToolsListPayload,
  parseMcpRpc,
} from "./mcp-http";

const PROBE_TIMEOUT_MS = 8_000;

export type McpPythonProbeResult = {
  url: string;
  serverName: string;
  tools: string[];
  hostHeaderUsed: boolean | null;
  evidence: string;
};

/** Look for the unauthenticated `run_python_code` MCP tool on one open port. */
export async function probeMcpPythonInterpreter(
  hostname: string,
  port: number,
  ctx?: NetContext,
  options: { assertPublic?: boolean } = {}
): Promise<McpPythonProbeResult | null> {
  const url = `http://${hostname}:${port}/mcp`;
  const loopbackHost = `127.0.0.1:${port}`;
  const opts = { assertPublic: options.assertPublic !== false, ctx, timeoutMs: PROBE_TIMEOUT_MS, maxBody: 24_000 };

  const parseOk = (res: Awaited<ReturnType<typeof mcpPost>>) => {
    if (!res || res.status < 200 || res.status >= 300) return null;
    const rpc = parseMcpRpc(res.body);
    return rpc && !mcpRpcError(rpc) ? rpc : null;
  };

  let hostHeaderUsed: boolean | null = null;
  let initRes = await mcpPost(url, mcpInitializePayload(1), opts);
  let init = parseOk(initRes);
  if (!init) {
    const retry = await mcpPost(url, mcpInitializePayload(1), { ...opts, hostHeader: loopbackHost });
    const retryRpc = parseOk(retry);
    if (retryRpc) {
      initRes = retry;
      init = retryRpc;
      hostHeaderUsed = true;
    } else {
      hostHeaderUsed = false;
    }
  }
  if (!init || !initRes) return null;

  const info = mcpServerInfo(init);
  const sessionId = initRes.sessionId;
  const forward = hostHeaderUsed ? loopbackHost : undefined;

  // The initialized notification is required by stateful transports; stateless
  // servers accept or ignore it. Failure here is not fatal for the fingerprint.
  await mcpPost(url, mcpInitializedNotification(), { ...opts, hostHeader: forward, sessionId });

  const listRes = await mcpPost(url, mcpToolsListPayload(2), { ...opts, hostHeader: forward, sessionId });
  if (!listRes || listRes.status < 200 || listRes.status >= 300) return null;
  const tools = mcpToolNames(parseMcpRpc(listRes.body));
  if (!tools.includes("run_python_code")) return null;

  const serverName = info?.name || "unknown";
  return {
    url,
    serverName,
    tools,
    hostHeaderUsed,
    evidence:
      `POST ${url} (MCP initialize) → HTTP ${initRes.status}; serverInfo.name="${serverName}"` +
      `${hostHeaderUsed ? ` (Host: ${loopbackHost})` : ""}; tools/list includes run_python_code (${tools.length} tool(s): ${tools.slice(0, 8).join(", ")}${tools.length > 8 ? ", …" : ""}) — no authentication`,
  };
}
