/**
 * Minimal MCP JSON-RPC client over HTTP (streamable-HTTP transport).
 *
 * Shared by the unauthenticated-MCP probes (gpt4free / mcp-python-interpreter)
 * and their armed exploit modules.
 *
 * Uses node:http/https instead of fetch: undici silently overwrites a
 * caller-supplied Host header, while the MCP SDK transport-security guard
 * validates Host and accepts `Host: 127.0.0.1:<port>` from a direct client
 * (the documented host-check bypass for CVE-2026-155815). Raw sockets let us
 * send that header verbatim.
 */

import http from "node:http";
import https from "node:https";
import net from "node:net";
import type { NetContext } from "./net-options";
import { assertPublicUrl } from "./ssrf";

const UA = "PARASIITE-Scanner/1.0 (+authorized MCP check)";
const DEFAULT_TIMEOUT_MS = 10_000;
const DEFAULT_MAX_BODY = 64 * 1024;

export type McpRpcResponse = {
  status: number;
  body: string;
  sessionId: string | null;
  contentType: string;
};

export type McpRpcMessage = Record<string, unknown>;

export type McpPostOptions = {
  sessionId?: string | null;
  /** Override the HTTP Host header (e.g. "127.0.0.1:8000"). */
  hostHeader?: string;
  timeoutMs?: number;
  maxBody?: number;
  /** Run the public-address guard before connecting (scanner use). */
  assertPublic?: boolean;
  /** Forward the scan's custom headers (raw-socket requests do not rotate through ctx proxies). */
  ctx?: NetContext;
};

/** POST one JSON-RPC message. Returns null on transport failure. */
export async function mcpPost(
  url: string,
  payload: unknown,
  opts: McpPostOptions = {}
): Promise<McpRpcResponse | null> {
  let safe: URL;
  try {
    safe = opts.assertPublic ? await assertPublicUrl(url, { allowPrivate: false }) : new URL(url);
  } catch {
    return null;
  }
  if (safe.protocol !== "http:" && safe.protocol !== "https:") return null;

  const body = JSON.stringify(payload);
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const maxBody = opts.maxBody ?? DEFAULT_MAX_BODY;
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    Accept: "application/json, text/event-stream",
    "Content-Length": String(Buffer.byteLength(body)),
    "User-Agent": UA,
    ...(opts.ctx?.headers ?? {}),
  };
  if (opts.hostHeader) headers.Host = opts.hostHeader;
  if (opts.sessionId) headers["Mcp-Session-Id"] = opts.sessionId;

  const lib = safe.protocol === "https:" ? https : http;
  return await new Promise<McpRpcResponse | null>((resolve) => {
    let settled = false;
    const finish = (value: McpRpcResponse | null) => {
      if (settled) return;
      settled = true;
      resolve(value);
    };
    const req = lib.request(
      {
        protocol: safe.protocol,
        hostname: safe.hostname,
        port: safe.port ? Number(safe.port) : safe.protocol === "https:" ? 443 : 80,
        path: `${safe.pathname}${safe.search}`,
        method: "POST",
        headers,
        timeout: timeoutMs,
        rejectUnauthorized: false,
        servername: net.isIP(safe.hostname) ? undefined : safe.hostname,
      } as https.RequestOptions,
      (res) => {
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("data", (chunk: Buffer) => {
          if (size < maxBody) {
            chunks.push(chunk);
            size += chunk.length;
          }
        });
        res.on("end", () => {
          finish({
            status: res.statusCode ?? 0,
            body: Buffer.concat(chunks).toString("utf8").slice(0, maxBody),
            sessionId: typeof res.headers["mcp-session-id"] === "string" ? res.headers["mcp-session-id"] : null,
            contentType: typeof res.headers["content-type"] === "string" ? res.headers["content-type"] : "",
          });
        });
        res.on("error", () => finish(null));
      }
    );
    req.on("timeout", () => {
      req.destroy();
      finish(null);
    });
    req.on("error", () => finish(null));
    req.end(body);
  });
}

/** Parse a JSON-RPC reply carried as plain JSON or an SSE `data:` frame. */
export function parseMcpRpc(body: string): McpRpcMessage | null {
  const trimmed = body.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith("{")) {
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as McpRpcMessage) : null;
    } catch {
      return null;
    }
  }
  let last: McpRpcMessage | null = null;
  for (const rawLine of body.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line.startsWith("data:")) continue;
    const data = line.slice(5).trim();
    if (!data || data === "[DONE]") continue;
    try {
      const parsed = JSON.parse(data) as unknown;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) last = parsed as McpRpcMessage;
    } catch {
      /* keep scanning frames */
    }
  }
  return last;
}

/** Concatenate MCP tool-result text content (or stringify a non-standard result). */
export function mcpResultText(rpc: McpRpcMessage | null): string {
  if (!rpc) return "";
  const result = rpc.result as { content?: Array<{ type?: string; text?: string }> } | string | undefined;
  if (typeof result === "string") return result;
  if (result && typeof result === "object" && Array.isArray(result.content)) {
    return result.content
      .map((item) => (typeof item?.text === "string" ? item.text : ""))
      .filter(Boolean)
      .join("\n");
  }
  return result !== undefined ? JSON.stringify(result) : "";
}

/** Human-readable JSON-RPC / tool error text, or null when the reply is success-shaped. */
export function mcpRpcError(rpc: McpRpcMessage | null): string | null {
  if (!rpc) return "response was not a JSON-RPC message";
  const err = rpc.error as { code?: number; message?: string } | undefined;
  if (err) return `JSON-RPC error${typeof err.code === "number" ? ` ${err.code}` : ""}: ${err.message ?? "unknown error"}`;
  const result = rpc.result as { isError?: boolean; content?: Array<{ text?: string }> } | undefined;
  if (result && typeof result === "object" && result.isError) {
    const text = Array.isArray(result.content) ? result.content.map((c) => c?.text ?? "").join(" ") : "";
    return text || "tool reported isError";
  }
  return null;
}

const MCP_PROTOCOL_VERSION = "2024-11-05";

/** Standard MCP initialize request body. */
export function mcpInitializePayload(id = 1): McpRpcMessage {
  return {
    jsonrpc: "2.0",
    id,
    method: "initialize",
    params: {
      protocolVersion: MCP_PROTOCOL_VERSION,
      capabilities: {},
      clientInfo: { name: "parasiite", version: "1.0" },
    },
  };
}

/** The initialized notification that follows a successful initialize. */
export function mcpInitializedNotification(): McpRpcMessage {
  return { jsonrpc: "2.0", method: "notifications/initialized" };
}

export function mcpToolsListPayload(id = 2): McpRpcMessage {
  return { jsonrpc: "2.0", id, method: "tools/list", params: {} };
}

export function mcpToolsCallPayload(name: string, args: Record<string, unknown>, id = 3): McpRpcMessage {
  return { jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } };
}

/** Extract the advertised tool names from a tools/list response. */
export function mcpToolNames(rpc: McpRpcMessage | null): string[] {
  const result = rpc?.result as { tools?: Array<{ name?: string }> } | undefined;
  if (!result || !Array.isArray(result.tools)) return [];
  return result.tools
    .map((tool) => (typeof tool?.name === "string" ? tool.name : ""))
    .filter((name): name is string => name.length > 0);
}

/** Server identity advertised by an initialize response. */
export function mcpServerInfo(rpc: McpRpcMessage | null): { name: string; version: string } | null {
  const result = rpc?.result as { serverInfo?: { name?: string; version?: string } } | undefined;
  const info = result?.serverInfo;
  if (!info || typeof info !== "object") return null;
  return {
    name: typeof info.name === "string" ? info.name : "",
    version: typeof info.version === "string" ? info.version : "",
  };
}

/** Parse a URL's port (or the scheme default). */
export function urlPort(url: string): number {
  try {
    const parsed = new URL(url);
    return parsed.port ? Number(parsed.port) : parsed.protocol === "https:" ? 443 : 80;
  } catch {
    return 80;
  }
}
