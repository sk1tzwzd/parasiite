/**
 * Daptin (CVE-2026-156554) — exposed embedded Olric cache listener.
 *
 * Daptin before 0.13.85 binds its embedded Olric client listener to a
 * non-loopback interface by default (HTTP port − 1000, so 5336 for the default
 * HTTP port 6336; membership is +1). Olric speaks RESP (Redis protocol) with
 * no authentication, and Daptin trusts the Cache for security-sensitive state:
 * `default-cache` holds object-permission-* PermissionInstance entries, the
 * `administrator_reference_id` admin map, admin.<uuid> denials and OTP
 * rate-limit / replay keys; `token-cache` holds jwt-<token> entries read by
 * CheckExtractedJWT().
 *
 * Read-only scanner fingerprint:
 *   - HTTP: GET /openapi.yaml (public) must carry the "Daptin API endpoint" title
 *   - Olric: RESP `ping` → +PONG, then `dm.get default-cache <random>` →
 *     -KEYNOTFOUND (proves this is Olric with unauthenticated DMap commands)
 * The write/read/delete proof is performed by the armed connector.
 */

import http from "node:http";
import https from "node:https";
import net from "node:net";
import { randomBytes } from "node:crypto";
import type { FindingInput } from "../types";

export const DAPTIN_DEFAULT_HTTP_PORT = 6336;
export const DAPTIN_DEFAULT_OLRIC_PORT = 5336;
const UA = "PARASIITE-Scanner/1.0 (+authorized scan / Olric check)";

export type OlricReply = {
  kind: "simple" | "error" | "integer" | "bulk" | "nil" | "raw";
  text: string;
  data: Buffer | null;
};

function encodeResp(args: Array<string | Buffer>): Buffer {
  const parts: Buffer[] = [Buffer.from(`*${args.length}\r\n`, "ascii")];
  for (const arg of args) {
    const buf = Buffer.isBuffer(arg) ? arg : Buffer.from(arg, "utf8");
    parts.push(Buffer.from(`$${buf.length}\r\n`, "ascii"), buf, Buffer.from("\r\n", "ascii"));
  }
  return Buffer.concat(parts);
}

function parseResp(buf: Buffer): OlricReply | "incomplete" {
  if (buf.length === 0) return "incomplete";
  const first = buf[0]!;
  const nl = buf.indexOf("\r\n");
  if (first === 0x2b || first === 0x2d || first === 0x3a) {
    if (nl < 0) return "incomplete";
    const text = buf.subarray(1, nl).toString("utf8");
    if (first === 0x2b) return { kind: "simple", text, data: null };
    if (first === 0x2d) return { kind: "error", text, data: null };
    return { kind: "integer", text, data: null };
  }
  if (first === 0x24) {
    if (nl < 0) return "incomplete";
    const len = Number(buf.subarray(1, nl).toString("ascii"));
    if (!Number.isFinite(len)) return { kind: "raw", text: buf.toString("utf8").slice(0, 200), data: null };
    if (len < 0) return { kind: "nil", text: "", data: null };
    const start = nl + 2;
    if (buf.length < start + len + 2) return "incomplete";
    const data = Buffer.from(buf.subarray(start, start + len));
    return { kind: "bulk", text: data.toString("utf8"), data };
  }
  return { kind: "raw", text: buf.toString("utf8").slice(0, 200), data: null };
}

/** Send one RESP command to an Olric listener and parse the first reply. */
export function olricCommand(
  host: string,
  port: number,
  args: Array<string | Buffer>,
  timeoutMs = 6_000
): Promise<OlricReply | null> {
  return new Promise((resolve) => {
    let buf = Buffer.alloc(0);
    let settled = false;
    const socket = net.connect({ host, port });
    const finish = (value: OlricReply | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      resolve(value);
    };
    const timer = setTimeout(() => finish(null), timeoutMs);
    socket.on("connect", () => socket.write(encodeResp(args)));
    socket.on("data", (chunk: Buffer) => {
      buf = Buffer.concat([buf, chunk]);
      if (buf.length > 512 * 1024) {
        finish(null);
        return;
      }
      const reply = parseResp(buf);
      if (reply !== "incomplete") finish(reply);
    });
    socket.on("error", () => finish(null));
    socket.on("close", () => {
      const reply = parseResp(buf);
      finish(reply === "incomplete" ? null : reply);
    });
  });
}

/** Olric ports Daptin may use for a given HTTP port. */
export function deriveOlricPorts(httpPort: number): number[] {
  const ports = new Set<number>();
  ports.add(httpPort > 2000 ? httpPort - 1000 : httpPort + 1000);
  ports.add(DAPTIN_DEFAULT_OLRIC_PORT);
  ports.add(3320);
  return [...ports].filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535);
}

export type DaptinHttpProbe = { ok: boolean; status: number };

/** Public OpenAPI document carries the "Daptin API endpoint" title near the top. */
export async function probeDaptinHttp(hostname: string, port: number, scheme: "http" | "https" = "http"): Promise<DaptinHttpProbe> {
  return await new Promise<DaptinHttpProbe>((resolve) => {
    let settled = false;
    const finish = (value: DaptinHttpProbe) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(value);
    };
    const lib = scheme === "https" ? https : http;
    const req = lib.request(
      {
        hostname,
        port,
        path: "/openapi.yaml",
        method: "GET",
        headers: { Accept: "application/yaml,text/yaml,text/plain,*/*;q=0.5", "User-Agent": UA, Connection: "close" },
        timeout: 8_000,
        rejectUnauthorized: false,
        servername: net.isIP(hostname) ? undefined : hostname,
      } as https.RequestOptions,
      (res) => {
        const chunks: Buffer[] = [];
        let size = 0;
        const inspect = () => Buffer.concat(chunks).toString("utf8");
        res.on("data", (chunk: Buffer) => {
          if (size < 48_000) {
            chunks.push(chunk);
            size += chunk.length;
          }
          if (/Daptin API endpoint/i.test(inspect())) {
            res.destroy();
            finish({ ok: true, status: res.statusCode ?? 0 });
          }
        });
        res.on("end", () => {
          const body = inspect();
          finish({ ok: (res.statusCode ?? 0) === 200 && /Daptin API endpoint/i.test(body), status: res.statusCode ?? 0 });
        });
        res.on("close", () => finish({ ok: false, status: res.statusCode ?? 0 }));
        res.on("error", () => finish({ ok: false, status: 0 }));
      }
    );
    const timer = setTimeout(() => {
      req.destroy();
      finish({ ok: false, status: 0 });
    }, 8_000);
    req.on("error", () => finish({ ok: false, status: 0 }));
    req.end();
  });
}

/** Unauthenticated Olric confirmation: PING + a missing-key dm.get. */
export async function probeOlric(hostname: string, port: number): Promise<{ port: number; evidence: string } | null> {
  const ping = await olricCommand(hostname, port, ["ping"], 5_000).catch(() => null);
  if (!ping || ping.kind !== "simple" || ping.text.trim().toUpperCase() !== "PONG") return null;
  const probeKey = `vsl-probe-${randomBytes(6).toString("hex")}`;
  const get = await olricCommand(hostname, port, ["dm.get", "default-cache", probeKey], 5_000).catch(() => null);
  if (!get || get.kind !== "error" || !/KEYNOTFOUND|key not found/i.test(get.text)) return null;
  return {
    port,
    evidence: `Olric tcp ${hostname}:${port} → PING +PONG; unauthenticated dm.get default-cache ${probeKey} → -${get.text} (Olric DMap command accepted without auth)`,
  };
}

export type DaptinProbeResult = { evidenceLines: string[]; findings: FindingInput[] };

/**
 * Confirm Daptin (`/openapi.yaml`) on an open HTTP port and check whether its
 * embedded Olric listener answers without authentication on a derived/default
 * port. Only when both hold is a finding emitted.
 */
export async function probeDaptin(hostname: string, openPorts: Set<number>): Promise<DaptinProbeResult | null> {
  for (const port of [DAPTIN_DEFAULT_HTTP_PORT, 8080, 8000, 3000]) {
    if (!openPorts.has(port)) continue;
    const daptin = await probeDaptinHttp(hostname, port).catch(() => null);
    if (!daptin?.ok) continue;

    let olric: { port: number; evidence: string } | null = null;
    let lastError = "";
    for (const olricPort of deriveOlricPorts(port)) {
      const hit = await probeOlric(hostname, olricPort).catch(() => null);
      if (hit) {
        olric = hit;
        break;
      }
      lastError = `candidate port ${olricPort}`;
    }

    if (!olric) {
      return {
        evidenceLines: [
          `Daptin API confirmed on http://${hostname}:${port} (/openapi.yaml → "Daptin API endpoint"), but no unauthenticated Olric RESP listener answered PING/dm.get (last checked ${lastError || "candidates"}).`,
        ],
        findings: [],
      };
    }

    const httpBase = `http://${hostname}:${port}`;
    return {
      evidenceLines: [
        `Daptin CVE-2026-156554 CONFIRMED — ${httpBase} (/openapi.yaml → "Daptin API endpoint") + unauthenticated Olric cache listener on tcp ${hostname}:${olric.port} (RESP PING +PONG, dm.get accepted).`,
      ],
      findings: [
        {
          title: "Daptin (<= 0.13.84) exposed with unauthenticated Olric cache listener — CVE-2026-156554",
          severity: "CRITICAL",
          category: "Exposed Service / Daptin",
          description:
            "Daptin before 0.13.85 binds its embedded Olric cache listener (HTTP port − 1000, default 5336) to a non-loopback interface with no client authentication. " +
            "Daptin trusts this cache for security-sensitive state: cached object permissions (object-permission-*), the administrator_reference_id admin map, admin.<uuid> denial keys, OTP attempt/replay keys and the jwt-<token> token cache. " +
            "Anyone who can reach the Olric RESP listener can write forged cache entries (permission/admin/token poisoning) or delete OTP/rate-limit keys to replay one-time codes.",
          evidence:
            `GET ${httpBase}/openapi.yaml → HTTP 200 (OpenAPI title "Daptin API endpoint")\n` +
            olric.evidence,
          remediation:
            "Upgrade Daptin to 0.13.85 or later, or set -olric_bind_addr 127.0.0.1 (DAPTIN_OLRIC_BIND_ADDR) for single-node installs; never publish the Olric or membership ports (olric_port and olric_port+1) outside the trusted network.",
          references: [
            "https://www.cve.org/CVERecord?id=CVE-2026-156554",
            "https://github.com/daptin/daptin/security/advisories/GHSA-f2q3-963q-6wwp",
            "https://github.com/daptin/daptin/commit/4e078d24b2f0d766923a65a96d731af524252237",
          ],
        },
      ],
    };
  }
  return null;
}
