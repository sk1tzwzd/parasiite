import dns from "node:dns/promises";
import net from "node:net";
import tls from "node:tls";

// Shared low-level network probe primitives used by the NETWORK scanner and the
// AI/GPU-infra exposure scanner. Connection/handshake only — no banner grabbing,
// no exploitation. Host safety (SSRF) is enforced by resolvePublicHost.

export function isPrivateIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    if (a === 10 || a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
  }
  const lower = ip.toLowerCase();
  if (lower === "::1" || lower === "::") return true;
  if (lower.startsWith("fe80") || lower.startsWith("fc") || lower.startsWith("fd")) return true;
  if (lower.startsWith("::ffff:")) return isPrivateIp(lower.replace("::ffff:", ""));
  return false;
}

export class NetworkSsrfError extends Error {}

/**
 * Exact hostnames an operator has marked as an authorized lab (docker-compose
 * service aliases, HTB boxes reached by name). Comma-separated env
 * PARASIITE_LAB_HOSTS. Loopback and cloud metadata stay blocked.
 */
export function isLabHost(host: string): boolean {
  const allow = (process.env.PARASIITE_LAB_HOSTS ?? "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  return allow.includes(host.trim().toLowerCase());
}

function isNeverScannable(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    if (a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    return false;
  }
  const lower = ip.toLowerCase();
  return lower === "::1" || lower === "::";
}

/**
 * Normalize a user-supplied host (strips scheme/path/port), reject
 * localhost/internal names and private IPs, DNS-resolve, and reject if any
 * resolved address is private/internal. Returns the clean hostname + its IPs.
 */
export async function resolvePublicHost(raw: string): Promise<{ host: string; ips: string[] }> {
  let host = raw.trim().toLowerCase();
  try {
    if (host.includes("://")) host = new URL(host).hostname;
  } catch {
    // treat as bare hostname
  }
  host = host.replace(/\/.*$/, "").replace(/:\d+$/, "");
  if (!host) throw new NetworkSsrfError("Invalid host.");
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".internal") || host.endsWith(".local")) {
    throw new NetworkSsrfError("Refusing to scan localhost/internal hostnames.");
  }
  const lab = isLabHost(host);
  if (net.isIP(host) && (isNeverScannable(host) || (!lab && isPrivateIp(host)))) {
    throw new NetworkSsrfError("Refusing to scan private IP addresses.");
  }
  let ips: string[];
  try {
    const records = await dns.lookup(host, { all: true });
    ips = records.map((r) => r.address);
  } catch {
    throw new NetworkSsrfError("Could not resolve host.");
  }
  if (!ips.length) throw new NetworkSsrfError("Host did not resolve.");
  for (const ip of ips) {
    if (isNeverScannable(ip) || (!lab && isPrivateIp(ip))) {
      throw new NetworkSsrfError("Host resolves to a private/internal address.");
    }
  }
  return { host, ips };
}

/** TCP connect probe — resolves true if the port accepts a connection. */
export function probePort(host: string, port: number, timeoutMs = 1200): Promise<boolean> {
  return new Promise((resolve) => {
    const socket = net.connect({ host, port });
    const done = (open: boolean) => {
      socket.removeAllListeners();
      socket.destroy();
      resolve(open);
    };
    socket.setTimeout(timeoutMs);
    socket.on("connect", () => done(true));
    socket.on("timeout", () => done(false));
    socket.on("error", () => done(false));
  });
}

export interface TlsDeep {
  port: number;
  ok: boolean;
  protocol?: string;
  authorized?: boolean;
  issuer?: string;
  subject?: string;
  validFrom?: string;
  validTo?: string;
  daysUntilExpiry?: number;
  fingerprint?: string;
  error?: string;
}

/** TLS handshake that collects protocol + certificate metadata (no verification). */
export function deepTls(host: string, port: number): Promise<TlsDeep> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      { host, port, servername: host, timeout: 8000, rejectUnauthorized: false, minVersion: "TLSv1" },
      () => {
        const cert = socket.getPeerCertificate();
        const issuerField = (cert?.issuer?.O || cert?.issuer?.CN) as string | string[] | undefined;
        const subjectField = (cert?.subject?.CN || cert?.subject?.O) as string | string[] | undefined;
        const issuer = Array.isArray(issuerField) ? issuerField.join(", ") : issuerField;
        const subject = Array.isArray(subjectField) ? subjectField.join(", ") : subjectField;
        const validTo = cert?.valid_to;
        const daysUntilExpiry = validTo
          ? Math.round((new Date(validTo).getTime() - Date.now()) / 86_400_000)
          : undefined;
        resolve({
          port,
          ok: true,
          protocol: socket.getProtocol() ?? undefined,
          authorized: socket.authorized,
          issuer,
          subject,
          validFrom: cert?.valid_from,
          validTo,
          daysUntilExpiry,
          fingerprint: cert?.fingerprint256 || cert?.fingerprint,
          error: socket.authorized ? undefined : socket.authorizationError?.toString(),
        });
        socket.end();
      }
    );
    socket.on("error", (err) => resolve({ port, ok: false, error: err.message }));
    socket.on("timeout", () => {
      socket.destroy();
      resolve({ port, ok: false, error: "TLS handshake timed out" });
    });
  });
}
