import dns from "node:dns/promises";
import net from "node:net";
import { isLabHost } from "./net-probe";

/**
 * SSRF guard shared by the website crawler and the secret-leak scanner.
 *
 * By default every private / loopback / link-local / CGNAT range is rejected so
 * a scan cannot be pointed at internal infrastructure. `allowPrivate` relaxes
 * the RFC1918 / CGNAT rejection for authorized lab targets (e.g. HTB VPN boxes)
 * but STILL blocks loopback and the cloud metadata address, which are never a
 * legitimate scan target.
 */

export function isPrivateIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split(".").map(Number);
    const [a, b] = parts;
    if (a === 10) return true;
    if (a === 127) return true;
    if (a === 0) return true;
    if (a === 169 && b === 254) return true; // link-local
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    return false;
  }
  const lower = ip.toLowerCase();
  if (lower === "::1" || lower === "::") return true;
  if (lower.startsWith("fe80") || lower.startsWith("fc") || lower.startsWith("fd")) return true;
  if (lower.startsWith("::ffff:")) return isPrivateIp(lower.replace("::ffff:", ""));
  return false;
}

/**
 * Addresses that must never be reachable even in lab mode: loopback and the
 * IMDS cloud-metadata endpoint (credential theft vector).
 */
function isAlwaysBlocked(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split(".").map(Number);
    if (a === 127 || a === 0) return true;
    if (a === 169 && b === 254) return true; // includes 169.254.169.254 metadata
    return false;
  }
  const lower = ip.toLowerCase();
  return lower === "::1" || lower === "::";
}

export class SsrfError extends Error {}

export interface SsrfOptions {
  /** Permit RFC1918 / CGNAT targets (authorized lab/VPN scans only). */
  allowPrivate?: boolean;
}

// Reject anything that could be used to reach internal infrastructure.
export async function assertPublicUrl(raw: string, opts: SsrfOptions = {}): Promise<URL> {
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    throw new SsrfError("Invalid URL.");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") {
    throw new SsrfError("Only http and https URLs can be scanned.");
  }
  const host = url.hostname.toLowerCase();
  const allowPrivate = opts.allowPrivate === true || isLabHost(host);
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".internal") || host.endsWith(".local")) {
    throw new SsrfError("Refusing to scan localhost/internal hostnames.");
  }
  const reject = (ip: string) => isAlwaysBlocked(ip) || (!allowPrivate && isPrivateIp(ip));
  if (net.isIP(host) && reject(host)) {
    throw new SsrfError("Refusing to scan private/internal IP addresses.");
  }
  try {
    const records = await dns.lookup(host, { all: true });
    if (records.length === 0) throw new SsrfError("Host did not resolve.");
    for (const r of records) {
      if (reject(r.address)) {
        throw new SsrfError("Host resolves to a private/internal address.");
      }
    }
  } catch (e) {
    if (e instanceof SsrfError) throw e;
    throw new SsrfError("Could not resolve host.");
  }
  return url;
}
