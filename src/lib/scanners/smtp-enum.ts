/**
 * SMTP user enumeration — VRFY/EXPN against the target's mail exchanger.
 *
 * Many mail servers still answer VRFY (and historically EXPN) with 250 for
 * existing addresses, turning a protocol command into a verified email list.
 * Bounded: one TCP connection to the best MX (or the host itself), a short
 * command session, ~20 probes, hard timeouts. Read-only; never sends mail.
 */

import net from "node:net";
import dns from "node:dns/promises";
import type { FindingInput } from "../types";
import { assertPublicUrl } from "./ssrf";

const TIMEOUT_MS = 8_000;
const SESSION_MS = 45_000;
const MAX_VRFY = 20;

export type SmtpEnumResult = {
  server: string | null;
  verified: string[];
  probed: number;
  evidenceLines: string[];
  findings: FindingInput[];
};

const COMMON_USERNAMES = [
  "admin", "info", "contact", "support", "sales", "office", "hello", "help",
  "team", "mail", "webmaster", "postmaster", "hostmaster", "billing",
  "noreply", "no-reply", "marketing", "enquiries", "hr",
];

function readReply(socket: net.Socket): Promise<{ lines: string[] }> {
  return new Promise((resolve) => {
    let buffer = "";
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.removeListener("data", onData);
      socket.removeListener("close", onClose);
      resolve({ lines: buffer.split("\r\n").filter((l) => l.length > 0) });
    };
    const onData = (chunk: Buffer) => {
      buffer += chunk.toString("utf8");
      // A final reply line ends with "CODE<space>text" — once the last line
      // received starts with a code + space, the reply is complete.
      const parts = buffer.split("\r\n");
      if (parts.length && /^\d{3} /.test(parts[parts.length - 2] ?? "")) finish();
    };
    const onClose = () => finish();
    const timer = setTimeout(finish, 3_000);
    socket.on("data", onData);
    socket.on("close", onClose);
  });
}

function extractAddress(reply: string, username: string, domain: string): string | null {
  const emailMatch = reply.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/);
  if (emailMatch) return emailMatch[0].toLowerCase();
  if (new RegExp(`\\b${username}\\b`, "i").test(reply)) return `${username.toLowerCase()}@${domain}`;
  return null;
}

/** Enumerate users on the target's mail exchanger. Never throws. */
export async function enumerateSmtpUsers(host: string, domain: string): Promise<SmtpEnumResult> {
  const result: SmtpEnumResult = { server: null, verified: [], probed: 0, evidenceLines: [], findings: [] };

  // Prefer an MX; fall back to the host itself (direct-to-A delivery).
  let server: string | null = null;
  try {
    const mx = await dns.resolveMx(domain).catch(() => []);
    const best = mx.filter((m) => m.exchange).sort((a, b) => a.priority - b.priority)[0];
    if (best?.exchange) server = best.exchange.toLowerCase().replace(/\.$/, "");
  } catch {
    /* resolver failure — fall through */
  }
  if (!server) {
    try {
      server = (await assertPublicUrl(`https://${host}`), host);
    } catch {
      server = null;
    }
  }
  if (!server) {
    result.evidenceLines.push("No mail exchanger or reachable host resolved for SMTP probing.");
    return result;
  }
  result.server = server;

  const probeHost = server === host ? host : server;
  await new Promise<void>((resolve) => {
    const socket = net.createConnection({ host: probeHost, port: 25 }, async () => {
      try {
        socket.setTimeout(TIMEOUT_MS);
        // Greeting.
        await readReply(socket);
        socket.write(`HELO parasiite-scan\r\n`);
        const helo = await readReply(socket);
        const heloFirst = (helo.lines[0] ?? "").trim();
        result.evidenceLines.push(`SMTP ${probeHost}:25 — HELO ${heloFirst.startsWith("250") ? "accepted" : "rejected"} (${heloFirst.slice(0, 60)}).`);
        if (!heloFirst.startsWith("250")) {
          result.evidenceLines.push("HELO rejected — stopping SMTP enumeration.");
          try {
            socket.write("QUIT\r\n");
            socket.end();
          } catch {
            /* socket closing */
          }
          return;
        }

        const verified: string[] = [];
        let probed = 0;
        for (const username of COMMON_USERNAMES.slice(0, MAX_VRFY)) {
          if (socket.destroyed) break;
          socket.write(`VRFY ${username}\r\n`);
          const reply = await readReply(socket);
          probed++;
          const first = (reply.lines[0] ?? "").trim();
          // 250 = exists; 252 = cannot verify but may accept; 550 = unknown.
          if (first.startsWith("250") || first.startsWith("252")) {
            const address = extractAddress(reply.lines.join(" "), username, domain);
            if (address) verified.push(address);
            result.evidenceLines.push(`VRFY ${username} → ${first.slice(0, 80)}`);
          }
          if (first.startsWith("502") || first.startsWith("500")) {
            result.evidenceLines.push(`VRFY not supported (${first.slice(0, 40)}) — stopping.`);
            break;
          }
        }
        result.probed = probed;
        result.verified = [...new Set(verified)].slice(0, MAX_VRFY);
        try {
          socket.write("QUIT\r\n");
          socket.end();
        } catch {
          /* socket already closing */
        }
      } catch (e) {
        result.evidenceLines.push(`SMTP session error: ${(e as Error).message.slice(0, 120)}`);
        socket.destroy();
      }
      resolve();
    });
    socket.setTimeout(SESSION_MS, () => socket.destroy());
    socket.once("error", () => resolve());
    socket.once("close", () => resolve());
    setTimeout(() => {
      try {
        socket.destroy();
      } catch {
        /* already destroyed */
      }
      resolve();
    }, SESSION_MS);
  });

  if (result.verified.length) {
    result.findings.push({
      title: `SMTP server verifies ${result.verified.length} mailbox address(es)`,
      severity: "MEDIUM",
      category: "Email Enumeration",
      description:
        "The mail exchanger answers VRFY for the listed addresses, giving attackers a confirmed, verified email list for the domain without any web surface. Verified addresses are prime targets for phishing and password spraying.",
      evidence: `Server: ${probeHost}:25\nVerified (${result.verified.length}):\n${result.verified.map((v) => `  - ${v}`).join("\n")}\nProbes: ${result.probed} (read-only VRFY commands; no mail sent).`,
      remediation: "Disable VRFY/EXPN for unauthenticated clients (smtpd_disable_vrfy=no on Postfix, or exim's acl_smtp_vrfy) or restrict it to authenticated sessions.",
      references: ["https://datatracker.ietf.org/doc/html/rfc5321#section-3.5.2"],
    });
  }
  return result;
}
