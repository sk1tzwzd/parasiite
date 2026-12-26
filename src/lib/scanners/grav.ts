/**
 * Grav CMS — Twig SSTI sandbox bypass (CVE-2024-28116 / CVE-2025-66299).
 *
 * Fingerprint: the Grav Admin login page (login-nonce form). The exploit needs
 * an authenticated account with page-edit rights: log in at /admin, create a
 * page with Twig processing enabled carrying the sandbox-bypass payload, view
 * it (the command output is rendered) and delete the page again.
 */

import type { FindingInput } from "../types";
import { pace, withNet, type NetContext } from "./net-options";

const UA = "PARASIITE-Scanner/1.0 (+authorized scan)";
const TIMEOUT_MS = 15_000;

export async function probeGrav(origin: URL, ctx?: NetContext): Promise<{ evidenceLines: string[]; findings: FindingInput[] } | null> {
  const adminUrl = `${origin.origin}/admin`;
  await pace(ctx);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(
      adminUrl,
      withNet(ctx, { headers: { Accept: "text/html", "User-Agent": UA }, redirect: "follow", signal: controller.signal })
    );
    if (res.status !== 200) return null;
    const html = (await res.text().catch(() => "")).slice(0, 200_000);
    const isAdmin = /login-nonce/.test(html) && /(data\[username\]|name="username"|grav)/i.test(html);
    if (!isAdmin) return null;
    return {
      evidenceLines: [
        `Grav CMS admin login detected at ${adminUrl} (login-nonce form present). Authenticated editors can reach Twig SSTI → RCE on vulnerable versions (<1.7.45 / <1.8.0-beta.27).`,
      ],
      findings: [
        {
          title: "Grav CMS admin exposed (Twig SSTI sandbox bypass RCE — CVE-2024-28116)",
          severity: "MEDIUM",
          category: "Grav CMS Twig SSTI",
          description:
            "The Grav CMS admin panel (/admin) is reachable. On Grav < 1.7.45 (and later Twig sandbox bypasses) any authenticated editor can inject Twig directives into a page that execute OS commands, bypassing the sandbox (CVE-2024-28116 / CVE-2025-66299).",
          evidence: `GET ${adminUrl} → HTTP 200 Grav admin login page (login-nonce present)`,
          remediation: "Update Grav to 1.7.45+ / 1.8.0-beta.27+ and restrict /admin access; use strong unique credentials.",
          references: [
            "https://github.com/getgrav/grav/security/advisories/GHSA-c9gp-64c4-2rrh",
            "https://github.com/getgrav/grav/security/advisories/GHSA-gjc5-8cfh-653x",
          ],
        },
      ],
    };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}
