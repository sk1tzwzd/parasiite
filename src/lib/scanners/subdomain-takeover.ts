/**
 * Subdomain takeover scanner: enumerate subdomains via crt.sh, resolve CNAMEs,
 * and fingerprint dangling DNS records pointing at takeover-able services.
 * Read-only: checks NXDOMAIN / known service shapes; never claims resources.
 */

const CRT_SH = "https://crt.sh/?output=json&exclude=expired&q=";
const FETCH_TIMEOUT_MS = 20_000;
const MAX_SUBDOMAINS = 60;

/** Known takeover-able services: CNAME suffix → evidence marker. */
const TAKEOVER_SIGNATURES: Array<{ suffix: string; service: string; marker?: RegExp; nxDomain: boolean }> = [
  { suffix: ".herokuapp.com", service: "Heroku", nxDomain: true, marker: /no such app|heroku | there's nothing here/i },
  { suffix: ".s3.amazonaws.com", service: "AWS S3", nxDomain: true, marker: /nosuchbucket|the specified bucket does not exist/i },
  { suffix: ".cloudfront.net", service: "CloudFront", nxDomain: false, marker: /bad request|error: the request could not be satisfied/i },
  { suffix: ".github.io", service: "GitHub Pages", nxDomain: true, marker: /404 there isn't a github pages site here/i },
  { suffix: ".myshopify.com", service: "Shopify", nxDomain: true, marker: /sorry, this shop is currently unavailable/i },
  { suffix: ".pantheon.io", service: "Pantheon", nxDomain: true, marker: /404 error unknown site/i },
  { suffix: ".fastly.net", service: "Fastly", nxDomain: false, marker: /fastly error: unknown domain/i },
  { suffix: ".azurewebsites.net", service: "Azure Web Apps", nxDomain: true, marker: /404 web site not found/i },
  { suffix: ".trafficmanager.net", service: "Azure Traffic Manager", nxDomain: true },
  { suffix: ".blob.core.windows.net", service: "Azure Blob", nxDomain: true },
  { suffix: ".cloudapp.net", service: "Azure CloudApp", nxDomain: true },
  { suffix: ".wordpress.com", service: "WordPress.com", nxDomain: true },
  { suffix: ".tumblr.com", service: "Tumblr", nxDomain: true, marker: /whatever you were looking for doesn't exist|there's nothing here/i },
  { suffix: ".surge.sh", service: "Surge.sh", nxDomain: false, marker: /project not found/i },
  { suffix: ".bitbucket.io", service: "Bitbucket", nxDomain: true, marker: /repository not found/i },
  { suffix: ".ghost.io", service: "Ghost", nxDomain: true, marker: /the thing you were looking for is no longer here/i },
  { suffix: ".readme.io", service: "Readme.io", nxDomain: false, marker: /project not found/i },
  { suffix: ".zendesk.com", service: "Zendesk", nxDomain: true, marker: /help center closed|this help center no longer exists/i },
  { suffix: ".helpscoutdocs.com", service: "HelpScout", nxDomain: true },
  { suffix: ".cargo.site", service: "Cargo", nxDomain: true },
  { suffix: ".webflow.io", service: "Webflow", nxDomain: true },
  { suffix: ".netlify.app", service: "Netlify", nxDomain: false, marker: /not found — site does not exist|site not found/i },
];

export interface SubdomainTakeoverHit {
  subdomain: string;
  cname: string;
  service: string;
  evidence: string;
}

async function fetchJson(url: string): Promise<unknown | null> {
  const controller = new AbortController();
  const t = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  try {
    const res = await fetch(url, { signal: controller.signal, headers: { "User-Agent": "Mozilla/5.0" } });
    if (!res.ok) return null;
    return await res.json();
  } catch {
    return null;
  } finally {
    clearTimeout(t);
  }
}

/** Enumerate subdomain names for a domain via crt.sh. */
export async function enumerateSubdomains(domain: string): Promise<string[]> {
  const data = (await fetchJson(`${CRT_SH}${encodeURIComponent(domain)}`)) as
    | Array<{ name_value?: string; common_name?: string }>
    | null;
  if (!Array.isArray(data)) return [];
  const names = new Set<string>();
  for (const cert of data) {
    for (const raw of [cert.name_value, cert.common_name]) {
      if (!raw) continue;
      for (const n of String(raw).split(/\n/)) {
        const host = n.trim().toLowerCase().replace(/^\*\./, "");
        if (host.endsWith(domain) && host !== domain && host.length <= 253) names.add(host);
      }
    }
  }
  return [...names].slice(0, MAX_SUBDOMAINS);
}

/** Resolve a CNAME for a hostname (returns null when none / failure). */
async function resolveCname(hostname: string): Promise<string | null> {
  try {
    const res = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(hostname)}&type=CNAME`, {
      headers: { Accept: "application/json" },
    });
    const data = (await res.json()) as { Answer?: Array<{ type: number; data: string }> };
    const cname = data.Answer?.find((a) => a.type === 5)?.data?.replace(/\.$/, "").toLowerCase();
    return cname ?? null;
  } catch {
    return null;
  }
}

/** Check one subdomain for a dangling takeover-able CNAME. */
export async function checkTakeover(subdomain: string): Promise<SubdomainTakeoverHit | null> {
  const cname = await resolveCname(subdomain);
  if (!cname) return null;
  const sig = TAKEOVER_SIGNATURES.find((s) => cname.endsWith(s.suffix));
  if (!sig) return null;

  // A record that still resolves to a live, owned resource is NOT take-over-able.
  // Dangling = target NXDOMAIN, or the service serves its "no such site" marker.
  let nxDomain = false;
  try {
    const res = await fetch(`https://dns.google/resolve?name=${encodeURIComponent(cname)}&type=A`, {
      headers: { Accept: "application/json" },
    });
    const data = (await res.json()) as { Status?: number; Answer?: unknown[] };
    nxDomain = data.Status === 3 && !data.Answer?.length;
  } catch {
    /* treat as unknown */
  }

  let bodyMarker = false;
  let bodySample = "";
  if (!nxDomain && sig.marker) {
    try {
      const res = await fetch(`http://${subdomain}/`, { headers: { "User-Agent": "Mozilla/5.0" } });
      bodySample = (await res.text().catch(() => "")).slice(0, 500);
      bodyMarker = sig.marker.test(bodySample);
    } catch {
      /* unreachable is fine — dangling can be unreachable too */
    }
  }

  if (!nxDomain && !bodyMarker) return null;

  return {
    subdomain,
    cname,
    service: sig.service,
    evidence: [
      `Subdomain ${subdomain} has CNAME → ${cname} (${sig.service}).`,
      nxDomain
        ? `The CNAME target does not resolve (NXDOMAIN) — the service was deleted; the name can be re-registered to take over ${subdomain}.`
        : `The target serves the ${sig.service} "no such site" marker — the subdomain appears unclaimed.`,
      bodySample ? `Body sample: ${bodySample.replace(/\s+/g, " ").slice(0, 200)}` : "",
    ]
      .filter(Boolean)
      .join("\n"),
  };
}
