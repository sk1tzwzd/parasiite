/**
 * Does a harvested key's provenance plausibly belong to this SSH host?
 * Exact host, parent/child subdomain, registrable two-label domain, or a
 * `lab://` source on a lab host are accepted. No match means manual.
 */
export function keyMatchesHost(sourceUrl: string, hostname: string): boolean {
  const source = sourceUrl.trim().toLowerCase();
  const host = hostname.trim().toLowerCase().replace(/\.$/, "");
  if (!source || !host) return false;
  if (source.startsWith("lab://")) return host.endsWith(".hacklab") || host === "hacklab";
  let sourceHost = "";
  try {
    const url = new URL(/^[a-z]+:\/\//i.test(source) ? source : `http://${source}`);
    sourceHost = url.hostname.replace(/^www\./, "");
  } catch {
    return false;
  }
  if (!sourceHost) return false;
  if (sourceHost === host) return true;
  if (host.endsWith(`.${sourceHost}`) || sourceHost.endsWith(`.${host}`)) return true;
  const baseOf = (value: string): string =>
    value.split(".").length > 2 ? value.split(".").slice(-2).join(".") : value.split(".").pop() ?? "";
  const hostBase = baseOf(host);
  const sourceBase = baseOf(sourceHost);
  return hostBase.length > 0 && hostBase === sourceBase;
}
