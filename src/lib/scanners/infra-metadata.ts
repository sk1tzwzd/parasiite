/**
 * Pure parsers for container metadata. No network, no credentials.
 */

export function parseRegistryCatalog(body: string, limit = 20): string[] {
  let data: unknown;
  try {
    data = JSON.parse(body);
  } catch {
    return [];
  }
  if (!data || typeof data !== "object") return [];
  const repositories = (data as Record<string, unknown>).repositories;
  if (!Array.isArray(repositories)) return [];
  return repositories
    .filter((v): v is string => typeof v === "string")
    .map((v) => v.slice(0, 200))
    .slice(0, Math.max(1, Math.min(limit, 20)));
}

export function parseRegistryTags(body: string, limit = 20): string[] {
  let data: unknown;
  try {
    data = JSON.parse(body);
  } catch {
    return [];
  }
  if (!data || typeof data !== "object") return [];
  const tags = (data as Record<string, unknown>).tags;
  if (!Array.isArray(tags)) return [];
  return tags
    .filter((v): v is string => typeof v === "string")
    .map((v) => v.slice(0, 200))
    .slice(0, Math.max(1, Math.min(limit, 20)));
}

/** Names from a Kubernetes NamespaceList/PodList metadata-only response. */
export function parseK8sNames(body: string, limit = 20): string[] {
  let data: unknown;
  try {
    data = JSON.parse(body);
  } catch {
    return [];
  }
  if (!data || typeof data !== "object") return [];
  const items = (data as Record<string, unknown>).items;
  if (!Array.isArray(items)) return [];
  const out: string[] = [];
  for (const item of items) {
    if (!item || typeof item !== "object") continue;
    const metadata = (item as Record<string, unknown>).metadata;
    if (!metadata || typeof metadata !== "object") continue;
    const name = (metadata as Record<string, unknown>).name;
    if (typeof name === "string" && name.length && out.length < Math.min(limit, 20)) out.push(name.slice(0, 200));
  }
  return out;
}

/** Encode each registry repository path segment, preserving `/`. */
export function registryRepoPath(repo: string): string {
  return repo
    .split("/")
    .filter(Boolean)
    .map((part) => encodeURIComponent(part))
    .join("/");
}
