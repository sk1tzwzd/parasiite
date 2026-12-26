/** Bounded anonymous numeric-ID probe; a candidate, not authenticated IDOR proof. */
import { assertPublicUrl } from "../scanners/ssrf";
import { createHash } from "node:crypto";

const TIMEOUT_MS = 10_000;

export type IdorIdentity = {
  label: string;
  cookie?: string;
  authorization?: string;
  headers?: Array<{ name: string; value: string }>;
};

export type IdorObject = { id: string; owner: 0 | 1 };

export type IdorRead = { id: string; owner: 0 | 1; status: number; bytes: number; hash: string };

export type IdorVerdict = "OWNER_READ" | "CROSS_SAME_BODY" | "CROSS_DIFFERENT_BODY" | "BLOCKED" | "OWNER_BLOCKED";

/** Classify paired reads. Same-body cross reads are a candidate, not ownership proof. */
export function classifyIdorReads(reads: IdorRead[], objects: IdorObject[]): {
  controlPassed: boolean;
  crossSame: number;
  crossDifferent: number;
  blocked: number;
  verdicts: Array<{ id: string; owner: 0 | 1; verdict: IdorVerdict; otherStatus: number }>;
} {
  const byIdentity = new Map<string, IdorRead>();
  for (const read of reads) byIdentity.set(`${read.owner}:${read.id}`, read);
  const verdicts: Array<{ id: string; owner: 0 | 1; verdict: IdorVerdict; otherStatus: number }> = [];
  let controlPassed = true;
  let crossSame = 0;
  let crossDifferent = 0;
  let blocked = 0;
  for (const object of objects) {
    const own = byIdentity.get(`${object.owner}:${object.id}`);
    const other = byIdentity.get(`${object.owner === 0 ? 1 : 0}:${object.id}`);
    if (!own || !other) continue;
    let verdict: IdorVerdict;
    if (own.status !== 200) {
      verdict = "OWNER_BLOCKED";
      controlPassed = false;
    } else if (other.status !== 200) {
      verdict = "BLOCKED";
      blocked++;
    } else if (other.hash === own.hash) {
      verdict = "CROSS_SAME_BODY";
      crossSame++;
    } else {
      verdict = "CROSS_DIFFERENT_BODY";
      crossDifferent++;
    }
    verdicts.push({ id: object.id, owner: object.owner, verdict, otherStatus: other.status });
  }
  return { controlPassed, crossSame, crossDifferent, blocked, verdicts };
}

function cleanHeaderValue(value: string): string {
  return value.replace(/[\r\n]+/g, " ").trim().slice(0, 4000);
}

function headersFor(identity: IdorIdentity): Record<string, string> {
  const headers: Record<string, string> = {
    Accept: "*/*",
    "User-Agent": "PARASIITE-IDOR/1",
  };
  if (identity.cookie?.trim()) headers.Cookie = cleanHeaderValue(identity.cookie);
  if (identity.authorization?.trim()) headers.Authorization = cleanHeaderValue(identity.authorization);
  for (const header of identity.headers?.slice(0, 10) ?? []) {
    const name = header.name.trim();
    if (!/^[A-Za-z0-9-]{1,60}$/.test(name)) continue;
    headers[name] = cleanHeaderValue(header.value);
  }
  return headers;
}

function identitySummary(identity: IdorIdentity) {
  return {
    label: identity.label.slice(0, 40),
    hasCookie: !!identity.cookie?.trim(),
    hasAuthorization: !!identity.authorization?.trim(),
    extraHeaders: (identity.headers ?? []).map((h) => h.name).slice(0, 10),
  };
}

/**
 * Read explicit IDs under two operator contexts. At most 5 objects / 10 requests.
 * The response contains hashes and sizes only, never cookies or response bodies.
 */
export async function checkIdentityIdor(
  template: string,
  identities: [IdorIdentity, IdorIdentity],
  objects: IdorObject[]
): Promise<{
  controlPassed: boolean;
  potential: boolean;
  crossSame: number;
  crossDifferent: number;
  blocked: number;
  requests: number;
  identities: ReturnType<typeof identitySummary>[];
  objects: Array<{ id: string; owner: 0 | 1; verdict: IdorVerdict; otherStatus: number }>;
  note: string;
}> {
  if (!template.includes("{id}")) throw new Error("The URL must contain {id}.");
  if (identities.length !== 2) throw new Error("Provide exactly two identities.");
  if (!objects.length || objects.length > 5) throw new Error("Provide 1-5 explicit objects.");
  for (const object of objects) {
    if (!/^[A-Za-z0-9._~-]{1,100}$/.test(object.id)) throw new Error(`Unsafe object id: ${object.id}`);
    if (object.owner !== 0 && object.owner !== 1) throw new Error("Object owner must be 0 or 1.");
  }

  const reads: IdorRead[] = [];
  let requests = 0;
  for (let identityIndex = 0; identityIndex < identities.length; identityIndex++) {
    const identity = identities[identityIndex]!;
    const headers = headersFor(identity);
    for (const object of objects) {
      const safe = await assertPublicUrl(template.replace("{id}", encodeURIComponent(object.id)));
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
      try {
        const response = await fetch(safe, {
          redirect: "manual",
          signal: controller.signal,
          headers,
        });
        const buffer = Buffer.from(await response.arrayBuffer()).subarray(0, 64 * 1024);
        reads.push({
          id: object.id,
          owner: (identityIndex === 0 ? 0 : 1) as 0 | 1,
          status: response.status,
          bytes: buffer.length,
          hash: createHash("sha256").update(buffer).digest("hex"),
        });
      } finally {
        clearTimeout(timer);
        requests++;
      }
    }
  }

  const result = classifyIdorReads(reads, objects);
  const potential = result.controlPassed && result.crossSame > 0;
  return {
    ...result,
    potential,
    requests,
    identities: identities.map(identitySummary),
    objects: result.verdicts,
    note: !result.controlPassed
      ? "An owner identity could not read its own object, so the control did not pass; cross-reads are inconclusive."
      : potential
        ? `${result.crossSame} cross-identity read(s) returned the same body hash. Candidate IDOR/shared-object access; confirm the object is not intentionally public.`
        : result.crossDifferent > 0
          ? "Cross-identity reads succeeded but returned different bodies; likely per-user views, not the same object. Confirm field-level ownership."
          : "No cross-identity read succeeded; current reads look isolated.",
  };
}

export async function checkNumericIds(template: string, ids = [1, 2, 3]): Promise<{
  distinct: boolean;
  statuses: number[];
  bodies: Array<{ id: number; status: number; bytes: number; hash: string }>;
  note: string;
}> {
  if (!template.includes("{id}")) throw new Error("The URL must contain {id}.");
  const bodies: Array<{ id: number; status: number; bytes: number; hash: string }> = [];
  for (const id of ids.slice(0, 3)) {
    const safe = await assertPublicUrl(template.replace("{id}", String(id)));
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
    try {
      const response = await fetch(safe, {
        redirect: "manual",
        signal: controller.signal,
        headers: { Accept: "*/*", "User-Agent": "PARASIITE-IDOR/1" },
      });
      const buffer = Buffer.from(await response.arrayBuffer()).subarray(0, 64 * 1024);
      bodies.push({ id, status: response.status, bytes: buffer.length, hash: createHash("sha256").update(buffer).digest("hex") });
    } finally {
      clearTimeout(timer);
    }
  }
  const ok = bodies.filter((entry) => entry.status === 200);
  const distinct = ok.length >= 2 && new Set(ok.map((entry) => entry.hash)).size > 1;
  return {
    distinct,
    statuses: bodies.map((entry) => entry.status),
    bodies,
    note: distinct
      ? "Numeric IDs return different bodies anonymously. Candidate only; confirm object ownership and auth expectations."
      : "No distinct anonymous bodies across the probed IDs.",
  };
}
