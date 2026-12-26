/**
 * LeakRadar API client (paid infostealer-log / leak search).
 *
 * Search calls are read-only. Unlocking spends LeakRadar points (1 point per
 * record unlocked); only the explicit unlock helpers are allowed to spend and
 * every caller passes a bounded `max`. Unlocked records are stored through
 * recordCredential() as DARKWEB loot (vault-encrypted, masked in lists).
 */
import { maskCredential, recordCredential } from "./credentials";

const LEAKRADAR_BASE = "https://api.leakradar.io";
const REQUEST_TIMEOUT_MS = 30_000;
const MAX_UNLOCK = 500;

export class LeakRadarError extends Error {
  status: number;
  constructor(message: string, status = 502) {
    super(message);
    this.name = "LeakRadarError";
    this.status = status;
  }
}

export function leakradarConfigured(): boolean {
  return Boolean(process.env.LEAKRADAR_API_KEY?.trim());
}

export function normalizeDomain(input: string): string | null {
  const clean = input
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/\/.*$/, "")
    .replace(/^www\./, "");
  return /^[a-z0-9.-]+\.[a-z]{2,}$/.test(clean) ? clean : null;
}

export const LEAKRADAR_CATEGORIES = ["customers", "employees", "third_parties", "all"] as const;
export type LeakRadarCategory = (typeof LEAKRADAR_CATEGORIES)[number];
export type LeakRadarUnlockCategory = Exclude<LeakRadarCategory, "all">;

export type LeakRadarLeak = {
  id: string | null;
  url: string | null;
  username: string | null;
  usernameMasked: string | null;
  password: string | null;
  passwordStrength: number | null;
  unlocked: boolean;
  isEmail: boolean | null;
  addedAt: string | null;
  status: string | null;
  category: string | null;
};

export type LeakRadarPage = {
  items: LeakRadarLeak[];
  total: number;
  totalUnlocked: number;
  page: number;
  pageSize: number;
  autoUnlockPointsConsumed: number | null;
};

export type PasswordStrengthSummary = {
  total: number;
  tooWeakPct: number;
  weakPct: number;
  mediumPct: number;
  strongPct: number;
};

export type LeakRadarDomainReport = {
  domain: string;
  employeesCompromised: number;
  thirdPartiesCompromised: number;
  customersCompromised: number;
  customerPasswords: PasswordStrengthSummary | null;
};

export type LeakRadarUsage = {
  planName: string | null;
  isPaid: boolean;
  pointsRemaining: number | null;
  subscriptionEndsAt: string | null;
  requestsDailyUsed: number | null;
  requestsDailyLimit: number | null;
};

type RawLeak = {
  id?: unknown;
  url?: unknown;
  username?: unknown;
  username_masked?: unknown;
  password?: unknown;
  password_strength?: unknown;
  unlocked?: unknown;
  is_email?: unknown;
  added_at?: unknown;
  status?: unknown;
  category?: unknown;
};

type RawPage = {
  items?: RawLeak[];
  total?: unknown;
  total_unlocked?: unknown;
  page?: unknown;
  page_size?: unknown;
  auto_unlock_points_consumed?: unknown;
};

type RawPasswordSummary = {
  total_pass?: unknown;
  too_weak?: { perc?: unknown };
  weak?: { perc?: unknown };
  medium?: { perc?: unknown };
  strong?: { perc?: unknown };
};

function toLeak(raw: RawLeak): LeakRadarLeak {
  return {
    id: typeof raw.id === "string" ? raw.id : null,
    url: typeof raw.url === "string" ? raw.url : null,
    username: typeof raw.username === "string" ? raw.username : null,
    usernameMasked: typeof raw.username_masked === "string" ? raw.username_masked : null,
    password: typeof raw.password === "string" ? raw.password : null,
    passwordStrength: typeof raw.password_strength === "number" ? raw.password_strength : null,
    unlocked: raw.unlocked === true,
    isEmail: typeof raw.is_email === "boolean" ? raw.is_email : null,
    addedAt: typeof raw.added_at === "string" ? raw.added_at : null,
    status: typeof raw.status === "string" ? raw.status : null,
    category: typeof raw.category === "string" ? raw.category : null,
  };
}

function toPage(raw: RawPage): LeakRadarPage {
  return {
    items: Array.isArray(raw.items) ? raw.items.map(toLeak) : [],
    total: typeof raw.total === "number" ? raw.total : 0,
    totalUnlocked: typeof raw.total_unlocked === "number" ? raw.total_unlocked : 0,
    page: typeof raw.page === "number" ? raw.page : 1,
    pageSize: typeof raw.page_size === "number" ? raw.page_size : 0,
    autoUnlockPointsConsumed: typeof raw.auto_unlock_points_consumed === "number" ? raw.auto_unlock_points_consumed : null,
  };
}

function toPasswordSummary(raw: RawPasswordSummary | undefined | null): PasswordStrengthSummary | null {
  if (!raw || typeof raw.total_pass !== "number" || raw.total_pass <= 0) return null;
  const pct = (value: unknown) => (typeof value === "number" ? value : 0);
  return {
    total: raw.total_pass,
    tooWeakPct: pct(raw.too_weak?.perc),
    weakPct: pct(raw.weak?.perc),
    mediumPct: pct(raw.medium?.perc),
    strongPct: pct(raw.strong?.perc),
  };
}

function errorDetail(body: unknown, fallback: string): string {
  if (body && typeof body === "object" && "detail" in body) {
    const detail = (body as { detail?: unknown }).detail;
    if (typeof detail === "string" && detail.trim()) return detail.trim();
    if (Array.isArray(detail)) {
      const joined = detail
        .map((entry) => (entry && typeof entry === "object" && "msg" in entry ? String((entry as { msg?: unknown }).msg ?? "") : ""))
        .filter(Boolean)
        .join("; ");
      if (joined) return joined;
    }
  }
  return fallback;
}

async function lrFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const key = process.env.LEAKRADAR_API_KEY?.trim();
  if (!key) throw new LeakRadarError("LEAKRADAR_API_KEY is not configured on the server.", 503);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    const res = await fetch(`${LEAKRADAR_BASE}${path}`, {
      ...init,
      cache: "no-store",
      signal: controller.signal,
      headers: {
        Accept: "application/json",
        Authorization: `Bearer ${key}`,
        ...(init.body ? { "Content-Type": "application/json" } : {}),
        ...(init.headers ?? {}),
      },
    });
    const text = await res.text();
    let body: unknown = null;
    if (text) {
      try {
        body = JSON.parse(text);
      } catch {
        body = null;
      }
    }
    if (!res.ok) {
      const detail = errorDetail(body, text.slice(0, 200).trim() || res.statusText);
      throw new LeakRadarError(`LeakRadar ${res.status}: ${detail}`, res.status);
    }
    return body as T;
  } catch (error) {
    if (error instanceof LeakRadarError) throw error;
    if (error instanceof Error && error.name === "AbortError") throw new LeakRadarError("LeakRadar request timed out.", 504);
    throw new LeakRadarError(`LeakRadar request failed: ${error instanceof Error ? error.message : "network error"}`, 502);
  } finally {
    clearTimeout(timer);
  }
}

export async function leakradarUsage(): Promise<LeakRadarUsage> {
  const [usage, profile] = await Promise.all([
    lrFetch<{ plan_name?: unknown; is_paid?: unknown; requests_daily?: { used?: unknown; limit?: unknown } }>("/profile/usage"),
    lrFetch<{ subscription_points?: unknown; extra_points?: unknown; subscription_end_date?: unknown }>("/profile"),
  ]);
  const subPoints = typeof profile.subscription_points === "number" ? profile.subscription_points : 0;
  const extraPoints = typeof profile.extra_points === "number" ? profile.extra_points : 0;
  return {
    planName: typeof usage.plan_name === "string" ? usage.plan_name : null,
    isPaid: usage.is_paid === true,
    pointsRemaining: subPoints + extraPoints,
    subscriptionEndsAt: typeof profile.subscription_end_date === "string" ? profile.subscription_end_date : null,
    requestsDailyUsed: typeof usage.requests_daily?.used === "number" ? usage.requests_daily.used : null,
    requestsDailyLimit: typeof usage.requests_daily?.limit === "number" ? usage.requests_daily.limit : null,
  };
}

/** Domain-wide counts and customer password strength (read-only, no points). */
export async function leakradarDomainReport(domainInput: string): Promise<LeakRadarDomainReport> {
  const domain = normalizeDomain(domainInput);
  if (!domain) throw new LeakRadarError("Enter a valid domain (e.g. example.com).", 400);
  const raw = await lrFetch<{
    employees_compromised?: unknown;
    third_parties_compromised?: unknown;
    customers_compromised?: unknown;
    customer_passwords?: RawPasswordSummary;
  }>(`/search/domain/${encodeURIComponent(domain)}`);
  const count = (value: unknown) => (typeof value === "number" ? value : 0);
  return {
    domain,
    employeesCompromised: count(raw.employees_compromised),
    thirdPartiesCompromised: count(raw.third_parties_compromised),
    customersCompromised: count(raw.customers_compromised),
    customerPasswords: toPasswordSummary(raw.customer_passwords),
  };
}

/** List (masked until unlocked) leak records for a domain category. */
export async function leakradarDomainLeaks(
  domainInput: string,
  opts: { category?: LeakRadarCategory; page?: number; pageSize?: number; search?: string } = {},
): Promise<LeakRadarPage> {
  const domain = normalizeDomain(domainInput);
  if (!domain) throw new LeakRadarError("Enter a valid domain (e.g. example.com).", 400);
  const category = opts.category && LEAKRADAR_CATEGORIES.includes(opts.category) ? opts.category : "customers";
  const params = new URLSearchParams();
  if (opts.page && opts.page > 1) params.set("page", String(Math.floor(opts.page)));
  if (opts.pageSize) params.set("page_size", String(Math.min(Math.max(Math.floor(opts.pageSize), 1), 1000)));
  if (opts.search?.trim()) params.set("search", opts.search.trim().slice(0, 128));
  const qs = params.toString();
  const raw = await lrFetch<RawPage>(`/search/domain/${encodeURIComponent(domain)}/${category}${qs ? `?${qs}` : ""}`);
  return toPage(raw);
}

/** Read-only lookup by email address or username. */
export async function leakradarSearchEmail(identifierInput: string, opts: { pageSize?: number } = {}): Promise<LeakRadarPage> {
  const identifier = identifierInput.trim().slice(0, 254);
  if (identifier.length < 3) throw new LeakRadarError("Enter an email address or username.", 400);
  const params = new URLSearchParams();
  params.set("page_size", String(Math.min(Math.max(Math.floor(opts.pageSize ?? 25), 1), 100)));
  const raw = await lrFetch<RawPage>(`/search/email?${params.toString()}`, {
    method: "POST",
    body: JSON.stringify({ email: identifier }),
  });
  return toPage(raw);
}

/** Unlock up to `max` locked records for a domain category (spends points). */
export async function leakradarUnlockDomain(
  domainInput: string,
  category: LeakRadarUnlockCategory,
  max: number,
): Promise<LeakRadarLeak[]> {
  const domain = normalizeDomain(domainInput);
  if (!domain) throw new LeakRadarError("Enter a valid domain (e.g. example.com).", 400);
  if (category !== "customers" && category !== "employees" && category !== "third_parties") {
    throw new LeakRadarError("Category must be customers, employees or third_parties.", 400);
  }
  const cap = Math.min(Math.max(Math.floor(max), 1), MAX_UNLOCK);
  const raw = await lrFetch<RawLeak[]>(`/search/domain/${encodeURIComponent(domain)}/${category}/unlock?max=${cap}`, {
    method: "POST",
  });
  return Array.isArray(raw) ? raw.map(toLeak) : [];
}

/** Unlock up to `max` locked records for an email/username (spends points). */
export async function leakradarUnlockEmail(identifierInput: string, max: number): Promise<LeakRadarLeak[]> {
  const identifier = identifierInput.trim().slice(0, 254);
  if (identifier.length < 3) throw new LeakRadarError("Enter an email address or username.", 400);
  const cap = Math.min(Math.max(Math.floor(max), 1), MAX_UNLOCK);
  const raw = await lrFetch<RawLeak[]>(`/search/email/unlock?max=${cap}`, {
    method: "POST",
    body: JSON.stringify({ email: identifier }),
  });
  return Array.isArray(raw) ? raw.map(toLeak) : [];
}

/** Unlock specific leak IDs (spends points). */
export async function leakradarUnlockIds(ids: string[]): Promise<LeakRadarLeak[]> {
  const leakIds = ids
    .map((id) => id.trim())
    .filter((id) => id.length > 0 && id.length <= 64)
    .slice(0, MAX_UNLOCK);
  if (!leakIds.length) return [];
  const raw = await lrFetch<RawLeak[]>("/unlock", {
    method: "POST",
    body: JSON.stringify({ leak_ids: leakIds }),
  });
  return Array.isArray(raw) ? raw.map(toLeak) : [];
}

export type LeakRadarAdvancedFilters = {
  /** URL substrings (matched with url_match_type, default contains). */
  url?: string[];
  urlMatchType?: "contains" | "starts_with" | "ends_with" | "exact";
  /** URL TLD filters, e.g. "com.au", "sa", "com.sa". */
  urlTld?: string[];
  /** Email TLD filters (email address of the leaked login), e.g. "com.au", "sa". */
  emailTld?: string[];
  /** Identifier type filter: true = email only, false = username only. */
  isEmail?: boolean;
  /** Only include leaks indexed on/after this UTC datetime. */
  addedFrom?: string;
  /** Only include leaks indexed on/before this UTC datetime. */
  addedTo?: string;
};

function advancedFilterBody(filters: LeakRadarAdvancedFilters): Record<string, unknown> {
  const body: Record<string, unknown> = {};
  const urls = (filters.url ?? []).map((value) => value.trim()).filter(Boolean).slice(0, 20);
  if (urls.length) {
    body.url = urls;
    body.url_match_type = filters.urlMatchType ?? "contains";
  }
  const tlds = (filters.urlTld ?? []).map((value) => value.trim().toLowerCase()).filter(Boolean).slice(0, 20);
  if (tlds.length) body.url_tld = tlds;
  const emailTlds = (filters.emailTld ?? []).map((value) => value.trim().toLowerCase()).filter(Boolean).slice(0, 20);
  if (emailTlds.length) body.email_tld = emailTlds;
  if (typeof filters.isEmail === "boolean") body.is_email = filters.isEmail;
  const addedFrom = filters.addedFrom?.trim();
  if (addedFrom) body.added_from = addedFrom.slice(0, 40);
  const addedTo = filters.addedTo?.trim();
  if (addedTo) body.added_to = addedTo.slice(0, 40);
  return body;
}

/** Validate an Android application package id (e.g. io.metamask). */
export function normalizePackage(pkgInput: string): string | null {
  const clean = pkgInput.trim().toLowerCase();
  return /^[a-z0-9_]+(\.[a-z0-9_]+)+$/.test(clean) && clean.length <= 120 ? clean : null;
}

/** Read-only list of leak entries for an Android application package (masked until unlocked). */
export async function leakradarApplicationLeaks(
  pkgInput: string,
  opts: { isEmail?: boolean; search?: string; page?: number; pageSize?: number } = {},
): Promise<LeakRadarPage> {
  const pkg = normalizePackage(pkgInput);
  if (!pkg) throw new LeakRadarError("Enter a valid Android package id (e.g. io.metamask).", 400);
  const params = new URLSearchParams();
  params.set("page_size", String(Math.min(Math.max(Math.floor(opts.pageSize ?? 25), 1), 1000)));
  if (opts.isEmail === true) params.set("is_email", "true");
  if (opts.isEmail === false) params.set("is_email", "false");
  if (opts.search?.trim()) params.set("search", opts.search.trim().slice(0, 128));
  if (opts.page && opts.page > 1) params.set("page", String(Math.floor(opts.page)));
  const raw = await lrFetch<RawPage>(`/search/applications/${encodeURIComponent(pkg)}/leaks?${params.toString()}`);
  return toPage(raw);
}

/** Unlock up to `max` locked entries for an Android application package (spends points). */
export async function leakradarUnlockApplication(
  pkgInput: string,
  opts: { isEmail?: boolean; search?: string; max: number },
): Promise<LeakRadarLeak[]> {
  const pkg = normalizePackage(pkgInput);
  if (!pkg) throw new LeakRadarError("Enter a valid Android package id (e.g. io.metamask).", 400);
  const cap = Math.min(Math.max(Math.floor(opts.max), 1), MAX_UNLOCK);
  const params = new URLSearchParams();
  params.set("max", String(cap));
  if (opts.isEmail === true) params.set("is_email", "true");
  if (opts.isEmail === false) params.set("is_email", "false");
  if (opts.search?.trim()) params.set("search", opts.search.trim().slice(0, 128));
  const raw = await lrFetch<RawLeak[]>(`/search/applications/${encodeURIComponent(pkg)}/unlock?${params.toString()}`, {
    method: "POST",
  });
  return Array.isArray(raw) ? raw.map(toLeak) : [];
}

/** Read-only advanced search (URL keywords / TLDs), masked until unlocked. */
export async function leakradarAdvancedSearch(
  filters: LeakRadarAdvancedFilters,
  opts: { page?: number; pageSize?: number } = {},
): Promise<LeakRadarPage> {
  const body = advancedFilterBody(filters);
  if (!Object.keys(body).length) throw new LeakRadarError("Provide a URL keyword or TLD filter.", 400);
  const params = new URLSearchParams();
  params.set("page_size", String(Math.min(Math.max(Math.floor(opts.pageSize ?? 25), 1), 1000)));
  if (opts.page && opts.page > 1) params.set("page", String(Math.floor(opts.page)));
  const raw = await lrFetch<RawPage>(`/search/advanced?${params.toString()}`, {
    method: "POST",
    body: JSON.stringify(body),
  });
  return toPage(raw);
}

/** Unlock up to `max` locked records matching URL filters (spends points). */
export async function leakradarUnlockAdvanced(filters: LeakRadarAdvancedFilters, max: number): Promise<LeakRadarLeak[]> {
  const body = advancedFilterBody(filters);
  if (!Object.keys(body).length) throw new LeakRadarError("Provide a URL keyword or TLD filter.", 400);
  const cap = Math.min(Math.max(Math.floor(max), 1), MAX_UNLOCK);
  const raw = await lrFetch<RawLeak[]>(`/search/advanced/unlock?max=${cap}`, {
    method: "POST",
    body: JSON.stringify(body),
  });
  return Array.isArray(raw) ? raw.map(toLeak) : [];
}

export type LeakRadarImportResult = { scanned: number; imported: number; duplicates: number; skipped: number };

/**
 * Store unlocked LeakRadar records as DARKWEB login credentials.
 * Records without a plaintext password (still locked) are skipped.
 */
export async function importLeakRadarLeaks(userId: string, leaks: LeakRadarLeak[]): Promise<LeakRadarImportResult> {
  const result: LeakRadarImportResult = { scanned: 0, imported: 0, duplicates: 0, skipped: 0 };
  for (const leak of leaks.slice(0, MAX_UNLOCK)) {
    result.scanned++;
    const login = leak.username?.trim();
    const password = leak.password;
    if (!login || !password || password.length > 16_384) {
      result.skipped++;
      continue;
    }
    const url = leak.url?.trim() || "https://leakradar.io";
    let host = "";
    try {
      host = new URL(url).hostname.replace(/^www\./i, "");
    } catch {
      /* keep empty host */
    }
    try {
      const created = await recordCredential({
        userId,
        kind: "LOGIN",
        login,
        label: host ? `${host} login (LeakRadar)` : "LeakRadar stealer-log login",
        provider: host || "LeakRadar",
        secret: password,
        masked: maskCredential(password),
        sourceUrl: url,
        sourceKind: "DARKWEB",
        sourceId: leak.id ? `leakradar:${leak.id}` : null,
        preset: "darkweb",
      });
      if (created) result.imported++;
      else result.duplicates++;
    } catch {
      result.skipped++;
    }
  }
  return result;
}
