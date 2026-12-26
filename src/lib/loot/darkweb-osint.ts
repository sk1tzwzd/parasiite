/**
 * Dark-web / infostealer OSINT (Hudson Rock public domain endpoint).
 * Read-only intelligence: how many stealer-log records exist for a domain,
 * which login URLs were harvested and by which stealer families. No credential
 * values are returned by the public endpoint; nothing is used to log in.
 */
export type DarkwebOsint = {
  domain: string;
  total: number;
  users: number;
  employees: number;
  thirdParties: number;
  lastUserCompromised: string | null;
  stealerFamilies: Record<string, number>;
  passwordStats: { total: number; weakPct: number } | null;
  topUrls: Array<{ url: string; occurrence: number }>;
  resetTokenUrls: string[];
};

export async function fetchDarkwebOsint(domain: string): Promise<DarkwebOsint | null> {
  const clean = domain.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "");
  if (!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(clean)) return null;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 20_000);
  try {
    const res = await fetch(
      `https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain=${encodeURIComponent(clean)}`,
      { signal: controller.signal, headers: { Accept: "application/json" } }
    );
    if (!res.ok) return null;
    const j = (await res.json()) as {
      total?: number;
      users?: number;
      employees?: number;
      third_parties?: number;
      last_user_compromised?: string;
      stealerFamilies?: Record<string, number>;
      userPasswords?: { totalPass?: number; weak?: { perc?: number }; too_weak?: { perc?: number } };
      data?: { all_urls?: Array<{ url?: string; occurrence?: number }> };
    };
    const urls = (j.data?.all_urls ?? [])
      .filter((u) => typeof u.url === "string")
      .map((u) => ({ url: u.url as string, occurrence: u.occurrence ?? 0 }));
    const wp = j.userPasswords;
    return {
      domain: clean,
      total: j.total ?? 0,
      users: j.users ?? 0,
      employees: j.employees ?? 0,
      thirdParties: j.third_parties ?? 0,
      lastUserCompromised: j.last_user_compromised && !j.last_user_compromised.startsWith("1970") ? j.last_user_compromised : null,
      stealerFamilies: j.stealerFamilies ?? {},
      passwordStats: wp?.totalPass ? { total: wp.totalPass, weakPct: (wp.weak?.perc ?? 0) + (wp.too_weak?.perc ?? 0) } : null,
      topUrls: urls.slice(0, 40),
      resetTokenUrls: urls.filter((u) => /reset_password\/\d+\/[a-f0-9]{16,}/i.test(u.url)).map((u) => u.url).slice(0, 25),
    };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}
