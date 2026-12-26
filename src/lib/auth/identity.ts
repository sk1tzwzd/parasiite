/** Normalize a login username (letters, numbers, . _ -). */
export function normalizeUsername(raw: string): string | null {
  const u = raw.trim().toLowerCase().replace(/[^a-z0-9._-]/g, "").slice(0, 40);
  if (u.length < 2) return null;
  if (/^[._-]+$/.test(u)) return null;
  return u;
}

export function looksLikeEmail(raw: string): boolean {
  return raw.includes("@");
}

/** Synthetic mailbox for username-only accounts (not a real inbox). */
export function syntheticEmailForUsername(username: string): string {
  return `${username}@users.parasiite.local`;
}

export function normalizeEmail(raw: string): string {
  return raw.trim().toLowerCase().replace(/[^\w.@+-]/g, "").slice(0, 200);
}
