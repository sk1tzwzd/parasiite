/**
 * Hash-format detection for the cracking pipeline.
 *
 * Modes target hashcat 6.2.x (the version packaged in the cracker sidecar).
 * Detection is deliberately conservative: an unrecognised 32/40-char hex value
 * is NOT guessed (the operator picks the type manually in the manual form).
 * Only self-describing hash formats are tagged automatically.
 */

export type CrackFormat = {
  /** Stable id stored on credentials/jobs. */
  id: string;
  /** Human label shown in UI. */
  label: string;
  /** hashcat -m mode number. */
  mode: number;
  /** Whole-string pattern. */
  pattern: RegExp;
  /** Optional additional constraint (e.g. JWT alg). */
  check?: (value: string) => boolean;
  /** Approximate speed class for UI ordering (1 = fast, 3 = slow). */
  cost: 1 | 2 | 3;
  note?: string;
};

function jwtAlgHs256(token: string): boolean {
  try {
    const header = token.split(".")[0] ?? "";
    const json = Buffer.from(header.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8");
    const parsed = JSON.parse(json) as { alg?: unknown };
    return parsed.alg === "HS256";
  } catch {
    return false;
  }
}

export const CRACK_FORMATS: CrackFormat[] = [
  {
    id: "phpass",
    label: "WordPress / phpass ($P$ / $H$)",
    mode: 400,
    pattern: /^\$(?:P|H)\$[A-Za-z0-9./]{31}$/,
    cost: 2,
    note: "WordPress and many PHP apps (phpass portable hash).",
  },
  {
    id: "bcrypt",
    label: "bcrypt ($2a$ / $2b$ / $2y$)",
    mode: 3200,
    pattern: /^\$2[abxy]\$\d{2}\$[./A-Za-z0-9]{53}$/,
    cost: 3,
    note: "Cost factor 10+ is slow on CPU; dictionary + rules only.",
  },
  {
    id: "mysql41",
    label: "MySQL 4.1+ (*HEX40)",
    mode: 300,
    pattern: /^\*[A-Fa-f0-9]{40}$/,
    cost: 1,
    note: "MySQL PASSWORD() / mysql_native_password double-SHA1.",
  },
  {
    id: "md5crypt",
    label: "MD5 crypt ($1$)",
    mode: 500,
    pattern: /^\$1\$[./A-Za-z0-9]{1,8}\$[./A-Za-z0-9]{22}$/,
    cost: 1,
  },
  {
    id: "sha256crypt",
    label: "SHA-256 crypt ($5$)",
    mode: 7400,
    pattern: /^\$5\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{43}$/,
    cost: 2,
  },
  {
    id: "sha512crypt",
    label: "SHA-512 crypt ($6$)",
    mode: 1800,
    pattern: /^\$6\$(?:rounds=\d+\$)?[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{86}$/,
    cost: 2,
  },
  {
    id: "django",
    label: "Django PBKDF2-SHA256",
    mode: 10000,
    pattern: /^pbkdf2_sha256\$\d{1,9}\$[A-Za-z0-9+/=]{1,64}\$[A-Za-z0-9+/=]{20,64}$/,
    cost: 2,
    note: "Iteration count is embedded; high iterations are slow on CPU.",
  },
  {
    id: "drupal7",
    label: "Drupal 7 ($S$)",
    mode: 7900,
    pattern: /^\$S\$[A-Za-z0-9./]{52}$/,
    cost: 2,
  },
  {
    id: "jwt_hs256",
    label: "JWT (HS256 weak secret)",
    mode: 16500,
    pattern: /^eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*$/,
    check: jwtAlgHs256,
    cost: 1,
    note: "Recovers the HMAC secret; use the JWT forge check afterwards.",
  },
];

export const CRACK_FORMAT_BY_ID = new Map(CRACK_FORMATS.map((format) => [format.id, format]));

/** Detect a self-describing hash format; null when unknown (never guesses). */
export function detectHashFormat(value: string): CrackFormat | null {
  const v = value.trim();
  if (!v || v.length > 4096) return null;
  for (const format of CRACK_FORMATS) {
    if (!format.pattern.test(v)) continue;
    if (format.check && !format.check(v)) continue;
    return format;
  }
  return null;
}

/** Short display mask for a hash value; the raw hash stays in the vault. */
export function maskHash(value: string): string {
  const v = value.trim();
  if (v.length <= 10) return maskCredentialLike(v);
  return `${v.slice(0, 6)}…${v.slice(-4)} (${v.length})`;
}

function maskCredentialLike(value: string): string {
  if (value.length <= 2) return "*".repeat(value.length);
  return `${value.slice(0, 1)}${"*".repeat(Math.max(1, value.length - 2))}${value.slice(-1)}`;
}

export const CRACK_ATTACKS = ["DICT", "DICT_RULES", "MASK", "HYBRID"] as const;
export type CrackAttack = (typeof CRACK_ATTACKS)[number];

/** hashcat built-in rulesets shipped with the `hashcat` package (subset). */
export const CRACK_RULES = ["best64", "dive", "toggles1", "rockyou-30000"] as const;
export type CrackRule = (typeof CRACK_RULES)[number];

export const CRACK_BUDGET_MIN = 30;
export const CRACK_BUDGET_MAX = 1800;
export const CRACK_BATCH_MAX = 200;
