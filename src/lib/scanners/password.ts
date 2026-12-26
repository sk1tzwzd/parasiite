import { createHash } from "node:crypto";
import { analyze } from "../claude";
import type { AnalysisResult } from "../types";

const COMMON_PASSWORDS = new Set(
  [
    "password", "password1", "password123", "123456", "12345678", "123456789", "1234567890",
    "qwerty", "qwerty123", "abc123", "letmein", "welcome", "admin", "admin123", "root",
    "iloveyou", "monkey", "dragon", "master", "login", "passw0rd", "football", "baseball",
    "sunshine", "princess", "starwars", "freedom", "whatever", "trustno1", "000000",
    "111111", "123123", "654321", "superman", "batman", "shadow", "michael", "jennifer",
    "hunter", "buster", "soccer", "harley", "ranger", "thomas", "robert", "access",
  ].map((p) => p.toLowerCase())
);

const KEYBOARD_SEQUENCES = ["qwerty", "asdfgh", "zxcvbn", "12345", "67890", "abcdef"];

export interface PasswordScanInput {
  password?: string;
  passwords?: string[];
  labels?: string[];
}

interface StrengthReport {
  label: string;
  length: number;
  score: number; // 0-4
  entropyBits: number;
  hasLower: boolean;
  hasUpper: boolean;
  hasDigit: boolean;
  hasSymbol: boolean;
  isCommon: boolean;
  hasSequence: boolean;
  hasRepeat: boolean;
  breachCount: number | null;
  issues: string[];
}

function charsetSize(pw: string): number {
  let size = 0;
  if (/[a-z]/.test(pw)) size += 26;
  if (/[A-Z]/.test(pw)) size += 26;
  if (/[0-9]/.test(pw)) size += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) size += 33;
  return Math.max(size, 1);
}

function estimateEntropy(pw: string): number {
  return Math.round(pw.length * Math.log2(charsetSize(pw)));
}

function scorePassword(pw: string): number {
  let score = 0;
  if (pw.length >= 8) score++;
  if (pw.length >= 12) score++;
  if (/[a-z]/.test(pw) && /[A-Z]/.test(pw)) score++;
  if (/[0-9]/.test(pw) && /[^a-zA-Z0-9]/.test(pw)) score++;
  if (COMMON_PASSWORDS.has(pw.toLowerCase()) || pw.length < 6) score = Math.min(score, 0);
  return Math.min(4, score);
}

async function hibpCount(password: string): Promise<number | null> {
  try {
    const hash = createHash("sha1").update(password, "utf8").digest("hex").toUpperCase();
    const prefix = hash.slice(0, 5);
    const suffix = hash.slice(5);
    const res = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
      headers: { "Add-Padding": "true", "User-Agent": "PARASIITE-Security-Suite/1.0" },
    });
    if (!res.ok) return null;
    const text = await res.text();
    for (const line of text.split("\n")) {
      const [suf, count] = line.trim().split(":");
      if (suf === suffix) return Number(count) || 0;
    }
    return 0;
  } catch {
    return null;
  }
}

function analyzeOne(password: string, label: string, breachCount: number | null): StrengthReport {
  const lower = password.toLowerCase();
  const hasSequence = KEYBOARD_SEQUENCES.some((s) => lower.includes(s));
  const hasRepeat = /(.)\1{2,}/.test(password);
  const isCommon = COMMON_PASSWORDS.has(lower);
  const issues: string[] = [];

  if (password.length < 8) issues.push("Shorter than 8 characters");
  if (password.length < 12) issues.push("Below recommended 12+ character length");
  if (!/[a-z]/.test(password)) issues.push("Missing lowercase letters");
  if (!/[A-Z]/.test(password)) issues.push("Missing uppercase letters");
  if (!/[0-9]/.test(password)) issues.push("Missing digits");
  if (!/[^a-zA-Z0-9]/.test(password)) issues.push("Missing symbols");
  if (isCommon) issues.push("Appears on common-password lists");
  if (hasSequence) issues.push("Contains keyboard/sequential pattern");
  if (hasRepeat) issues.push("Contains repeated characters");
  if (breachCount !== null && breachCount > 0) {
    issues.push(`Found in ${breachCount.toLocaleString()} known breach(es) (HIBP)`);
  }

  return {
    label,
    length: password.length,
    score: scorePassword(password),
    entropyBits: estimateEntropy(password),
    hasLower: /[a-z]/.test(password),
    hasUpper: /[A-Z]/.test(password),
    hasDigit: /[0-9]/.test(password),
    hasSymbol: /[^a-zA-Z0-9]/.test(password),
    isCommon,
    hasSequence,
    hasRepeat,
    breachCount,
    issues,
  };
}

export async function scanPasswords(input: PasswordScanInput): Promise<AnalysisResult> {
  const list: { password: string; label: string }[] = [];
  if (input.password?.trim()) list.push({ password: input.password, label: input.labels?.[0] ?? "password-1" });
  if (input.passwords?.length) {
    input.passwords.forEach((p, i) => {
      if (p?.trim()) list.push({ password: p, label: input.labels?.[i] ?? `password-${i + 1}` });
    });
  }
  if (list.length === 0) throw new Error("Provide at least one password to analyze.");
  if (list.length > 20) throw new Error("Maximum 20 passwords per scan.");

  const reports: StrengthReport[] = [];
  for (const item of list) {
    const breach = await hibpCount(item.password);
    reports.push(analyzeOne(item.password, item.label, breach));
  }

  // Never send raw passwords to Claude — only structural metrics.
  const evidence = reports
    .map((r) => {
      return `Label: ${r.label}
Length: ${r.length}
Strength score: ${r.score}/4
Entropy (est.): ${r.entropyBits} bits
Charset: lower=${r.hasLower} upper=${r.hasUpper} digit=${r.hasDigit} symbol=${r.hasSymbol}
Common password: ${r.isCommon}
Keyboard/sequence pattern: ${r.hasSequence}
Repeated chars: ${r.hasRepeat}
HIBP breach count: ${r.breachCount === null ? "unavailable" : r.breachCount}
Issues: ${r.issues.length ? r.issues.join("; ") : "none"}`;
    })
    .join("\n\n---\n\n");

  return analyze({
    task: `You are reviewing password-strength and breach-exposure reports. Raw passwords are NEVER included — only metrics. Produce findings for weak passwords, breached passwords (HIBP count > 0), common passwords, low entropy, and missing character classes. Recommend passphrases / password managers / MFA. Severity: breached or common = CRITICAL/HIGH; short/weak = HIGH/MEDIUM; missing classes = MEDIUM/LOW.`,
    evidence,
  });
}
