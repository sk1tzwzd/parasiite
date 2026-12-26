import { analyze } from "../claude";
import type { AnalysisResult } from "../types";

const MAX_CODE_CHARS = 60_000;

interface RegexRule {
  category: string;
  label: string;
  pattern: RegExp;
}

// Lightweight deterministic pre-pass. These hits are passed to PARASIITE AI as hints
// so the model can confirm, expand on, or dismiss them with full context.
const RULES: RegexRule[] = [
  { category: "Secrets", label: "Possible hardcoded AWS access key", pattern: /AKIA[0-9A-Z]{16}/ },
  { category: "Secrets", label: "Possible hardcoded private key", pattern: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
  { category: "Secrets", label: "Hardcoded password/secret assignment", pattern: /(password|passwd|secret|api[_-]?key|token)\s*[:=]\s*['"][^'"]{6,}['"]/i },
  { category: "Injection", label: "Use of eval()", pattern: /\beval\s*\(/ },
  { category: "Injection", label: "Dynamic Function constructor", pattern: /new\s+Function\s*\(/ },
  { category: "Injection", label: "Python exec()/eval()", pattern: /\b(?:exec|eval)\s*\(/ },
  { category: "Injection", label: "Shell command with string interpolation", pattern: /(exec|spawn|system|popen|os\.system|child_process)[^\n;]*(\+|\$\{|%s|f['"])/ },
  // SQL injection patterns
  { category: "SQL Injection", label: "SQL string concatenation with +", pattern: /(SELECT|INSERT|UPDATE|DELETE|FROM|WHERE|JOIN)[^;\n]*(\+\s*['"`]|\+\s*\w+|\$\{)/i },
  { category: "SQL Injection", label: "SQL format / %s interpolation", pattern: /(SELECT|INSERT|UPDATE|DELETE|execute|query)[^;\n]*%[sd]/i },
  { category: "SQL Injection", label: "Python f-string / .format in SQL", pattern: /(SELECT|INSERT|UPDATE|DELETE)[^;\n]*(f['"`]|\.format\s*\()/i },
  { category: "SQL Injection", label: "Template literal SQL query", pattern: /`[^`]*(SELECT|INSERT|UPDATE|DELETE|WHERE)[^`]*\$\{/i },
  { category: "SQL Injection", label: "Raw query / execute with string build", pattern: /\.(?:raw|execute|query|executemany)\s*\(\s*(?:f['"`]|['"`][^'"`]*\{|\w+\s*\+)/i },
  { category: "SQL Injection", label: " knex/sequelize raw with interpolation", pattern: /\.raw\s*\(\s*[`'"].*\$\{/i },
  { category: "SQL Injection", label: "PHP SQL concat / interpolation", pattern: /(\$_(?:GET|POST|REQUEST|COOKIE)|mysql_query|mysqli_query|pg_query)\s*\([^)]*(\.|\$)/i },
  { category: "SQL Injection", label: "ORDER BY / LIMIT with user input", pattern: /(ORDER\s+BY|LIMIT|OFFSET)\s*['"`]?\s*(\+|\$\{|%s|f['"`])/i },
  { category: "XSS", label: "dangerouslySetInnerHTML usage", pattern: /dangerouslySetInnerHTML/ },
  { category: "XSS", label: "Direct innerHTML assignment", pattern: /\.innerHTML\s*=/ },
  { category: "XSS", label: "document.write with dynamic data", pattern: /document\.write\s*\(/ },
  { category: "Cryptography", label: "Weak hash (MD5/SHA1)", pattern: /\b(md5|sha1)\b/i },
  { category: "Cryptography", label: "Insecure random (Math.random) for security", pattern: /Math\.random\s*\(/ },
  { category: "Transport", label: "Insecure HTTP URL", pattern: /http:\/\/(?!localhost|127\.0\.0\.1)/ },
  { category: "TLS", label: "Disabled TLS verification", pattern: /(rejectUnauthorized\s*:\s*false|verify\s*=\s*False|InsecureSkipVerify\s*:\s*true)/i },
];

export interface RegexHit {
  line: number;
  category: string;
  label: string;
  snippet: string;
}

export function regexPrePass(code: string): RegexHit[] {
  const hits: RegexHit[] = [];
  const lines = code.split(/\r?\n/);
  lines.forEach((line, idx) => {
    for (const rule of RULES) {
      if (rule.pattern.test(line)) {
        hits.push({
          line: idx + 1,
          category: rule.category,
          label: rule.label,
          snippet: line.trim().slice(0, 200),
        });
      }
    }
  });
  return hits;
}

export interface CodeScanInput {
  code: string;
  filename?: string;
  language?: string;
}

export async function scanCode({ code, filename, language }: CodeScanInput): Promise<AnalysisResult> {
  const trimmed = code.slice(0, MAX_CODE_CHARS);
  const truncated = code.length > MAX_CODE_CHARS;
  const hits = regexPrePass(trimmed);

  const hintBlock = hits.length
    ? hits.map((h) => `- L${h.line} [${h.category}] ${h.label}: ${h.snippet}`).join("\n")
    : "(no obvious pattern matches)";

  const numbered = trimmed
    .split(/\r?\n/)
    .map((line, i) => `${String(i + 1).padStart(4, " ")} | ${line}`)
    .join("\n");

  const evidence = `File: ${filename ?? "(pasted snippet)"}${language ? ` (language: ${language})` : ""}
${truncated ? "NOTE: input was truncated to fit the analysis window.\n" : ""}
Automated pattern pre-pass hits:
${hintBlock}

Source code (with line numbers):
\`\`\`
${numbered}
\`\`\``;

  return analyze({
    task: "Perform a static application security review of the following source code as PARASIITE AI. Prioritize SQL injection (string-built queries, format strings, template literals with user input), XSS, command injection, secrets, weak crypto, and SSRF. Reference OWASP/CWE where relevant and give remediation (parameterized queries, prepared statements). Confirm or dismiss the pre-pass hits — treat clear SQLi patterns as HIGH/CRITICAL.",
    evidence,
  });
}
