/**
 * Upload / filename policy for PARASIITE itself and for website-scan findings.
 */

/** Extensions that are often blocked as "PHP" but still execute on misconfigured hosts. */
export const DANGEROUS_WEB_SHELL_EXTENSIONS = [
  "php",
  "php3",
  "php4",
  "php5",
  "php7",
  "php8",
  "phtml",
  "phar",
  "phps",
  "pht",
  "pgif",
  "shtml",
  "asp",
  "aspx",
  "ashx",
  "asmx",
  "jsp",
  "jspx",
  "cgi",
  "pl",
  "py",
  "rb",
  "exe",
  "dll",
  "so",
  "bat",
  "cmd",
  "ps1",
  "vbs",
  "wsf",
  "scr",
  "msi",
  "com",
  "jar",
  "war",
  "htaccess",
  "htpasswd",
] as const;

/** Double-extension / content-type tricks commonly used to bypass naive filters. */
export const BYPASS_EXTENSION_SAMPLES = [
  "shell.php",
  "shell.phtml",
  "shell.php5",
  "shell.phar",
  "shell.php.jpg",
  "shell.jpg.php",
  "shell.php%00.jpg",
  "shell.asp",
  "shell.aspx",
  "shell.jsp",
  "shell.cgi",
  ".htaccess",
] as const;

const CODE_ALLOWED = new Set([
  "js", "mjs", "cjs", "ts", "tsx", "jsx", "vue", "svelte",
  "py", "rb", "go", "rs", "java", "kt", "kts", "swift", "cs",
  "c", "cc", "cpp", "cxx", "h", "hpp", "hh",
  "php", "phtml", // allowed as *source to scan*, not as executable upload to our server
  "sql", "sh", "bash", "zsh", "ps1",
  "html", "htm", "css", "scss", "less",
  "json", "yml", "yaml", "toml", "xml", "txt", "md", "markdown",
  "env", "ini", "cfg", "conf",
]);

const MANIFEST_ALLOWED = new Set([
  "json", "txt", "lock", "toml", "yml", "yaml", "mod", "sum",
]);

const MANIFEST_NAMES = new Set([
  "package.json",
  "package-lock.json",
  "yarn.lock",
  "pnpm-lock.yaml",
  "requirements.txt",
  "pipfile",
  "pipfile.lock",
  "cargo.toml",
  "cargo.lock",
  "go.mod",
  "go.sum",
  "composer.json",
  "composer.lock",
  "gemfile",
  "gemfile.lock",
  "poetry.lock",
  "pyproject.toml",
]);

/** Binary / archive types we never accept as scan uploads. */
const BLOCKED_BINARY = new Set([
  "exe", "dll", "so", "dylib", "bin", "dat",
  "zip", "rar", "7z", "gz", "tgz", "bz2", "xz", "tar",
  "iso", "img", "dmg",
  "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx",
  "png", "jpg", "jpeg", "gif", "webp", "ico", "bmp", "svg",
  "mp3", "mp4", "wav", "avi", "mov", "webm",
  "wasm", "class", "o", "obj", "a", "lib",
  "apk", "ipa", "deb", "rpm", "msi",
]);

export const MAX_CODE_UPLOAD_BYTES = 400_000;
export const MAX_MANIFEST_UPLOAD_BYTES = 800_000;

export function extensionOf(filename: string): string {
  const base = sanitizeFilename(filename);
  const parts = base.toLowerCase().split(".");
  if (parts.length < 2) return "";
  return parts[parts.length - 1] ?? "";
}

/** Strip path traversal and keep a safe basename. */
export function sanitizeFilename(name: string): string {
  const cleaned = name
    .replace(/\0/g, "")
    .replace(/[\u0001-\u001f\u007f]/g, "")
    .replace(/\\/g, "/")
    .split("/")
    .pop()
    ?.trim() ?? "upload";
  return cleaned.slice(0, 180) || "upload";
}

/** Strip control chars from free-text fields (names, labels). */
export function sanitizeText(input: string, max = 200): string {
  return input
    .replace(/\0/g, "")
    .replace(/[\u0001-\u001f\u007f]/g, "")
    .trim()
    .slice(0, max);
}

export type UploadKind = "code" | "manifest";

export type UploadCheckResult =
  | { ok: true; filename: string }
  | { ok: false; error: string };

export function validateUploadFilename(
  rawName: string,
  kind: UploadKind
): UploadCheckResult {
  const filename = sanitizeFilename(rawName);
  const ext = extensionOf(filename);
  const lower = filename.toLowerCase();

  if (BLOCKED_BINARY.has(ext)) {
    return {
      ok: false,
      error: `Blocked file type .${ext}. Upload text source or dependency manifests only.`,
    };
  }

  if (kind === "code") {
    if (!ext || !CODE_ALLOWED.has(ext)) {
      return {
        ok: false,
        error: `Code uploads must use an allowed source extension (got "${filename}").`,
      };
    }
    return { ok: true, filename };
  }

  // manifest
  if (MANIFEST_NAMES.has(lower) || MANIFEST_ALLOWED.has(ext)) {
    return { ok: true, filename };
  }
  return {
    ok: false,
    error: `Manifest must be package.json, lockfile, requirements.txt, or similar (got "${filename}").`,
  };
}

export function validateUploadSize(byteLength: number, kind: UploadKind): UploadCheckResult {
  const max = kind === "code" ? MAX_CODE_UPLOAD_BYTES : MAX_MANIFEST_UPLOAD_BYTES;
  if (byteLength > max) {
    return {
      ok: false,
      error: `File too large (max ${Math.round(max / 1000)}KB for ${kind} uploads).`,
    };
  }
  return { ok: true, filename: "" };
}

/** Parse accept= attribute values into a set of extensions / MIME tokens. */
export function parseAcceptAttribute(accept: string): {
  extensions: Set<string>;
  mimes: Set<string>;
  hasWildcard: boolean;
} {
  const extensions = new Set<string>();
  const mimes = new Set<string>();
  let hasWildcard = false;
  for (const part of accept.split(",").map((p) => p.trim().toLowerCase()).filter(Boolean)) {
    if (part === "*/*" || part === "*" || part === ".*") {
      hasWildcard = true;
      continue;
    }
    if (part.startsWith(".")) {
      extensions.add(part.slice(1));
      continue;
    }
    if (part.includes("/")) {
      mimes.add(part);
      if (part.endsWith("/*")) hasWildcard = true;
      continue;
    }
    extensions.add(part.replace(/^\./, ""));
  }
  return { extensions, mimes, hasWildcard };
}

/**
 * Given a client-side accept= filter, find dangerous extensions that are NOT blocked.
 * Classic bug: block .php but allow .phtml / .php5 / .phar.
 */
export function findAcceptBypassGaps(accept: string): string[] {
  const { extensions, mimes, hasWildcard } = parseAcceptAttribute(accept);
  if (hasWildcard) {
    return [...DANGEROUS_WEB_SHELL_EXTENSIONS];
  }
  if (extensions.size === 0 && mimes.size === 0) {
    // Empty accept = browser allows anything
    return [...DANGEROUS_WEB_SHELL_EXTENSIONS];
  }

  // If accept is a whitelist of safe types (images, pdf), dangerous ones are blocked — good.
  // If accept explicitly lists php but not phtml, that's a gap.
  // If accept is image/* only, dangerous extensions are not in the list — client-side blocked (server may still be open).
  const gaps: string[] = [];

  const blocksPhpFamily =
    extensions.has("php") ||
    mimes.has("application/x-httpd-php") ||
    mimes.has("application/php") ||
    mimes.has("text/php");

  // Whitelist style: only listed extensions allowed
  const looksLikeWhitelist =
    extensions.size > 0 &&
    ![...extensions].some((e) => (DANGEROUS_WEB_SHELL_EXTENSIONS as readonly string[]).includes(e));

  if (looksLikeWhitelist) {
    // Client blocks shells; still note server must enforce — returned empty for "bypass" list
    // but caller should still warn about client-only enforcement.
    return [];
  }

  // Denylist style inferred when many types or when php is mentioned alongside images
  for (const ext of DANGEROUS_WEB_SHELL_EXTENSIONS) {
    if (extensions.has(ext)) continue; // explicitly allowed — worse, but not a "bypass"
    // If they block php specifically but not this sibling:
    if (blocksPhpFamily && ext !== "php" && ["phtml", "php3", "php4", "php5", "php7", "php8", "phar", "pht", "phps"].includes(ext)) {
      gaps.push(ext);
    }
  }

  // No php in accept at all but accept includes vague "application/*" etc.
  if (mimes.has("application/*") || mimes.has("text/*")) {
    for (const ext of ["phtml", "phar", "php5", "aspx", "jsp", "cgi"]) {
      if (!gaps.includes(ext)) gaps.push(ext);
    }
  }

  return gaps;
}

export const CODE_ACCEPT =
  ".js,.mjs,.cjs,.ts,.tsx,.jsx,.vue,.svelte,.py,.rb,.go,.rs,.java,.kt,.swift,.cs,.c,.cpp,.h,.hpp,.php,.phtml,.sql,.sh,.bash,.html,.htm,.css,.scss,.json,.yml,.yaml,.toml,.xml,.txt,.md";

export const MANIFEST_ACCEPT =
  "package.json,package-lock.json,yarn.lock,pnpm-lock.yaml,requirements.txt,Pipfile,Pipfile.lock,Cargo.toml,Cargo.lock,go.mod,go.sum,composer.json,composer.lock,Gemfile,Gemfile.lock,poetry.lock,pyproject.toml,.json,.txt,.toml,.yml,.yaml,.lock";
