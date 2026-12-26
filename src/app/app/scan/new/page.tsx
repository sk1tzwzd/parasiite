"use client";

import { useRouter } from "next/navigation";
import { useRef, useState } from "react";
import { Code2, Globe, Package, KeyRound, Network, Cpu, Bot, Loader2, Upload, AlertTriangle, ShieldAlert, Cloud } from "lucide-react";
import type { ScanType } from "@/lib/types";
import { AI_NAME } from "@/lib/site";
import {
  CODE_ACCEPT,
  MANIFEST_ACCEPT,
  MAX_CODE_UPLOAD_BYTES,
  MAX_MANIFEST_UPLOAD_BYTES,
  validateUploadFilename,
  validateUploadSize,
} from "@/lib/upload-policy";

const TABS: { type: ScanType; label: string; icon: typeof Code2; hint: string }[] = [
  { type: "CODE", label: "Code", icon: Code2, hint: "Paste or upload source for static analysis." },
  {
    type: "WEBSITE",
    label: "Website",
    icon: Globe,
    hint: "Deep crawl + XSS/SQLi probes + Nuclei + SQLMap + default-admin and HTTP rate-limit checks (authorized targets only).",
  },
  { type: "DEPENDENCY", label: "Dependencies", icon: Package, hint: "Manifest vs the OSV.dev CVE database." },
  { type: "PASSWORD", label: "Passwords", icon: KeyRound, hint: "Strength scoring + HIBP breach check (k-anonymity)." },
  { type: "NETWORK", label: "Network", icon: Network, hint: "Ports, DNS, SPF/DMARC and a TLS deep check." },
  {
    type: "AIINFRA",
    label: "AI/GPU Infra",
    icon: Cpu,
    hint: "Find exposed unauthenticated AI services (Ray, Jupyter, Ollama, ComfyUI, vLLM, Triton, MLflow, Docker/K8s) on hosts you own.",
  },
  {
    type: "LLM",
    label: "AI / LLM",
    icon: Bot,
    hint: "Find an AI chatbot/assistant and test it for prompt injection, insecure output handling, system-prompt leakage and excessive agency (authorized targets only).",
  },
  {
    type: "SECRETS",
    label: "Secrets",
    icon: ShieldAlert,
    hint: "Paste a public share link (Claude/ChatGPT/gist/pastebin) to scan for leaked API keys and wallets.",
  },
  {
    type: "STORAGE",
    label: "Storage",
    icon: Cloud,
    hint: "Check one S3/GCS/Azure bucket for anonymous listing. One listing request; object bodies are not downloaded.",
  },
];

export default function NewScanPage() {
  const router = useRouter();
  const [type, setType] = useState<ScanType>("CODE");
  const [name, setName] = useState("");
  const [code, setCode] = useState("");
  const [filename, setFilename] = useState("");
  const [language, setLanguage] = useState("");
  const [url, setUrl] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [activeTests, setActiveTests] = useState(true);
  const [manifestContent, setManifestContent] = useState("");
  const [manifest, setManifest] = useState("auto");
  const [passwordText, setPasswordText] = useState("");
  const [host, setHost] = useState("");
  const [portsText, setPortsText] = useState("");
  const [validate, setValidate] = useState(false);
  const [monitoringEnabled, setMonitoringEnabled] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);

  // Advanced request options (authenticated / rate-limited scans)
  const [useCustomHeader, setUseCustomHeader] = useState(false);
  const [customHeader, setCustomHeader] = useState("");
  const [rateLimit, setRateLimit] = useState(false);
  const [useProxies, setUseProxies] = useState(false);
  const [proxies, setProxies] = useState("");

  function handleFile(e: React.ChangeEvent<HTMLInputElement>, target: "code" | "manifest") {
    const file = e.target.files?.[0];
    e.target.value = "";
    if (!file) return;

    const kind = target === "code" ? "code" : "manifest";
    const nameCheck = validateUploadFilename(file.name, kind);
    if (!nameCheck.ok) {
      setError(nameCheck.error);
      return;
    }
    const sizeCheck = validateUploadSize(file.size, kind);
    if (!sizeCheck.ok) {
      setError(sizeCheck.error);
      return;
    }

    const reader = new FileReader();
    reader.onload = () => {
      const text = String(reader.result ?? "");
      const textBytes = new TextEncoder().encode(text).length;
      const textSize = validateUploadSize(textBytes, kind);
      if (!textSize.ok) {
        setError(textSize.error);
        return;
      }
      setError(null);
      if (target === "code") {
        setCode(text);
        setFilename(nameCheck.filename);
      } else {
        setManifestContent(text);
        setFilename(nameCheck.filename);
        if (nameCheck.filename === "package.json") setManifest("package.json");
        else if (nameCheck.filename === "package-lock.json") setManifest("package-lock.json");
        else if (nameCheck.filename === "requirements.txt") setManifest("requirements.txt");
      }
      if (!name) setName(nameCheck.filename);
    };
    reader.onerror = () => setError("Could not read that file.");
    reader.readAsText(file);
  }

  async function submit() {
    setError(null);
    if (!name.trim()) return setError("Give this scan a target name.");
    if ((type === "WEBSITE" || type === "NETWORK" || type === "AIINFRA" || type === "LLM" || type === "STORAGE") && !authorized) {
      return setError("You must confirm you are authorized to scan this target.");
    }
    if (type === "CODE" && filename) {
      const check = validateUploadFilename(filename, "code");
      if (!check.ok) return setError(check.error);
    }
    if (type === "DEPENDENCY" && filename) {
      const check = validateUploadFilename(filename, "manifest");
      if (!check.ok) return setError(check.error);
    }

    setLoading(true);
    try {
      const payload: Record<string, unknown> = {
        type,
        name,
        monitoringEnabled: type === "PASSWORD" ? false : monitoringEnabled,
      };
      if (type === "CODE") Object.assign(payload, { code, filename, language });
      if (type === "WEBSITE") Object.assign(payload, { url, authorized, activeTests });
      if (type === "DEPENDENCY") Object.assign(payload, { manifestContent, manifest, filename });
      if (type === "PASSWORD") {
        const passwords = passwordText
          .split(/\r?\n/)
          .map((l) => l.trim())
          .filter(Boolean);
        Object.assign(payload, { passwords });
      }
      if (type === "NETWORK") Object.assign(payload, { host, authorized });
      if (type === "AIINFRA") {
        const ports = portsText
          .split(/[\s,]+/)
          .map((p) => parseInt(p, 10))
          .filter((p) => Number.isInteger(p) && p >= 1 && p <= 65535);
        Object.assign(payload, { host, authorized, ...(ports.length ? { ports } : {}) });
      }
      if (type === "LLM") Object.assign(payload, { url, authorized });
      if (type === "SECRETS") Object.assign(payload, { url, validate });
      if (type === "STORAGE") Object.assign(payload, { url, authorized });

      // Advanced request options apply to any scan that hits the target.
      if (useCustomHeader && customHeader.trim()) payload.customHeader = customHeader.trim();
      if (rateLimit) payload.rateLimit = true;
      if (useProxies && proxies.trim()) payload.proxies = proxies;

      const res = await fetch("/api/scans", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Scan failed.");
      router.push(`/app/scans/${data.id}`);
    } catch (e) {
      setError((e as Error).message);
      setLoading(false);
    }
  }

  const current = TABS.find((t) => t.type === type)!;

  return (
    <div className="mx-auto max-w-3xl space-y-6">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight">New scan</h1>
        <p className="mt-1 text-sm text-[var(--muted)]">
          {AI_NAME} analyses the collected evidence and reports prioritised findings with remediation advice.
        </p>
      </div>

      <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-8">
        {TABS.map((tab) => {
          const Icon = tab.icon;
          const active = type === tab.type;
          return (
            <button
              key={tab.type}
              type="button"
              onClick={() => {
                setError(null);
                setType(tab.type);
              }}
              className={`card flex flex-col items-center gap-2 p-3 text-xs font-medium transition-colors ${
                active
                  ? "ring-1 ring-[var(--accent)] text-[var(--accent)]"
                  : "text-[var(--muted)] hover:text-[var(--foreground)]"
              }`}
              title={tab.hint}
            >
              <Icon size={18} />
              {tab.label}
            </button>
          );
        })}
      </div>

      <div className="card space-y-5 p-6">
        <p className="text-sm text-[var(--muted)]">{current.hint}</p>

        <Field label="Target name">
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. marketing-site" className="input" />
        </Field>

        {type === "CODE" && (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <button type="button" onClick={() => fileRef.current?.click()} className="btn-secondary btn-sm">
                <Upload size={14} /> Upload file
              </button>
              <input ref={fileRef} type="file" accept={CODE_ACCEPT} className="hidden" onChange={(e) => handleFile(e, "code")} />
              <span className="text-xs text-[var(--muted)]">Max {(MAX_CODE_UPLOAD_BYTES / 1024).toFixed(0)} KB</span>
            </div>
            <Field label="Filename (optional)">
              <input value={filename} onChange={(e) => setFilename(e.target.value)} className="input" />
            </Field>
            <Field label="Language (optional)">
              <input value={language} onChange={(e) => setLanguage(e.target.value)} placeholder="javascript, python, …" className="input" />
            </Field>
            <Field label="Source">
              <textarea value={code} onChange={(e) => setCode(e.target.value)} rows={14} className="input font-mono !text-xs" />
            </Field>
          </>
        )}

        {type === "WEBSITE" && (
          <>
            <Field label="URL">
              <input value={url} onChange={(e) => setUrl(e.target.value)} placeholder="https://example.com" className="input" />
              <p className="mt-1.5 text-xs text-[var(--muted)]">
                Enter any page — PARASIITE crawls same-origin links (up to ~30 pages) and probes the most interesting ones
                for XSS/SQLi.
              </p>
            </Field>
            <label className="flex items-start gap-2 text-sm">
              <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} className="mt-1" />
              <span>I am authorized to scan this website.</span>
            </label>
            <label className="flex items-start gap-2 text-sm">
              <input type="checkbox" checked={activeTests} onChange={(e) => setActiveTests(e.target.checked)} className="mt-1" />
              <span>Run deep active tests (GET/POST XSS &amp; SQLi, Nuclei, SQLMap) on crawled pages.</span>
            </label>
          </>
        )}

        {type === "DEPENDENCY" && (
          <>
            <div className="flex flex-wrap items-center gap-2">
              <button type="button" onClick={() => fileRef.current?.click()} className="btn-secondary btn-sm">
                <Upload size={14} /> Upload manifest
              </button>
              <input ref={fileRef} type="file" accept={MANIFEST_ACCEPT} className="hidden" onChange={(e) => handleFile(e, "manifest")} />
              <span className="text-xs text-[var(--muted)]">Max {(MAX_MANIFEST_UPLOAD_BYTES / 1024).toFixed(0)} KB</span>
            </div>
            <Field label="Manifest type">
              <select value={manifest} onChange={(e) => setManifest(e.target.value)} className="input">
                <option value="auto">Detect automatically</option>
                <option value="package.json">package.json</option>
                <option value="package-lock.json">package-lock.json</option>
                <option value="requirements.txt">requirements.txt</option>
              </select>
            </Field>
            <Field label="Manifest content">
              <textarea
                value={manifestContent}
                onChange={(e) => setManifestContent(e.target.value)}
                rows={12}
                className="input font-mono !text-xs"
              />
            </Field>
          </>
        )}

        {type === "PASSWORD" && (
          <Field label="Passwords (one per line)">
            <textarea value={passwordText} onChange={(e) => setPasswordText(e.target.value)} rows={8} className="input font-mono !text-xs" />
            <p className="mt-1 text-xs text-[var(--muted)]">
              Checked locally + HIBP k-anonymity (first 5 chars of SHA-1). Passwords are never stored.
            </p>
          </Field>
        )}

        {type === "NETWORK" && (
          <>
            <Field label="Host">
              <input value={host} onChange={(e) => setHost(e.target.value)} placeholder="example.com" className="input" />
            </Field>
            <label className="flex items-start gap-2 text-sm">
              <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} className="mt-1" />
              <span>I am authorized to probe this host.</span>
            </label>
          </>
        )}

        {type === "AIINFRA" && (
          <>
            <Field label="Host or IP">
              <input
                value={host}
                onChange={(e) => setHost(e.target.value)}
                placeholder="pod.example.com  ·  203.0.113.10  ·  abc123-8888.proxy.runpod.net"
                className="input"
              />
              <p className="mt-1.5 text-xs text-[var(--muted)]">
                Checks for exposed, unauthenticated AI/GPU services — Ray, Jupyter, Ollama, ComfyUI, vLLM/TGI, Triton,
                MLflow, TensorBoard, Gradio — plus Docker/Kubernetes/Redis. Read-only fingerprints only; nothing is run
                or changed on the host.
              </p>
            </Field>
            <Field label="Ports (optional)">
              <input
                value={portsText}
                onChange={(e) => setPortsText(e.target.value)}
                placeholder="Leave blank to check the default AI-infra ports (8265, 8888, 11434, 8188, …)"
                className="input"
              />
            </Field>
            <label className="flex items-start gap-2 text-sm">
              <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} className="mt-1" />
              <span>I own or am authorized to scan this host.</span>
            </label>
          </>
        )}

        {type === "LLM" && (
          <>
            <Field label="Site URL or chat endpoint">
              <input
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://yoursite.com  ·  https://yoursite.com/api/chat"
                className="input"
              />
              <p className="mt-1.5 text-xs text-[var(--muted)]">
                Give a page with an AI chatbot (we find the endpoint) or the chat/assistant API directly. PARASIITE runs
                a few benign canary prompts to test for prompt injection, insecure output handling (XSS), system-prompt
                leakage and excessive agency. It never exfiltrates data or performs destructive actions. For an
                authenticated endpoint, add an <code>Authorization</code> header under advanced options.
              </p>
            </Field>
            <label className="flex items-start gap-2 text-sm">
              <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} className="mt-1" />
              <span>I own or am authorized to test this AI feature.</span>
            </label>
          </>
        )}

        {type === "STORAGE" && (
          <>
            <Field label="Bucket or container URL">
              <input
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://my-bucket.s3.amazonaws.com  ·  https://storage.googleapis.com/my-bucket  ·  https://account.blob.core.windows.net/container"
                className="input"
              />
              <p className="mt-1.5 text-xs text-[var(--muted)]">
                Sends one read-only listing request and lists at most 20 object names/sizes. It does not download object
                bodies, so a successful listing does not by itself prove public object read.
              </p>
            </Field>
            <label className="flex items-start gap-2 text-sm">
              <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} className="mt-1" />
              <span>I own or am authorized to check this bucket.</span>
            </label>
          </>
        )}

        {type === "SECRETS" && (
          <>
            <Field label="Share URL">
              <input
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://claude.ai/share/…  ·  https://gist.github.com/…  ·  https://pastebin.com/…"
                className="input"
              />
              <p className="mt-1.5 text-xs text-[var(--muted)]">
                Paste a public link to a shared Claude Code / ChatGPT transcript, a GitHub gist, or a paste. PARASIITE
                fetches the content and scans it for leaked API keys, private keys and crypto wallet material. Detected
                secrets are redacted before storage.
              </p>
            </Field>
            <label className="flex items-start gap-2 text-sm">
              <input type="checkbox" checked={validate} onChange={(e) => setValidate(e.target.checked)} className="mt-1" />
              <span>
                Live-validate detected keys (read-only). Sends each key to its provider&apos;s <em>read-only</em> endpoint
                to check if it is still active — never modifies anything and never touches crypto funds.
              </span>
            </label>
          </>
        )}

        {type !== "PASSWORD" && (
          <div className="space-y-1 border-t pt-4">
            <label className="flex items-start gap-2 text-sm">
              <input
                type="checkbox"
                checked={monitoringEnabled}
                onChange={(e) => setMonitoringEnabled(e.target.checked)}
                className="mt-1"
              />
              <span>
                Add to monitored targets
                <span className="block text-xs text-[var(--muted)]">
                  Re-scanned whenever you click “Check for new alerts” on the Alerts page. Nothing runs on a schedule.
                </span>
              </span>
            </label>
          </div>
        )}

        <div className="space-y-3 border-t pt-4">
          <p className="text-sm font-semibold">Advanced request options</p>

          <label className="flex items-start gap-2 text-sm">
            <input type="checkbox" checked={useCustomHeader} onChange={(e) => setUseCustomHeader(e.target.checked)} className="mt-1" />
            <span>Send custom header(s)</span>
          </label>
          {useCustomHeader && (
            <Field label="Custom headers (one per line, Name: Value)">
              <textarea
                value={customHeader}
                onChange={(e) => setCustomHeader(e.target.value)}
                rows={3}
                spellCheck={false}
                placeholder={"Authorization: Bearer …\nX-Scan-Token: abc123"}
                className="input font-mono !text-xs"
              />
              <p className="mt-1 text-xs text-[var(--muted)]">
                Sent on every request to the target (crawler, probes, auth check, Nuclei &amp; SQLMap) — useful for
                authenticated scans or headers your security team asks you to include.
              </p>
            </Field>
          )}

          <label className="flex items-start gap-2 text-sm">
            <input type="checkbox" checked={rateLimit} onChange={(e) => setRateLimit(e.target.checked)} className="mt-1" />
            <span>Rate limit requests (slower; paces requests and tools to avoid tripping protections)</span>
          </label>

          <label className="flex items-start gap-2 text-sm">
            <input type="checkbox" checked={useProxies} onChange={(e) => setUseProxies(e.target.checked)} className="mt-1" />
            <span>Route the scan through proxies (rotated per request)</span>
          </label>
          {useProxies && (
            <Field label="Proxies (one per line)">
              <textarea
                value={proxies}
                onChange={(e) => setProxies(e.target.value)}
                rows={4}
                spellCheck={false}
                placeholder={"http://user:pass@host:port\nhttp://1.2.3.4:8080\nsocks5://1.2.3.4:1080"}
                className="input font-mono !text-xs"
              />
              <p className="mt-1 text-xs text-[var(--muted)]">
                Rotated round-robin. http/https proxies are used by the crawler; the Nuclei/SQLMap sidecar also accepts
                socks proxies.
              </p>
            </Field>
          )}
        </div>

        {error && (
          <p className="flex items-start gap-2 text-sm text-[var(--danger)]">
            <AlertTriangle size={16} className="mt-0.5 shrink-0" />
            {error}
          </p>
        )}

        <button type="button" onClick={submit} disabled={loading} className="btn-primary w-full py-3">
          {loading ? <Loader2 size={16} className="animate-spin" /> : null}
          {loading ? "Scanning…" : "Run scan"}
        </button>
      </div>
    </div>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <label className="block space-y-1.5">
      <span className="label">{label}</span>
      {children}
    </label>
  );
}
