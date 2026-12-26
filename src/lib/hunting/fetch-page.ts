/** SSRF-guarded, UA-spoofed page fetch shared by discovery modules. */
import { assertPublicUrl } from "../scanners/ssrf";

const UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 " +
  "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

export async function fetchLeaf(url: string): Promise<string | null> {
  try {
    const safe = await assertPublicUrl(url);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 15_000);
    try {
      const res = await fetch(safe, {
        signal: controller.signal,
        redirect: "follow",
        headers: { "User-Agent": UA, Accept: "text/html,application/xhtml+xml", "Accept-Language": "en-US,en;q=0.9" },
      });
      if (res.status >= 400) return null;
      return (await res.text().catch(() => "")).slice(0, 400_000);
    } finally {
      clearTimeout(timer);
    }
  } catch {
    return null;
  }
}
