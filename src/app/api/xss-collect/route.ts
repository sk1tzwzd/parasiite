import { NextResponse } from "next/server";
import { recordXssHit } from "@/lib/xss/hits";

export const dynamic = "force-dynamic";

const CORS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
  "Access-Control-Allow-Headers": "content-type",
  "Cache-Control": "no-store",
};

const PIXEL = Buffer.from("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7", "base64");

function callerIp(req: Request): string | null {
  const xff = req.headers.get("x-forwarded-for");
  if (xff) return xff.split(",")[0]?.trim() ?? null;
  return req.headers.get("x-real-ip");
}

async function log(data: string, req: Request) {
  try {
    if (data.trim()) {
      await recordXssHit({
        data,
        ip: callerIp(req),
        ua: req.headers.get("user-agent"),
        referer: req.headers.get("referer"),
      });
    }
  } catch {
    /* never fail the beacon */
  }
}

export async function OPTIONS() {
  return new NextResponse(null, { status: 204, headers: CORS });
}

/**
 * GET /api/xss-collect?d=<data>  — image-beacon collector.
 * Returns a 1x1 transparent GIF so `<img src=...>` payloads work silently.
 * `c`, `data` and `q` are accepted as aliases for `d`.
 */
export async function GET(req: Request) {
  const url = new URL(req.url);
  const data = url.searchParams.get("d") ?? url.searchParams.get("c") ?? url.searchParams.get("data") ?? url.searchParams.get("q") ?? "";
  await log(data, req);
  return new NextResponse(PIXEL, { status: 200, headers: { "content-type": "image/gif", ...CORS } });
}

/** POST /api/xss-collect — accepts text/plain or JSON bodies (fetch / sendBeacon). */
export async function POST(req: Request) {
  const text = await req.text().catch(() => "");
  let data = text;
  if (text.trim().startsWith("{")) {
    try {
      const j = JSON.parse(text) as Record<string, unknown>;
      data = String(j.d ?? j.c ?? j.data ?? j.payload ?? text);
    } catch {
      data = text;
    }
  }
  await log(data, req);
  return new NextResponse("ok", { status: 200, headers: { "content-type": "text/plain", ...CORS } });
}
