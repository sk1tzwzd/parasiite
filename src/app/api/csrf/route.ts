import { NextResponse } from "next/server";
import { CSRF_COOKIE, issueCsrfToken } from "@/lib/csrf";

export const dynamic = "force-dynamic";

/** Issue a CSRF cookie + token for public forms (quote / audit). */
export async function GET() {
  const { token, cookieValue } = issueCsrfToken();
  const res = NextResponse.json({ csrf: token });
  res.cookies.set(CSRF_COOKIE, cookieValue, {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    path: "/",
    maxAge: 60 * 60 * 4,
  });
  return res;
}
