import { NextResponse } from "next/server";
import { z } from "zod";
import { prisma } from "@/lib/db";
import { sendEmail } from "@/lib/notify";
import { clientIp, rateLimit } from "@/lib/rate-limit";
import { SITE_URL } from "@/lib/site";
import { assertSameOrigin, CSRF_COOKIE, verifyCsrfToken } from "@/lib/csrf";

export const dynamic = "force-dynamic";

const schema = z.object({
  name: z.string().min(2).max(120),
  email: z.string().email().max(200),
  phone: z.string().max(40).optional().nullable(),
  company: z.string().max(160).optional().nullable(),
  kind: z.enum(["AUDIT", "QUOTE", "GENERAL"]).optional(),
  message: z.string().max(2000).optional().nullable(),
  newsletterOptIn: z.boolean().optional(),
  // Honeypot — bots fill this; humans leave empty
  website: z.string().max(200).optional().nullable(),
  /** Synchronizer CSRF token (must match httpOnly cookie). */
  csrf: z.string().max(200).optional().nullable(),
});

function escapeHtml(s: string) {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

export async function POST(req: Request) {
  const ip = clientIp(req);
  const hit = rateLimit(`leads:${ip}`, 5, 60_000);
  if (!hit.ok) {
    return NextResponse.json(
      { error: "Too many requests. Try again shortly." },
      { status: 429, headers: { "Retry-After": String(hit.retryAfterSec) } }
    );
  }

  if (!assertSameOrigin(req)) {
    return NextResponse.json({ error: "Invalid origin." }, { status: 403 });
  }

  const body = await req.json().catch(() => null);
  const parsed = schema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json({ error: "Please check the form fields and try again." }, { status: 400 });
  }

  // Silent drop for honeypot
  if (parsed.data.website?.trim()) {
    return NextResponse.json({ ok: true });
  }

  const cookieHeader = req.headers.get("cookie") || "";
  const csrfCookie = cookieHeader
    .split(";")
    .map((c) => c.trim())
    .find((c) => c.startsWith(`${CSRF_COOKIE}=`))
    ?.slice(CSRF_COOKIE.length + 1);
  if (!verifyCsrfToken(csrfCookie, parsed.data.csrf || undefined)) {
    return NextResponse.json({ error: "Session expired. Refresh the page and try again." }, { status: 403 });
  }

  const name = parsed.data.name.replace(/[\0-\x1f\x7f]/g, "").trim().slice(0, 120);
  const email = parsed.data.email.trim().toLowerCase();
  const phone = parsed.data.phone?.replace(/[\0-\x1f\x7f]/g, "").trim().slice(0, 40) || null;
  const company = parsed.data.company?.replace(/[\0-\x1f\x7f]/g, "").trim().slice(0, 160) || null;
  const message = parsed.data.message?.replace(/[\0-\x1f\x7f]/g, "").trim().slice(0, 2000) || null;
  const kind = parsed.data.kind || "AUDIT";
  const newsletterOptIn = !!parsed.data.newsletterOptIn;

  const lead = await prisma.leadInquiry.create({
    data: { name, email, phone, company, kind, message, newsletterOptIn },
  });

  const admin = process.env.ADMIN_EMAIL?.trim() || "admin@parasiite.local";
  const kindLabel =
    kind === "QUOTE" ? "Pricing quote" : kind === "GENERAL" ? "General inquiry" : "Security audit";

  const adminText = [
    `New ${kindLabel} request`,
    `Name: ${name}`,
    `Email: ${email}`,
    `Phone: ${phone || "—"}`,
    `Company: ${company || "—"}`,
    `Newsletter: ${newsletterOptIn ? "yes" : "no"}`,
    message ? `Message:\n${message}` : "",
    `Lead ID: ${lead.id}`,
  ]
    .filter(Boolean)
    .join("\n");

  const adminMail = await sendEmail({
    to: admin,
    subject: `[PARASIITE] ${kindLabel}: ${name}${company ? ` (${company})` : ""}`,
    text: adminText,
    html: `<p><strong>New ${escapeHtml(kindLabel)} request</strong></p>
      <ul>
        <li><strong>Name:</strong> ${escapeHtml(name)}</li>
        <li><strong>Email:</strong> <a href="mailto:${escapeHtml(email)}">${escapeHtml(email)}</a></li>
        <li><strong>Phone:</strong> ${escapeHtml(phone || "—")}</li>
        <li><strong>Company:</strong> ${escapeHtml(company || "—")}</li>
        <li><strong>Newsletter:</strong> ${newsletterOptIn ? "yes" : "no"}</li>
      </ul>
      ${message ? `<p><strong>Message</strong></p><p>${escapeHtml(message).replace(/\n/g, "<br/>")}</p>` : ""}
      <p style="color:#888;font-size:12px">Lead ID: ${escapeHtml(lead.id)}</p>`,
  });

  const confirmMail = await sendEmail({
    to: email,
    subject: `We received your PARASIITE ${kindLabel.toLowerCase()} request`,
    text: [
      `Hi ${name},`,
      "",
      `Thanks for reaching out about a ${kindLabel.toLowerCase()}. Our team will reply shortly.`,
      company ? `Company: ${company}` : "",
      newsletterOptIn ? "You're also opted in to occasional PARASIITE product updates (unsubscribe anytime by replying)." : "",
      "",
      `— PARASIITE`,
      SITE_URL,
    ]
      .filter(Boolean)
      .join("\n"),
    html: `<p>Hi ${escapeHtml(name)},</p>
      <p>Thanks for reaching out about a <strong>${escapeHtml(kindLabel.toLowerCase())}</strong>. Our team will reply shortly.</p>
      ${newsletterOptIn ? "<p>You're opted in to occasional PARASIITE product updates — reply to unsubscribe anytime.</p>" : ""}
      <p>— PARASIITE<br/><a href="${SITE_URL}">${escapeHtml(SITE_URL)}</a></p>`,
  });

  if (!adminMail.ok) {
    console.error("[leads] admin notify failed", adminMail.error, "lead", lead.id);
  }
  if (!confirmMail.ok) {
    console.error("[leads] confirmation email failed", confirmMail.error, "lead", lead.id);
  }

  return NextResponse.json({
    ok: true,
    message: "Request received. Check your email for confirmation — we’ll be in touch soon.",
    emailed: adminMail.ok,
  });
}
