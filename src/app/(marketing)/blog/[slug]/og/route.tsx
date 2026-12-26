import { ImageResponse } from "next/og";
import { getPublishedArticle } from "@/lib/seo/public";

export const runtime = "nodejs";

export async function GET(_request: Request, ctx: { params: Promise<{ slug: string }> }) {
  const { slug } = await ctx.params;
  const article = await getPublishedArticle(slug);
  if (!article) return new Response("Not found", { status: 404 });
  const kind = article.kind === "THREAT_BRIEF" ? "THREAT BRIEFING" : article.kind === "COMPARISON" ? "BUYING GUIDE" : "FIELD GUIDE";
  return new ImageResponse(
    (
      <div
        style={{
          width: "100%",
          height: "100%",
          display: "flex",
          flexDirection: "column",
          justifyContent: "space-between",
          background: "#0f172a",
          color: "#f8fafc",
          padding: "64px 70px",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
          <div style={{ width: 34, height: 34, borderRadius: 8, background: "#6366f1" }} />
          <span style={{ fontSize: 28, fontWeight: 700 }}>PARASIITE</span>
          <span style={{ marginLeft: "auto", fontSize: 19, color: "#a5b4fc", letterSpacing: 2 }}>{kind}</span>
        </div>
        <div style={{ display: "flex", flexDirection: "column", gap: 22 }}>
          <div style={{ display: "flex", width: 76, height: 5, background: "#818cf8", borderRadius: 999 }} />
          <div style={{ fontSize: 56, lineHeight: 1.12, fontWeight: 700, letterSpacing: -1.6, maxWidth: 1010 }}>
            {article.title.length > 118 ? `${article.title.slice(0, 115)}…` : article.title}
          </div>
        </div>
        <div style={{ display: "flex", alignItems: "center", fontSize: 21, color: "#94a3b8" }}>
          <span>Practical, source-led cybersecurity answers</span>
          <span style={{ marginLeft: "auto", color: "#c7d2fe" }}>parasiite.local/blog</span>
        </div>
      </div>
    ),
    { width: 1200, height: 630 }
  );
}
