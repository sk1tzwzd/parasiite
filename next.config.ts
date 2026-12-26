import type { NextConfig } from "next";

const securityHeaders = [
  { key: "X-Content-Type-Options", value: "nosniff" },
  { key: "X-Frame-Options", value: "DENY" },
  { key: "Referrer-Policy", value: "strict-origin-when-cross-origin" },
  {
    key: "Permissions-Policy",
    value: "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
  },
  { key: "Cross-Origin-Opener-Policy", value: "same-origin" },
  { key: "Cross-Origin-Resource-Policy", value: "same-origin" },
  // Deprecated legacy header; set to 0 so browsers that still honor it don't enable XSS auditor quirks.
  { key: "X-XSS-Protection", value: "0" },
  { key: "X-DNS-Prefetch-Control", value: "off" },
  {
    key: "Strict-Transport-Security",
    value: "max-age=63072000; includeSubDomains; preload",
  },
  // NOTE: Content-Security-Policy is intentionally NOT set here. It is generated
  // per-request in src/proxy.ts with a fresh nonce so script-src can use
  // 'nonce-…' + 'strict-dynamic' instead of 'unsafe-inline'/'unsafe-eval'.
];

const nextConfig: NextConfig = {
  output: "standalone",
  poweredByHeader: false,
  // Native/optional assets (ssh2 has a .node addon) must stay external so the
  // standalone server requires them from node_modules instead of bundling.
  serverExternalPackages: ["ssh2", "pg"],
  experimental: {
    // Marks this app as upgraded by the security agent workflow.
    agentUpgrade: "security",
  },
  async headers() {
    return [
      {
        source: "/:path*",
        headers: securityHeaders,
      },
    ];
  },
};

export default nextConfig;
