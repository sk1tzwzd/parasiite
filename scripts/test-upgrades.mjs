import assert from "node:assert/strict";
import { register } from "node:module";

register(new URL("./ts-alias-loader.mjs", import.meta.url));

// Pure unit checks for the 2026-12-15 upgrade set (no DB, no network).
const wp = await import("../src/lib/scanners/wp-vuln.ts");
const { WP_VULN_DB } = await import("../src/lib/scanners/wp-vuln-db.ts");
const next = await import("../src/lib/scanners/nextjs.ts");
const oauth = await import("../src/lib/web/oauth.ts");
const wallets = await import("../src/lib/wallets/enrich.ts");

// --- WordPress fingerprint helpers ---
assert.equal(wp.looksLikeWordPress('<link rel="stylesheet" href="/wp-content/themes/astra/style.css">'), true);
assert.equal(wp.looksLikeWordPress("<html><body>hello</body></html>"), false);
const comps = wp.extractWpComponents(
  '<script src="/wp-content/plugins/elementor/assets/js/frontend.min.js?ver=3.18.1"></script>' +
  '<link href="/wp-content/themes/astra/style.css?ver=4.1.0">' +
  '<img src="/wp-content/plugins/wp-file-manager/img/x.png">'
);
const bySlug = Object.fromEntries(comps.map((c) => [c.slug, c]));
assert.equal(bySlug.elementor?.version, "3.18.1");
assert.equal(bySlug.elementor?.type, "plugin");
assert.equal(bySlug.astra?.version, "4.1.0");
assert.equal(bySlug.astra?.type, "theme");
assert.equal(bySlug["wp-file-manager"]?.version, null);
assert.ok(wp.parseVersion("1.3.6.1"));
assert.equal(wp.compareVersions("1.3.6", "1.3.7") < 0, true);
assert.equal(wp.compareVersions("6.9", "6.9") === 0, true);
assert.equal(wp.compareVersions("6.9.1", "6.9") > 0, true);
assert.equal(wp.compareVersions("1.10", "1.9") > 0, true, "numeric, not lexicographic");
const backupMigration = WP_VULN_DB.find((e) => e.slug === "backup-migration");
assert.ok(backupMigration);
assert.equal(wp.isAffected("1.3.6", backupMigration), true);
assert.equal(wp.isAffected("1.3.7", backupMigration), false);
assert.equal(wp.isAffected("not-a-version", backupMigration), false);
const dbIds = new Set(WP_VULN_DB.map((e) => `${e.type}:${e.slug}:${e.cve ?? e.title}`));
assert.equal(dbIds.size, WP_VULN_DB.length, "vuln DB entries must be unique");

// --- Next.js helpers ---
assert.equal(next.looksLikeNext('<script src="/_next/static/chunks/main-abc.js"></script>'), true);
assert.equal(next.looksLikeNext('self.__next_f.push([1,"x"])'), true);
assert.equal(next.looksLikeNext("<html><body>plain</body></html>"), false);
assert.equal(next.MIDDLEWARE_BYPASS_HEADERS.length, 2);
assert.ok(next.MIDDLEWARE_BYPASS_HEADERS.every((value) => value.split(":").length === 5));

// --- OAuth redirect variants ---
const variants = oauth.buildRedirectVariants("https://app.example.com/oauth/callback");
assert.equal(variants.length, 5);
assert.ok(variants.every((entry) => entry.value.includes(oauth.OAUTH_CANARY_HOST)));
assert.equal(oauth.isCanaryLocation(`https://${oauth.OAUTH_CANARY_HOST}/oauth/callback`), true);
assert.equal(oauth.isCanaryLocation(`https://app.example.com.${oauth.OAUTH_CANARY_HOST}/callback`), true);
assert.equal(oauth.isCanaryLocation("https://app.example.com/oauth/callback"), false);
assert.equal(oauth.isCanaryLocation(null), false);
assert.equal(oauth.isCanaryLocation("not a url"), false);

// --- Wallet enrichment helpers ---
assert.equal(wallets.isValidAddress("evm", "0x" + "a".repeat(40)), true);
assert.equal(wallets.isValidAddress("evm", "0x1234"), false);
assert.equal(wallets.isValidAddress("solana", "HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk"), true);
assert.equal(wallets.isValidAddress("btc", "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"), true);
assert.equal(wallets.isValidAddress("btc", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"), true);
assert.equal(wallets.isValidAddress("tron", "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"), true);
assert.equal(wallets.isValidAddress("tron", "0x" + "a".repeat(40)), false);
assert.equal(wallets.formatUnits(123456789n, 6), "123.456789");
assert.equal(wallets.formatUnits(10n ** 18n, 18), "1");
assert.equal(wallets.formatUnits(0n, 18), "0");
assert.equal(wallets.formatUnits(5n, 18), "0.00000000");
assert.equal(wallets.CHAIN_NATIVE.solana.symbol, "SOL");
assert.ok(wallets.EVM_TOKENS.some((token) => token.symbol === "USDC" && token.decimals === 6));

console.log("upgrade unit checks passed");
