import assert from "node:assert/strict";
import { register } from "node:module";

register(new URL("./ts-alias-loader.mjs", import.meta.url));

// Synthetic fixtures only. No database connection is opened by this test.
const { CRACK_FORMATS, CRACK_FORMAT_BY_ID, detectHashFormat, maskHash, CRACK_RULES } = await import("../src/lib/cracking/detect.ts");

// Catalog integrity
assert.equal(new Set(CRACK_FORMATS.map((f) => f.id)).size, CRACK_FORMATS.length, "format ids must be unique");
for (const format of CRACK_FORMATS) {
  assert.ok(format.mode > 0 && format.label.length > 0);
  assert.ok(CRACK_FORMAT_BY_ID.get(format.id) === format);
}
assert.ok(CRACK_RULES.includes("best64"));

// phpass ($P$ + 31 chars)
const phpass = "$P$B" + "a".repeat(30);
assert.equal(detectHashFormat(phpass)?.id, "phpass");
assert.equal(detectHashFormat(phpass)?.mode, 400);

// bcrypt ($2y$10$ + 53 chars)
const bcrypt = "$2y$10$" + ".".repeat(53);
assert.equal(detectHashFormat(bcrypt)?.id, "bcrypt");
assert.equal(detectHashFormat(bcrypt)?.mode, 3200);

// MySQL 4.1+
assert.equal(detectHashFormat("*" + "A".repeat(40))?.id, "mysql41");
assert.equal(detectHashFormat("*" + "g".repeat(40)), null, "non-hex MySQL value must not match");

// md5crypt
assert.equal(detectHashFormat("$1$ab$" + "c".repeat(22))?.id, "md5crypt");

// Django PBKDF2-SHA256
const django = "pbkdf2_sha256$260000$c2FsdA==$" + "A".repeat(43) + "=";
assert.equal(detectHashFormat(django)?.id, "django");

// Drupal 7
assert.equal(detectHashFormat("$S$" + "a".repeat(52))?.id, "drupal7");

// JWT HS256 vs RS256 (only HS256 is a movable secret crack)
const jwtHeaderHs = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
const jwtHeaderRs = Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url");
const payload = Buffer.from(JSON.stringify({ sub: "1234567890", name: "synthetic" })).toString("base64url");
assert.equal(detectHashFormat(`${jwtHeaderHs}.${payload}.c2lnbmF0dXJl`)?.id, "jwt_hs256");
assert.equal(detectHashFormat(`${jwtHeaderRs}.${payload}.c2lnbmF0dXJl`), null);

// Conservative: bare hex is not guessed
assert.equal(detectHashFormat("a".repeat(32)), null);
assert.equal(detectHashFormat("a".repeat(40)), null);
assert.equal(detectHashFormat(""), null);
assert.equal(detectHashFormat("plaintext-password"), null);

// Masks never include the full hash
const masked = maskHash(phpass);
assert.ok(masked.includes("…"));
assert.ok(!masked.includes(phpass));
assert.ok(masked.length < phpass.length);

console.log("cracking detection checks passed");
