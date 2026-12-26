/**
 * Cheap data-harvest probes run inside active website scans:
 *  - open CouchDB (database listing + docs → emails)
 *  - GraphQL introspection enabled
 *  - Adminer / phpMyAdmin login exposure
 *  - exposed EVM JSON-RPC with unlocked accounts (aggressive mode) and balances
 *
 * All read-only and bounded; each probe caps its own requests.
 */

import net from "node:net";
import type { FindingInput } from "../types";
import { assertPublicUrl } from "./ssrf";
import { pace, withNet, type NetContext } from "./net-options";

const TIMEOUT_MS = 12_000;

const EMAIL_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/g;

export type HarvestResult = { evidenceLines: string[]; findings: FindingInput[] };

async function get(url: string, ctx: NetContext): Promise<{ status: number; body: string; ctype: string } | null> {
  const safe = await assertPublicUrl(url).catch(() => null);
  if (!safe) return null;
  await pace(ctx);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(safe.toString(), {
      signal: controller.signal,
      redirect: "follow",
      headers: { "User-Agent": "PARASIITE-Scanner/1.0 (+authorized scan)", Accept: "*/*" },
    });
    const body = (await res.text().catch(() => "")).slice(0, 200_000);
    return { status: res.status, body, ctype: res.headers.get("content-type") ?? "" };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/** Open CouchDB: list databases and pull docs bounded for emails. */
async function probeCouch(origin: string, ctx: NetContext): Promise<HarvestResult> {
  const out: HarvestResult = { evidenceLines: [], findings: [] };
  const dbs = await get(`${origin}/_all_dbs`, ctx);
  if (!dbs || dbs.status !== 200 || !/json/i.test(dbs.ctype)) return out;
  let names: string[] = [];
  try {
    const parsed = JSON.parse(dbs.body);
    if (!Array.isArray(parsed)) return out;
    names = parsed.filter((n) => typeof n === "string" && /^[A-Za-z0-9_-]{1,80}$/.test(n)).slice(0, 5);
  } catch {
    return out;
  }
  if (!names.length) return out;
  const emails = new Set<string>();
  let docs = 0;
  for (const db of names.slice(0, 3)) {
    const res = await get(`${origin}/${db}/_all_docs?include_docs=true&limit=25`, ctx);
    if (res?.status === 200) {
      docs++;
      for (const m of res.body.matchAll(EMAIL_RE)) emails.add(m[0].toLowerCase());
    }
  }
  out.evidenceLines.push(`CouchDB open: ${names.length} database(s) listed (${names.join(", ")}); ${docs} database(s) readable; ${emails.size} email(s) harvested.`);
  out.findings.push({
    title: `Open CouchDB: ${names.length} database(s) publicly readable`,
    severity: emails.size ? "HIGH" : "MEDIUM",
    category: "Database Exposure",
    description:
      "The CouchDB admin API answers without authentication: database names, then documents via _all_docs." +
      (emails.size ? " Customer email addresses were readable in the sampled documents." : " Sampled documents were readable (field sampling capped at 25 rows/database)."),
    evidence: `URL: ${origin}/_all_dbs\nDatabases: ${names.join(", ")}\n${emails.size ? `Emails (sample): ${[...emails].slice(0, 10).join(", ")}` : "No emails found in the bounded document sample."}\nRead-only requests.`,
    remediation: "Require authentication on CouchDB (bind to localhost, reverse-proxy with auth) and disable the admin API exposure.",
    references: ["https://docs.couchdb.org/en/stable/intro/security.html"],
  });
  return out;
}

/** GraphQL introspection probe. */
async function probeGraphql(origin: string, ctx: NetContext): Promise<HarvestResult> {
  const out: HarvestResult = { evidenceLines: [], findings: [] };
  const safe = await assertPublicUrl(`${origin}/graphql`).catch(() => null);
  if (!safe) return out;
  await pace(ctx);
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const res = await fetch(safe.toString(), {
      method: "POST",
      signal: controller.signal,
      headers: { "User-Agent": "PARASIITE-Scanner/1.0", "Content-Type": "application/json", Accept: "application/json" },
      body: JSON.stringify({ query: "query{__schema{queryType{name} mutationType{name}}" }),
    });
    if (res.status !== 200) return out;
    const body = (await res.text().catch(() => "")).slice(0, 20_000);
    if (!/"__schema"/.test(body)) return out;
    const types = [...body.matchAll(/"name":"([A-Za-z0-9_]{1,40})"/g)].map((m) => m[1]).slice(0, 12);
    out.evidenceLines.push(`GraphQL introspection enabled at /graphql (types: ${types.join(", ") || "unnamed"}).`);
    out.findings.push({
      title: "GraphQL introspection enabled",
      severity: "LOW",
      category: "Information Disclosure",
      description: "The GraphQL endpoint answers schema introspection without auth, disclosing the full API surface (queries, mutations, types) for targeted data queries.",
      evidence: `POST ${origin}/graphql → 200 with __schema. Sample names: ${types.join(", ")}`,
      remediation: "Disable introspection in production or gate it behind auth; apply query depth/cost limits.",
      references: ["https://graphql.org/learn/introspection/"],
    });
  } catch {
    /* ignore */
  } finally {
    clearTimeout(timer);
  }
  return out;
}

/** Adminer / phpMyAdmin login exposure. */
async function probeDbAdmin(origin: string, ctx: NetContext): Promise<HarvestResult> {
  const out: HarvestResult = { evidenceLines: [], findings: [] };
  const paths = ["/adminer.php", "/adminer/", "/phpmyadmin/", "/phpMyAdmin/"];
  for (const p of paths) {
    const res = await get(`${origin}${p}`, ctx);
    if (!res || res.status !== 200) continue;
    if (/adminer|loginformcontainer|pma_username|name="login/i.test(res.body) && !/^\s*<!doctype html>\s*<html[^>]*>\s*<head>\s*<title>404/i.test(res.body)) {
      out.evidenceLines.push(`Database admin panel exposed: ${p}`);
      out.findings.push({
        title: "Database admin login exposed (Adminer / phpMyAdmin)",
        severity: "INFO",
        category: "Information Disclosure",
        description: "A database administration login (Adminer or phpMyAdmin) is reachable over the public web. With weak or reused DB credentials it becomes a direct database read path.",
        evidence: `URL: ${origin}${p}`,
        remediation: "Restrict the panel to known IPs or a VPN and enforce strong DB credentials.",
        references: [],
      });
      break;
    }
  }
  return out;
}

/** Exposed EVM JSON-RPC with unlocked accounts (Geth/anvil/hardhat). */
async function probeWalletRpc(host: string): Promise<HarvestResult> {
  const out: HarvestResult = { evidenceLines: [], findings: [] };
  for (const port of [8545, 8546]) {
    const accounts = await rpcCall(host, port, "eth_accounts", []);
    if (!accounts || !Array.isArray(accounts.result)) continue;
    const list = (accounts.result as unknown[]).filter((a): a is string => typeof a === "string").slice(0, 3);
    out.evidenceLines.push(`EVM JSON-RPC exposed on :${port} (${accounts.chainId ? `chain ${accounts.chainId}, ` : ""}${list.length} unlocked account(s)).`);
    const balances: string[] = [];
    for (const addr of list) {
      const bal = await rpcCall(host, port, "eth_getBalance", [addr, "latest"]);
      const hex = typeof bal?.result === "string" ? bal.result : "";
      const wei = hex ? BigInt(hex) : BigInt(0);
      const eth = Number(wei) / 1e18;
      balances.push(`${addr} = ${eth.toFixed(4)} ETH`);
    }
    out.findings.push({
      title: `Exposed EVM JSON-RPC${list.length ? " with unlocked accounts" : ""} (:${port})`,
      severity: list.length ? "HIGH" : "MEDIUM",
      category: "Crypto / Wallet Exposure",
      description:
        "An Ethereum JSON-RPC endpoint is reachable from the internet without auth." +
        (list.length ? " Unlocked node accounts are listed and their balances readable; eth_sendTransaction from those accounts is usually possible." : " No unlocked accounts, but chain reads and wallet lookups are open."),
      evidence: `URL: http://${host}:${port}\n${balances.join("\n") || "(no accounts)"}\nRead-only RPC calls (eth_accounts, eth_getBalance).`,
      remediation: "Bind the RPC to localhost or put it behind auth/firewall; use --http.api to trim exposed namespaces and lock accounts with personal_lock.",
      references: ["https://geth.ethereum.org/docs/interacting-with-geth/rpc"],
    });
    break;
  }
  return out;
}

/**
 * Newsletter platforms: GNU Mailman listinfo + pipermail archives (author
 * addresses are public), Listmonk's open /api/lists (and subscriber API),
 * phpList login pages. Bounded to a handful of GETs.
 */
async function probeNewsletter(origin: string, ctx: NetContext): Promise<HarvestResult> {
  const out: HarvestResult = { evidenceLines: [], findings: [] };

  // GNU Mailman 2: listinfo lists the mailing lists; pipermail exposes authors.
  for (const p of ["/mailman/listinfo", "/cgi-bin/mailman/listinfo", "/lists/listinfo"]) {
    const res = await get(`${origin}${p}`, ctx);
    if (!res || res.status !== 200 || !/mailman|listinfo|mailing lists/i.test(res.body)) continue;
    const lists = [
      ...new Set([...res.body.matchAll(/\/listinfo\/([A-Za-z0-9._-]{1,60})/g)].map((m) => m[1]!)),
    ].slice(0, 8);
    if (!lists.length) continue;
    const emails = new Set<string>();
    let archiveUrl = "";
    for (const list of lists.slice(0, 2)) {
      const idx = await get(`${origin}/pipermail/${list}/`, ctx);
      if (!idx || idx.status !== 200) continue;
      const months = [...idx.body.matchAll(new RegExp(`/${list}/(\\d{4}-[A-Za-z]+)/`, "g"))].map((m) => m[1]!);
      const first = months[0];
      const pageUrl = first ? `${origin}/pipermail/${list}/${first}/` : `${origin}/pipermail/${list}/`;
      const page = first ? await get(pageUrl, ctx) : idx;
      if (page?.status === 200) {
        for (const m of page.body.matchAll(EMAIL_RE)) emails.add(m[0].toLowerCase());
        if (emails.size) {
          archiveUrl = pageUrl;
          break;
        }
      }
    }
    out.evidenceLines.push(
      `GNU Mailman listinfo at ${p}: ${lists.length} list(s) (${lists.join(", ")}); ${emails.size} address(es) in pipermail archive index.`
    );
    out.findings.push({
      title: `GNU Mailman mailing lists exposed (${lists.length} list${lists.length === 1 ? "" : "s"})`,
      severity: emails.size ? "HIGH" : "MEDIUM",
      category: "Email / Lead Exposure",
      description:
        "The public Mailman listinfo page enumerates the site's mailing lists and the pipermail archive indexes are world-readable" +
        (emails.size ? ", publishing member/author email addresses." : "."),
      evidence:
        `Listinfo: ${origin}${p}\nLists (${lists.length}): ${lists.join(", ")}` +
        (emails.size
          ? `\nArchive: ${archiveUrl}\nEmails (sample, ${emails.size}): ${[...emails].slice(0, 15).join(", ")}`
          : "\nArchive index was not readable in the bounded sample.") +
        `\nRead-only requests.`,
      remediation:
        "Disable public listinfo when lists are internal, strip author addresses from web archives, or require login for pipermail.",
      references: ["https://docs.list.org/en/latest/", "https://wiki.list.org/DOC/What_are_all_these_Privacy_options%3F"],
    });
    break;
  }

  // Listmonk: GET /api/lists (data.results[]) and an anonymous subscriber read attempt.
  const lm = await get(`${origin}/api/lists`, ctx);
  if (lm?.status === 200 && /json/i.test(lm.ctype)) {
    try {
      const parsed = JSON.parse(lm.body) as { data?: { results?: Array<{ id?: number; name?: string; subscriber_count?: number }> } };
      const lists = Array.isArray(parsed.data?.results) ? parsed.data!.results!.slice(0, 10) : [];
      if (lists.length && lists.some((l) => typeof l.name === "string")) {
        const named = lists.map((l) => `${l.name ?? "?"}${typeof l.subscriber_count === "number" ? ` (${l.subscriber_count} subs)` : ""}`);
        let subEmails: string[] = [];
        const firstId = lists[0]?.id;
        if (typeof firstId === "number") {
          const subs = await get(`${origin}/api/subscribers?list_id=${firstId}&per_page=100`, ctx);
          if (subs?.status === 200) {
            try {
              const p = JSON.parse(subs.body) as { data?: { results?: Array<{ email?: string }> } };
              subEmails = (p.data?.results ?? [])
                .map((r) => (typeof r.email === "string" ? r.email.toLowerCase() : ""))
                .filter(Boolean)
                .slice(0, 100);
            } catch {
              /* ignore */
            }
          }
        }
        out.evidenceLines.push(
          `Listmonk /api/lists open: ${lists.length} list(s) (${named.join(", ")}); subscriber API returned ${subEmails.length} email(s).`
        );
        out.findings.push({
          title: `Listmonk newsletter API open: ${lists.length} list(s)${subEmails.length ? `, ${subEmails.length} subscribers readable` : ""}`,
          severity: subEmails.length ? "HIGH" : "MEDIUM",
          category: "Email / Lead Exposure",
          description:
            "The Listmonk newsletter API answers without authentication, disclosing list names and sizes" +
            (subEmails.length ? " and the subscriber email addresses of the first list via /api/subscribers." : "."),
          evidence:
            `URL: ${origin}/api/lists\nLists: ${named.join(", ")}` +
            (subEmails.length ? `\nSubscribers (sample): ${subEmails.slice(0, 15).join(", ")}` : ""),
          remediation: "Put Listmonk behind auth for admin/API paths or restrict the public subscription endpoints.",
          references: ["https://listmonk.app/docs/apis/apis/"],
        });
      }
    } catch {
      /* not Listmonk */
    }
  }

  // phpList: subscribe page / admin login mention phpList.
  for (const p of ["/lists/?p=subscribe", "/lists/admin/"]) {
    const res = await get(`${origin}${p}`, ctx);
    if (res?.status === 200 && /phplist/i.test(res.body)) {
      out.evidenceLines.push(`phpList page exposed: ${p}`);
      out.findings.push({
        title: "phpList newsletter admin/subscribe page exposed",
        severity: "LOW",
        category: "Email / Lead Exposure",
        description:
          "A phpList installation is publicly reachable. The admin login is a weak-credential target; the subscribe page reveals the list signup flow.",
        evidence: `URL: ${origin}${p}`,
        remediation: "Restrict /lists/admin/ by IP/VPN, enforce strong admin credentials, and keep phpList patched.",
        references: ["https://www.phplist.org/"],
      });
      break;
    }
  }

  return out;
}

function rpcCall(host: string, port: number, method: string, params: unknown[]): Promise<{ result: unknown; chainId?: string } | null> {
  return new Promise((resolve) => {
    const socket = net.createConnection({ host, port }, async () => {
      const body = JSON.stringify({ jsonrpc: "2.0", id: 1, method, params });
      socket.write(
        `POST / HTTP/1.1\r\nHost: ${host}:${port}\r\nContent-Type: application/json\r\nContent-Length: ${Buffer.byteLength(body)}\r\nConnection: close\r\n\r\n${body}`
      );
    });
    const chunks: Buffer[] = [];
    socket.setTimeout(4_000, () => socket.destroy());
    socket.once("error", () => resolve(null));
    socket.once("close", () => {
      try {
        const raw = Buffer.concat(chunks).toString("utf8");
        const json = raw.slice(raw.indexOf("\r\n\r\n") + 4);
        const parsed = JSON.parse(json) as { result?: unknown };
        if (!("result" in parsed)) return resolve(null);
        if (method === "eth_accounts") {
          // Fetch chainId for the evidence line.
          resolve({ result: parsed.result });
          return;
        }
        resolve({ result: parsed.result });
      } catch {
        resolve(null);
      }
    });
    socket.on("data", (c: Buffer) => chunks.push(c));
    socket.setTimeout(4_000, () => socket.destroy());
  });
}

/** Run the cheap probes (CouchDB, GraphQL, db-admin) and optionally the RPC one. */
export async function probeHarvest(origin: URL, ctx: NetContext, _aggressive: boolean): Promise<HarvestResult> {
  const out: HarvestResult = { evidenceLines: [], findings: [] };
  const empty = () => ({ evidenceLines: [], findings: [] });
  const [couch, graphql, dbAdmin, newsletter] = await Promise.all([
    probeCouch(origin.origin, ctx).catch(empty),
    probeGraphql(origin.origin, ctx).catch(empty),
    probeDbAdmin(origin.origin, ctx).catch(empty),
    probeNewsletter(origin.origin, ctx).catch(empty),
  ]);
  for (const r of [couch, graphql, dbAdmin, newsletter]) {
    out.evidenceLines.push(...r.evidenceLines);
    out.findings.push(...r.findings);
  }
  // Wallet JSON-RPC probing was dropped: website origins almost never expose
  // Geth on 8545/8546 (the probe never produced a hit).
  if (!out.evidenceLines.length) {
    out.evidenceLines.push("No CouchDB / GraphQL / db-admin / newsletter exposure found.");
  }
  return out;
}
