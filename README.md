# PARASIITE

**Self-hosted offensive security console.** Find exposed services, scan them, prove exploits with typed access proof, harvest and normalise loot, crack hashes, track wallets — from one console you run on your own server.

```
  curl -fsSL https://github.com/sk1tzwzd/parasiite/releases/latest/download/install.sh | sudo bash
```

Works on any fresh Linux box with Docker. No account, no SaaS, no per-seat limits. Bring your own domain or use the server address.

**Site:** [sk1tzwzd.github.io/parasiite](https://sk1tzwzd.github.io/parasiite/) · **Docs:** [full guide](https://sk1tzwzd.github.io/parasiite/docs.html) · **Exploits:** [connectors & modules](https://sk1tzwzd.github.io/parasiite/docs.html#exploits)

---

## Screens

| Dashboard | Scan detail |
|---|---|
| ![Dashboard](docs/shots/dashboard.png) | ![Scan detail](docs/shots/scan-detail.png) |
| **Exploits & connectors** | **Credentials** |
| ![Exploits](docs/shots/exploits.png) | ![Credentials](docs/shots/credentials.png) |

---

## What it does

| Area | What you get |
|---|---|
| **Scanning** | Code (SQLi, XSS, secrets, weak crypto), Website (headers, cookies, TLS, active XSS/SQLi, Nuclei + SQLMap), Dependencies (OSV CVEs), Passwords (HIBP), Network (ports, DNS, SPF/DMARC, TLS), Secrets, AI/LLM infrastructure, Cloud storage |
| **Certified exploitation** | 25 connectors that prepare, approve, run and prove access — SQLi, WordPress admin, MySQL, PostgreSQL, MongoDB, Redis, Elasticsearch, Ray, Jupyter, Docker, Ollama, SSH, Jenkins/Grafana/RabbitMQ/Tomcat panels, and more |
| **Proof, not guesses** | Every success needs a typed access proof: fresh nonce, returned identity, same-session check, anonymous negative control. Attempts never inflate severity |
| **Hunting** | Keyword hunts with 48 dork presets, passive asset index (CT/DNS/InternetDB), `.git` recovery, exposed `.env`/backup grabs, GitHub code-leak sweep, paste sweep, dark-web sweep |
| **Loot** | Encrypted vault, normalised credential inventory (logins, API keys, wallets, SSH keys, connections), dedupe, provenance, read-only validation, checksummed bundle exports |
| **Post-exploitation** | Follow-up commands on proven hosts, WordPress sessions, SQL dumps (credentials / schema / full), multi-engine dumps, hash cracking (hashcat sidecar), wallet derivation and read-only balances |
| **Operations** | Shared and Markdown reports, daily digest (email, Slack, Telegram), auto-hunts on a schedule, live console and share links |
| **AI assist** | Optional analysis engine for triage, reporting and hunt planning. Use Anthropic, DeepSeek or Kimi — or leave the key empty and use the deterministic features |

## Quick start

**1. Install** (root, ~3 minutes on a fresh box):

```bash
curl -fsSL https://github.com/sk1tzwzd/parasiite/releases/latest/download/install.sh | sudo bash
```

The installer adds Docker if needed, creates `/opt/parasiite/.env` with generated secrets, pulls the images and starts the stack. If you give it a domain pointed at the server, Caddy issues the HTTPS certificate automatically.

**2. Open the console** at your domain (or `http://<server-ip>`), sign in with the admin email and password it prints, and start scanning.

### Manual install

```bash
git clone https://github.com/sk1tzwzd/parasiite.git && cd parasiite
cp .env.example .env         # fill in the values below
docker compose pull && docker compose up -d
```

### Build from source

```bash
docker compose -f docker-compose.prod.yml up -d --build
```

## Configuration

Everything lives in `/opt/parasiite/.env`. The installer generates the secrets for you; you only need to add an AI key if you want the analysis features.

| Variable | Required | Notes |
|---|---|---|
| `AUTH_SECRET` | yes | Session signing secret. Generated |
| `ADMIN_EMAIL` / `ADMIN_PASSWORD` | yes | First admin account. Generated |
| `PARASIITE_VAULT_KEY` | yes | 32 random bytes, base64. Encrypts campaign credentials and loot. Generated |
| `SCANNER_TOOLS_TOKEN` | yes | Shared credential for the scanner and cracker sidecars. Generated |
| `PARASIITE_DOMAIN` | no | Domain for automatic HTTPS. Blank serves `http://<ip>` |
| `NEXT_PUBLIC_SITE_URL` | no | Public console URL (share links, reports) |
| `ANTHROPIC_API_KEY` | no | Enables AI triage, reporting and hunts |
| `ANTHROPIC_BASE_URL` | no | Point at DeepSeek (`https://api.deepseek.com/anthropic`) or Kimi (`https://api.moonshot.ai/anthropic`) |
| `CLAUDE_MODEL` | no | Model id, e.g. `claude-sonnet-5-5`, `deepseek-chat`, `kimi-k3.1-pro` |
| `SCANNER_CALLBACK_HOST` | no | Public host targets connect back to for reverse shells |

## How it fits together

```
browser ──► caddy (80/443, automatic TLS) ──► parasiite-app :3000  (console + API + SQLite)
                                                  │
              ┌───────────────────────────────────┼──────────────────────────────┐
              ▼                                   ▼                              ▼
    parasiite-scanner :8090            parasiite-cracker :8091           parasiite-tor / browser
    Nuclei, SQLMap, listeners          hashcat (CPU OpenCL)              dark-web sweep, XSS checks
    4444 / 4445 reverse shells
```

Data is stored in the `parasiite-data` volume (SQLite + dumps). Back it up like any other database file.

**Recommended:** 4 GB RAM, 2 vCPU, 40 GB disk. The scanner is the hungry part; the console itself is light.

## Documentation

- **Built-in guide:** open `/docs` on your install — every screen, scan type and workflow.
- **Exploits & connectors:** [`EXPLOITS.md`](./EXPLOITS.md) — every connector, its exact operation, proof requirement and limits.

## Authorized use only

Scan and exploit only systems you own or have written permission to test. Approval inside the console is not a substitute for permission from the target owner.

## License

MIT
