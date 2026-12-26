/**
 * Niche dork presets. Kept dependency-free so client components can import the
 * list without pulling in the fetchers.
 *
 * Presets are query packs, not magic: they widen discovery and data-file
 * dorking for a niche. The actual scan/exploit/dump behavior is unchanged.
 */

export type PresetCategory =
  | "Crypto"
  | "Games"
  | "Commerce & SaaS"
  | "Local & high-PII"
  | "AI & infra"
  | "Data exposure";

export type DorkPreset = {
  id: string;
  label: string;
  category: PresetCategory;
  /** What the preset is aiming to surface. */
  target: string;
  /** Extra discovery dorks beyond the generic ones. `{q}` = keyword phrase. */
  discovery: string[];
  /** Niche-specific data-file dorks. */
  data: string[];
  /** Netlas query templates for the discovery index (`{q}` = keywords). */
  netlas?: string[];
  /**
   * Optional structured filter for the passive asset index. A preset with an
   * assetQuery can consume discovered host:port rows without Shodan search.
   */
  assetQuery?: {
    services?: string[];
    ports?: number[];
  };
  /**
   * Provider query strings for optional paid adapters. Keyless deployments
   * ignore these; no provider website is scraped.
   */
  sourceQueries?: {
    shodan?: string;
    fofa?: string;
    censys?: string;
  };
};

export const DORK_PRESETS: DorkPreset[] = [
  // ── Crypto ───────────────────────────────────────────────────────────────
  {
    id: "crypto-exchange",
    label: "Crypto exchange / trading",
    category: "Crypto",
    target: "Trading platforms, order books and withdrawal portals",
    sourceQueries: { shodan: 'http.title:"crypto exchange"' },
    discovery: [
      '"{q}" inurl:exchange',
      '"{q}" "spot trading"',
      '"{q}" inurl:trade -site:coinmarketcap.com -site:coingecko.com',
      '"{q}" "withdraw" inurl:login',
    ],
    netlas: [
      'http.title:"crypto exchange"',
      'http.title:"spot trading"',
      'http.title:"buy crypto"',
    ],
    data: [
      'filetype:sql "INSERT INTO" "{q}"',
      'filetype:env "{q}"',
      'filetype:log "{q}"',
      'intitle:"index of" "{q}" log',
      'site:pastebin.com "{q}" api key',
    ],
  },
  {
    id: "defi-protocol",
    label: "DeFi protocol / DEX",
    category: "Crypto",
    target: "Swap UIs, liquidity apps and wallet-connected dashboards",
    discovery: [
      '"{q}" inurl:app',
      '"{q}" "connect wallet"',
      '"{q}" inurl:swap',
    ],
    data: [
      'filetype:env "{q}" PRIVATE_KEY',
      'filetype:js "{q}" private key',
      'site:gist.github.com "{q}" private key',
    ],
  },
  {
    id: "nft-marketplace",
    label: "NFT marketplace / mint",
    category: "Crypto",
    target: "Mint pages, collections and wallet session flows",
    discovery: [
      '"{q}" inurl:mint',
      '"{q}" "connect wallet"',
      '"{q}" inurl:collection',
    ],
    data: [
      'filetype:json "{q}" metadata',
      'filetype:env "{q}"',
      'site:pastebin.com "{q}" seed phrase',
    ],
  },
  {
    id: "wallet-dapp",
    label: "Wallet / dapp",
    category: "Crypto",
    target: "Wallet UIs, seed-phrase pages and key material",
    discovery: [
      '"{q}" inurl:wallet',
      '"{q}" "seed phrase"',
      '"{q}" inurl:connect',
    ],
    data: [
      'filetype:json "{q}" mnemonic',
      'filetype:txt "{q}" seed',
      'site:gist.github.com "{q}" wallet',
    ],
  },
  {
    id: "crypto-payment",
    label: "Crypto payment gateway",
    category: "Crypto",
    target: "Checkout gateways, invoice panels and merchant APIs",
    discovery: [
      '"{q}" inurl:gateway',
      '"{q}" "accept crypto"',
      '"{q}" inurl:checkout',
    ],
    data: [
      'filetype:env "{q}"',
      'filetype:sql "INSERT INTO" "{q}"',
      'site:pastebin.com "{q}"',
    ],
  },
  {
    id: "crypto-otc",
    label: "Crypto OTC / desk",
    category: "Crypto",
    target: "OTC desks, bulk-trade pages and contact-only brokers",
    discovery: [
      '"{q}" inurl:otc',
      '"{q}" "bulk" telegram',
      '"{q}" inurl:desk',
    ],
    data: [
      'filetype:csv "{q}"',
      'filetype:sql "INSERT INTO" "{q}"',
      'site:pastebin.com "{q}"',
    ],
  },
  {
    id: "crypto-meme",
    label: "Memecoin / token launch",
    category: "Crypto",
    target: "Presales, airdrops and liquidity pages",
    discovery: [
      '"{q}" memecoin presale',
      '"{q}" "buy now" "contract address"',
      '"{q}" inurl:presale',
      '"{q}" inurl:swap',
      '"{q}" inurl:airdrop',
      '"{q}" "contract address" -site:coinmarketcap.com -site:coingecko.com',
    ],
    data: [
      'filetype:env "{q}"',
      'filetype:sql "INSERT INTO" "{q}"',
      'filetype:js "{q}" private key',
      'filetype:json "{q}" wallet',
      'site:pastebin.com "{q}" seed phrase',
      'site:gist.github.com "{q}" wallet',
    ],
  },
  {
    id: "casino",
    label: "Crypto casino / gambling",
    category: "Crypto",
    target: "Casino lobbies, bonus pages and player balances",
    discovery: [
      '"{q}" inurl:casino',
      '"{q}" "provably fair"',
      'intitle:"{q}" -site:askgamblers.com',
      '"{q}" inurl:bonus',
    ],
    data: [
      'filetype:sql "INSERT INTO" "{q}"',
      'filetype:env "{q}"',
      'site:pastebin.com "{q}"',
      'site:gist.github.com "{q}"',
    ],
  },

  // ── Games ────────────────────────────────────────────────────────────────
  {
    id: "game-account-shop",
    label: "Game account shop",
    category: "Games",
    target: "Account inventories, order panels and customer logins",
    discovery: [
      '"{q}" "buy account"',
      '"{q}" inurl:shop account',
      '"{q}" "instant delivery"',
    ],
    data: [
      'filetype:sql "INSERT INTO" "{q}"',
      'filetype:csv "{q}" accounts',
      'site:pastebin.com "{q}" account',
    ],
  },
  {
    id: "game-topup",
    label: "Game top-up / recharge",
    category: "Games",
    target: "Top-up panels, voucher stores and player IDs",
    discovery: [
      '"{q}" inurl:topup',
      '"{q}" "top up"',
      '"{q}" inurl:recharge',
    ],
    data: [
      'filetype:sql "INSERT INTO" "{q}"',
      'filetype:env "{q}"',
      'site:pastebin.com "{q}"',
    ],
  },
  {
    id: "minecraft-server",
    label: "Minecraft server",
    category: "Games",
    target: "Server panels, RCON configs and player databases",
    discovery: [
      '"{q}" inurl:play',
      'intitle:"{q}" minecraft',
      '"{q}" "server ip"',
    ],
    data: [
      'filetype:yml "{q}"',
      'filetype:env "{q}"',
      'site:pastebin.com "{q}" rcon',
    ],
  },
  {
    id: "roblox-shop",
    label: "Roblox / gamepass shop",
    category: "Games",
    target: "Gamepass stores, cookie-based bots and account stock",
    discovery: [
      '"{q}" inurl:roblox',
      '"{q}" "robux"',
      '"{q}" inurl:gamepass',
    ],
    data: [
      'filetype:sql "INSERT INTO" "{q}"',
      'filetype:env "{q}"',
      'site:pastebin.com "{q}" cookie',
    ],
  },
  {
    id: "discord-bot-shop",
    label: "Discord bot / panel",
    category: "Games",
    target: "Bot dashboards, tokens and hosted panels",
    discovery: [
      '"{q}" inurl:bot',
      '"{q}" "discord" premium',
      '"{q}" inurl:dashboard',
    ],
    data: [
      'filetype:env "{q}" DISCORD_TOKEN',
      'filetype:js "{q}" token',
      'site:gist.github.com "{q}" token',
    ],
  },
  {
    id: "esports-betting",
    label: "Esports betting",
    category: "Games",
    target: "Betting panels, odds feeds and player wallets",
    discovery: [
      '"{q}" inurl:bet',
      '"{q}" "odds"',
      '"{q}" inurl:match',
    ],
    data: [
      'filetype:sql "INSERT INTO" "{q}"',
      'filetype:env "{q}"',
      'site:pastebin.com "{q}"',
    ],
  },
  {
    id: "steam-trading",
    label: "Steam trading / market",
    category: "Games",
    target: "Inventory markets, trade bots and API keys",
    discovery: [
      '"{q}" inurl:trade',
      '"{q}" "steam" inventory',
      '"{q}" inurl:market',
    ],
    data: [
      'filetype:sql "INSERT INTO" "{q}"',
      'filetype:csv "{q}"',
      'site:pastebin.com "{q}" steam',
    ],
  },
  {
    id: "mmo-private-server",
    label: "MMO / private game server",
    category: "Games",
    target: "Private MMO servers, launchers and player account databases",
    discovery: [
      '"{q}" private server',
      '"{q}" inurl:register',
      'intitle:"{q}" -site:reddit.com',
      '"{q}" "create account"',
    ],
    data: [
      'filetype:sql "INSERT INTO" "{q}" accounts',
      'filetype:csv "{q}" accounts',
      'filetype:env "{q}"',
      'site:pastebin.com "{q}" account',
      'site:gist.github.com "{q}" account',
    ],
  },

  // ── Commerce & SaaS ─────────────────────────────────────────────────────
  {
    id: "shopify",
    label: "Shopify store",
    category: "Commerce & SaaS",
    target: "Storefronts, customer CSVs and app tokens",
    discovery: [
      '"{q}" inurl:shop',
      '"{q}" "myshopify.com"',
      '"{q}" inurl:products',
    ],
    data: [
      'filetype:csv "{q}" customers',
      'filetype:sql "INSERT INTO" "{q}"',
      'site:pastebin.com "{q}"',
    ],
  },
  {
    id: "woocommerce",
    label: "WooCommerce store",
    category: "Commerce & SaaS",
    target: "WordPress shops, order data and wp-config",
    discovery: [
      '"{q}" inurl:product',
      '"{q}" "add to cart"',
      '"{q}" inurl:my-account',
    ],
    data: [
      'filetype:sql "INSERT INTO" "{q}"',
      'filetype:env "{q}"',
      'site:pastebin.com "{q}"',
    ],
  },
  {
    id: "magento",
    label: "Magento store",
    category: "Commerce & SaaS",
    target: "Checkout stacks, admin panels and customer tables",
    discovery: [
      '"{q}" inurl:checkout',
      '"{q}" "magento"',
      'intitle:"{q}" shop',
    ],
    data: [
      'filetype:sql "INSERT INTO" "{q}"',
      'filetype:env "{q}"',
      'site:pastebin.com "{q}"',
    ],
  },
  {
    id: "saas",
    label: "Small SaaS / startup",
    category: "Commerce & SaaS",
    target: "Signup apps, dashboards and API keys",
    discovery: [
      '"{q}" inurl:signup',
      '"{q}" inurl:pricing',
      'intitle:"{q}" inurl:app',
    ],
    data: [
      'filetype:env "{q}"',
      'filetype:js "{q}" API_KEY',
      'site:gist.github.com "{q}"',
    ],
  },
  {
    id: "job-board",
    label: "Job board",
    category: "Commerce & SaaS",
    target: "Candidate databases and employer accounts",
    discovery: [
      '"{q}" inurl:jobs',
      '"{q}" inurl:careers',
      '"{q}" "apply"',
    ],
    data: [
      'filetype:csv "{q}"',
      'filetype:sql "INSERT INTO" "{q}"',
      'site:pastebin.com "{q}"',
    ],
  },
  {
    id: "course-platform",
    label: "Course / membership platform",
    category: "Commerce & SaaS",
    target: "Student tables, enrollment panels and payment data",
    discovery: [
      '"{q}" inurl:course',
      '"{q}" inurl:learn',
      '"{q}" "enroll"',
    ],
    data: [
      'filetype:sql "INSERT INTO" "{q}"',
      'filetype:csv "{q}" students',
      'site:pastebin.com "{q}"',
    ],
  },
  {
    id: "agency-wordpress",
    label: "Agency WordPress",
    category: "Commerce & SaaS",
    target: "Agency sites, plugin exposure and contact leads",
    discovery: [
      '"{q}" inurl:portfolio',
      '"{q}" "wordpress"',
      'intitle:"{q}" agency',
    ],
    data: [
      'filetype:env "{q}"',
      'site:pastebin.com "{q}"',
      'filetype:sql "INSERT INTO" "{q}"',
    ],
  },

  // ── Local & high-PII ────────────────────────────────────────────────────
  {
    id: "affiliate-marketing",
    label: "Affiliate marketing / offer funnels",
    category: "Commerce & SaaS",
    target: "Affiliate platforms, VSL offer funnels and lead-capture pages",
    sourceQueries: { shodan: 'http.title:"affiliate"' },
    discovery: [
      '"{q}" inurl:affiliate',
      '"{q}" "video sales letter"',
      '"{q}" "lead magnet"',
      '"{q}" "earn" inurl:dashboard',
    ],
    netlas: [
      'http.title:"affiliate"',
      'http.title:"affiliate program"',
      'http.title:"affiliate marketing"',
    ],
    data: [
      'filetype:csv "{q}" leads',
      'filetype:log "{q}"',
      'filetype:sql "INSERT INTO" "{q}"',
      'site:pastebin.com "{q}"',
    ],
  },
  {
    id: "vsl-offers",
    label: "VSL / offer funnels",
    category: "Commerce & SaaS",
    target: "Video sales letters, offer pages and checkout funnels worth swiping",
    discovery: [
      '"video sales letter"',
      'intitle:"VSL"',
      '"order now" "video"',
      'intitle:"free training"',
    ],
    netlas: [
      'http.title:"video sales letter"',
      'http.title:"VSL"',
      'http.title:"free training"',
    ],
    data: [
      'filetype:csv "{q}"',
      'site:pastebin.com "{q}"',
    ],
  },
  {
    id: "email-lists",
    label: "Email lists / newsletter dumps",
    category: "Data exposure",
    target: "Subscriber CSVs, mailing-list exports, leaked address books and exposed user endpoints",
    discovery: [
      '"{q}" inurl:subscribers',
      '"{q}" "mailing list"',
      '"{q}" newsletter',
      '"{q}" "email list" filetype:csv OR filetype:xlsx',
    ],
    netlas: [
      'http.title:"newsletter"',
      'http.title:"mailing list"',
    ],
    data: [
      'filetype:csv "{q}" email',
      'filetype:csv subscribers',
      'intitle:"index of" "{q}" mailing',
      'filetype:xlsx "{q}" contacts',
      'inurl:/wp-json/wp/v2/users "{q}"',
      'site:pastebin.com "{q}" emails',
    ],
  },
  {
    id: "peptides",
    label: "Peptide / supplement store",
    category: "Local & high-PII",
    target: "Small shops with customer and order tables",
    sourceQueries: { shodan: 'http.title:"peptide"' },
    discovery: [
      '"{q}" inurl:shop',
      '"{q}" "buy online" -site:amazon.com -site:ebay.com',
      'intitle:"{q}" inurl:cart',
      '"{q}" site:.co.uk OR site:.com.au OR site:.de',
    ],
    netlas: [
      'http.title:"peptide clinic"',
      'http.title:"peptide therapy"',
      'host:*peptide*',
    ],
    data: [
      'filetype:csv "{q}"',
      'filetype:xlsx "{q}" customers',
      'filetype:sql "INSERT INTO" "{q}"',
      'site:pastebin.com "{q}"',
    ],
  },
  {
    id: "dental",
    label: "Dental clinic",
    category: "Local & high-PII",
    target: "Booking systems, patient portals and contact lists",
    discovery: [
      '"{q}" inurl:book',
      '"{q}" inurl:appointment',
      'intitle:"{q}" -site:yelp.com',
      '"{q}" site:.co.uk OR site:.ie',
    ],
    data: [
      'filetype:csv "{q}" patients',
      'filetype:xlsx "{q}"',
      'filetype:sql "INSERT INTO" "{q}"',
    ],
  },
  {
    id: "medical",
    label: "Medical clinic / portal",
    category: "Local & high-PII",
    target: "Patient portals, appointment data and billing tables",
    discovery: [
      '"{q}" inurl:patient',
      '"{q}" inurl:portal',
      '"{q}" "book appointment"',
    ],
    data: [
      'filetype:csv "{q}" patients',
      'filetype:sql "INSERT INTO" "{q}"',
      'site:pastebin.com "{q}"',
    ],
  },
  {
    id: "aesthetic-au",
    label: "Aesthetic / cosmetic clinic (Australia)",
    category: "Local & high-PII",
    target:
      "Australian aesthetic, cosmetic, skin and beauty clinics with booking forms, patient portals and customer/lead data",
    sourceQueries: { shodan: 'country:AU http.title:"aesthetic"' },
    discovery: [
      '"aesthetic clinic" site:.com.au',
      '"cosmetic clinic" site:.com.au',
      '"skin clinic" site:.com.au',
      '"beauty clinic" site:.com.au',
      '"anti-wrinkle injections" site:.com.au',
      '"dermal filler" site:.com.au',
      'intitle:"aesthetic clinic" Australia',
      'intitle:"cosmetic clinic" Australia',
    ],
    // Netlas: AU ccTLD + clinic keywords. These are queried in order and the
    // first few yield the candidate pool (40 hits per query, max 8 queries/run).
    netlas: [
      'host:*.com.au AND http.title:"aesthetic"',
      'host:*.com.au AND http.title:"cosmetic clinic"',
      'host:*.com.au AND http.title:"skin clinic"',
      'host:*.com.au AND http.body:"anti-wrinkle"',
      'host:*.com.au AND http.body:"dermal filler"',
      'host:*.com.au AND http.title:"beauty clinic"',
      'host:*.com.au AND http.title:"medispa"',
      'host:*.com.au AND http.title:"injectables"',
    ],
    data: [
      'filetype:csv "{q}" patients',
      'filetype:csv "{q}" clients',
      'filetype:xlsx "{q}"',
      'filetype:sql "INSERT INTO" "{q}"',
      'site:pastebin.com "{q}"',
    ],
  },
  {
    id: "aesthetic-uk",
    label: "Aesthetic / cosmetic clinic (UK)",
    category: "Local & high-PII",
    target: "UK aesthetic, cosmetic and skin clinics with booking forms and patient/customer data",
    sourceQueries: { shodan: 'country:GB http.title:"aesthetic"' },
    discovery: [
      '"aesthetic clinic" site:.co.uk',
      '"cosmetic clinic" site:.co.uk',
      '"skin clinic" site:.co.uk',
      '"beauty clinic" site:.co.uk',
      '"anti-wrinkle injections" site:.co.uk',
      'intitle:"aesthetic clinic" UK',
    ],
    netlas: [
      'host:*.co.uk AND http.title:"aesthetic"',
      'host:*.co.uk AND http.title:"cosmetic clinic"',
      'host:*.co.uk AND http.title:"skin clinic"',
      'host:*.co.uk AND http.title:"beauty clinic"',
      'host:*.co.uk AND http.body:"anti-wrinkle"',
      'host:*.co.uk AND http.body:"dermal filler"',
      'host:*.co.uk AND http.title:"medispa"',
      'host:*.co.uk AND http.title:"injectables"',
    ],
    data: ['filetype:csv "{q}" patients', 'filetype:csv "{q}" clients', 'filetype:sql "INSERT INTO" "{q}"'],
  },
  {
    id: "aesthetic-us",
    label: "Aesthetic / cosmetic clinic (US)",
    category: "Local & high-PII",
    target: "US med-spa / aesthetic clinics with booking forms and patient/customer data",
    sourceQueries: { shodan: 'country:US http.title:"med spa"' },
    discovery: [
      '"med spa" "book now"',
      '"aesthetic clinic" "book online"',
      '"cosmetic clinic" "book now"',
      '"med spa" "price list"',
      'intitle:"aesthetic clinic" USA',
    ],
    netlas: [
      'host:*.com AND http.title:"med spa"',
      'host:*.com AND http.title:"aesthetic clinic"',
      'host:*.com AND http.title:"cosmetic clinic"',
      'host:*.com AND http.title:"skin clinic"',
      'host:*.com AND http.body:"anti-wrinkle"',
      'host:*.com AND http.body:"dermal filler"',
      'host:*.com AND http.title:"medspa"',
      'host:*.com AND http.title:"injectables"',
    ],
    data: ['filetype:csv "{q}" patients', 'filetype:sql "INSERT INTO" "{q}"'],
  },
  {
    id: "dental-au",
    label: "Dental clinic (Australia)",
    category: "Local & high-PII",
    target: "Australian dental practices with booking systems and patient data",
    sourceQueries: { shodan: 'country:AU http.title:"dental"' },
    discovery: [
      '"dental clinic" site:.com.au',
      '"dentist" site:.com.au "book online"',
      'intitle:"dentist" Australia',
    ],
    netlas: [
      'host:*.com.au AND http.title:"dental"',
      'host:*.com.au AND http.title:"dentist"',
      'host:*.com.au AND http.title:"orthodont"',
      'host:*.com.au AND http.body:"book online" AND http.title:"dental"',
    ],
    data: ['filetype:csv "{q}" patients', 'filetype:sql "INSERT INTO" "{q}"'],
  },
  {
    id: "fitness",
    label: "Gym / fitness studio",
    category: "Local & high-PII",
    target: "Membership systems, member tables and payment data",
    discovery: [
      '"{q}" inurl:membership',
      '"{q}" inurl:class',
      '"{q}" "join now"',
    ],
    data: [
      'filetype:csv "{q}" members',
      'filetype:sql "INSERT INTO" "{q}"',
      'site:pastebin.com "{q}"',
    ],
  },
  {
    id: "law-firm",
    label: "Law firm",
    category: "Local & high-PII",
    target: "Client portals, case files and contact data",
    discovery: [
      '"{q}" inurl:consultation',
      '"{q}" inurl:attorney',
      '"{q}" "case review"',
    ],
    data: [
      'filetype:csv "{q}" clients',
      'filetype:sql "INSERT INTO" "{q}"',
      'site:pastebin.com "{q}"',
    ],
  },
  {
    id: "real-estate",
    label: "Real estate agency",
    category: "Local & high-PII",
    target: "Listing panels, lead tables and agent accounts",
    discovery: [
      '"{q}" inurl:listings',
      '"{q}" inurl:property',
      '"{q}" "schedule tour"',
    ],
    data: [
      'filetype:csv "{q}" leads',
      'filetype:sql "INSERT INTO" "{q}"',
      'site:pastebin.com "{q}"',
    ],
  },
  {
    id: "accounting",
    label: "Accounting firm",
    category: "Local & high-PII",
    target: "Client portals, tax documents and invoice tables",
    discovery: [
      '"{q}" inurl:client',
      '"{q}" "tax"',
      '"{q}" inurl:portal',
    ],
    data: [
      'filetype:csv "{q}"',
      'filetype:sql "INSERT INTO" "{q}"',
      'site:pastebin.com "{q}"',
    ],
  },

  // ── AI & infra ──────────────────────────────────────────────────────────
  {
    id: "runpod",
    label: "RunPod / exposed GPU pod",
    category: "AI & infra",
    target: "Jupyter, Ray, Gradio, ComfyUI, vLLM and Ollama GUIs behind proxy.runpod.net or exposed GPU pods",
    assetQuery: { services: ["jupyter", "ray", "ollama", "http"], ports: [8888, 8889, 8000, 8188, 7860, 8265, 11434] },
    sourceQueries: {
      shodan: "port:8888,8889,8265,11434,8000,8188,7860 (jupyter OR ollama OR ray OR comfyui OR gradio OR vllm)",
    },
    netlas: [
      'http.title:"Jupyter Server"',
      'http.title:"JupyterLab"',
      'http.title:"Jupyter Notebook"',
      'http.title:"Ollama"',
    ],
    discovery: [
      "site:*.proxy.runpod.net",
      "site:*.proxy.runpod.net jupyter",
      'site:*.proxy.runpod.net "Ray"',
      'site:*.proxy.runpod.net "Gradio"',
      'site:*.proxy.runpod.net "Ollama"',
      '"proxy.runpod.net" inurl:8888 OR inurl:7860 OR inurl:8265',
    ],
    data: [
      'site:pastebin.com "proxy.runpod.net"',
      'site:pastebin.com "RUNPOD_API_KEY"',
      'filetype:env "RUNPOD_API_KEY"',
    ],
  },
  {
    id: "jupyter",
    label: "Exposed Jupyter",
    category: "AI & infra",
    target: "Notebook servers with token-only auth",
    assetQuery: { services: ["jupyter"], ports: [8888, 8889] },
    sourceQueries: { shodan: "product:Jupyter port:8888,8889" },
    discovery: [
      'inurl:8888 "{q}"',
      'intitle:"Jupyter" "{q}"',
      '"{q}" "token="',
    ],
    data: [
      'filetype:ipynb "{q}"',
      'filetype:env "{q}"',
      'site:pastebin.com "{q}" token',
    ],
  },
  {
    id: "ollama",
    label: "Exposed Ollama",
    category: "AI & infra",
    target: "Model hosts and pull/inference APIs",
    assetQuery: { services: ["ollama"], ports: [11434] },
    sourceQueries: { shodan: "product:Ollama port:11434" },
    discovery: [
      '"{q}" inurl:11434',
      '"{q}" "Ollama"',
      'intitle:"{q}" ollama',
    ],
    data: [
      'filetype:env "{q}"',
      'site:pastebin.com "{q}" ollama',
    ],
  },
  {
    id: "ray",
    label: "Exposed Ray cluster",
    category: "AI & infra",
    target: "Ray dashboards and job submission",
    assetQuery: { services: ["ray"], ports: [8265] },
    sourceQueries: { shodan: "product:Ray port:8265" },
    discovery: [
      '"{q}" inurl:8265',
      'intitle:"{q}" ray dashboard',
      '"{q}" "Ray" cluster',
    ],
    data: [
      'filetype:env "{q}"',
      'site:pastebin.com "{q}" ray',
    ],
  },
  {
    id: "docker-api",
    label: "Exposed Docker API",
    category: "AI & infra",
    target: "Unauthenticated 2375/2376 daemons",
    assetQuery: { services: ["docker"], ports: [2375, 2376, 5001] },
    sourceQueries: { shodan: "product:Docker port:2375,2376,5001" },
    discovery: [
      '"{q}" inurl:2375',
      '"{q}" "docker" api',
      'intitle:"{q}" docker',
    ],
    data: [
      'filetype:env "{q}"',
      'site:pastebin.com "{q}" docker',
    ],
  },
  {
    id: "kubernetes",
    label: "Kubernetes / kubelet",
    category: "AI & infra",
    target: "API servers, kubelets and kubeconfigs",
    assetQuery: { services: ["kubernetes", "kubelet"], ports: [6443, 10250] },
    sourceQueries: { shodan: "product:Kubernetes port:6443,10250" },
    discovery: [
      '"{q}" inurl:6443',
      '"{q}" "kubeconfig"',
      'intitle:"{q}" kubernetes',
    ],
    data: [
      'filetype:yaml "{q}" kubeconfig',
      'filetype:env "{q}"',
      'site:pastebin.com "{q}" kubeconfig',
    ],
  },
  {
    id: "jenkins",
    label: "Jenkins / CI panel",
    category: "AI & infra",
    target: "CI dashboards, build secrets and credentials",
    discovery: [
      'intitle:"{q}" "Dashboard [Jenkins]"',
      '"{q}" inurl:8080/jenkins',
      '"{q}" "Jenkins"',
    ],
    data: [
      'filetype:env "{q}"',
      'site:pastebin.com "{q}" jenkins',
    ],
  },
  {
    id: "gitlab",
    label: "GitLab / self-hosted",
    category: "AI & infra",
    target: "Self-hosted GitLab, public projects and tokens",
    discovery: [
      'intitle:"{q}" "GitLab"',
      '"{q}" inurl:gitlab',
      '"{q}" "explore"',
    ],
    data: [
      'filetype:env "{q}"',
      'site:pastebin.com "{q}" gitlab',
    ],
  },

  // ── Data exposure ──────────────────────────────────────────────────────
  {
    id: "mongo-open",
    label: "Open MongoDB",
    category: "Data exposure",
    target: "Unauthenticated 27017 with user collections",
    assetQuery: { services: ["mongo"], ports: [27017] },
    sourceQueries: { shodan: '"MongoDB Server Information" port:27017 -authentication' },
    netlas: ["protocol:mongodb AND mongodb.databases:*", "protocol:mongodb"],
    discovery: [
      '"{q}" "MongoDB"',
      '"{q}" inurl:27017',
      'intitle:"{q}" mongo',
    ],
    data: [
      'filetype:env "{q}" MONGO',
      'filetype:js "{q}" mongodb',
      'site:pastebin.com "{q}" mongodb',
    ],
  },
  {
    id: "redis-open",
    label: "Open Redis",
    category: "Data exposure",
    target: "Unauthenticated 6379 with session/credential keys",
    assetQuery: { services: ["redis"], ports: [6379] },
    sourceQueries: { shodan: "product:Redis port:6379" },
    netlas: ["protocol:redis AND redis.stats_info:*", "protocol:redis"],
    discovery: [
      '"{q}" inurl:6379',
      '"{q}" "Redis"',
      'intitle:"{q}" redis',
    ],
    data: [
      'filetype:env "{q}" REDIS',
      'filetype:js "{q}" redis',
      'site:pastebin.com "{q}" redis',
    ],
  },
  {
    id: "elastic-open",
    label: "Open Elasticsearch",
    category: "Data exposure",
    target: "Unsecured 9200 indices with user documents",
    assetQuery: { services: ["elastic"], ports: [9200] },
    sourceQueries: { shodan: "port:9200 product:elastic" },
    netlas: ["protocol:elasticsearch AND elasticsearch.elastic_cluster:*", "protocol:elasticsearch"],
    discovery: [
      '"{q}" inurl:9200',
      '"{q}" "Elasticsearch"',
      'intitle:"{q}" elastic',
    ],
    data: [
      'filetype:env "{q}" ELASTIC',
      'site:pastebin.com "{q}" elasticsearch',
    ],
  },
  {
    id: "postgres-open",
    label: "Open PostgreSQL",
    category: "Data exposure",
    target: "Credential-bearing 5432 databases",
    assetQuery: { services: ["postgres"], ports: [5432] },
    sourceQueries: { shodan: "product:PostgreSQL port:5432" },
    netlas: ["port:5432"],
    discovery: [
      '"{q}" inurl:5432',
      '"{q}" "PostgreSQL"',
      'intitle:"{q}" postgres',
    ],
    data: [
      'filetype:env "{q}" DATABASE_URL',
      'site:pastebin.com "{q}" postgres',
    ],
  },
  {
    id: "mysql-open",
    label: "Open MySQL / phpMyAdmin",
    category: "Data exposure",
    target: "3306 daemons and exposed admin panels",
    assetQuery: { services: ["mysql"], ports: [3306] },
    sourceQueries: { shodan: "product:MySQL port:3306" },
    netlas: ["port:3306"],
    discovery: [
      '"{q}" inurl:3306',
      '"{q}" "phpMyAdmin"',
      'intitle:"{q}" mysql',
    ],
    data: [
      'filetype:env "{q}" DATABASE_URL',
      'site:pastebin.com "{q}" mysql',
    ],
  },
  {
    id: "db-admin",
    label: "Exposed DB admin panels",
    category: "Data exposure",
    target: "Adminer and phpMyAdmin logins reachable on the public web",
    netlas: ['http.title:"adminer"', 'http.title:"phpmyadmin"'],
    discovery: [
      'intitle:"adminer" "{q}"',
      'intitle:phpMyAdmin "{q}"',
      'inurl:adminer.php "{q}"',
    ],
    data: [
      'filetype:env "{q}" DATABASE_URL',
    ],
  },
  {
    id: "wordpress-sites",
    label: "WordPress sites",
    category: "Commerce & SaaS",
    target: "WordPress installs with enumerable users and weak logins",
    sourceQueries: { shodan: "http.component:WordPress" },
    netlas: ['http.body:"wp-content"', 'http.title:"WordPress"'],
    discovery: [
      'inurl:wp-content "{q}"',
      'inurl:wp-login.php "{q}"',
      'intitle:"{q}" "WordPress"',
      'inurl:/wp-json/wp/v2/users "{q}"',
    ],
    data: [
      'filetype:env "{q}" WORDPRESS_DB',
      'site:pastebin.com "{q}" wp-config',
    ],
  },
  {
    id: "baas-open",
    label: "Exposed Supabase / Firebase",
    category: "Data exposure",
    target: "BaaS projects with public keys and readable customer tables",
    netlas: ["host:*.supabase.co", "host:*.firebaseio.com"],
    discovery: [
      'site:supabase.co "{q}"',
      '"supabase.co" inurl:rest/v1 "{q}"',
      '"firebaseio.com" "{q}"',
      '"supabase" "anon key" "{q}"',
    ],
    data: [
      'filetype:env "{q}" SUPABASE',
      'filetype:js "{q}" firebaseConfig',
    ],
  },
  {
    id: "react2shell",
    label: "Next.js / React2Shell (CVE-2025-55182)",
    category: "Commerce & SaaS",
    target: "Next.js App Router sites vulnerable to unauthenticated React Server Components RCE",
    sourceQueries: { shodan: "http.component:Next.js" },
    netlas: ['http.body:"__next_f"'],
    discovery: [
      'inurl:_next/static "{q}"',
      'intitle:"{q}" "Next.js"',
      'inurl:_rsc "{q}"',
    ],
    data: [
      'filetype:json "{q}" nextVersion',
    ],
  },
  {
    id: "wsus-open",
    label: "WSUS server (CVE-2025-59287)",
    category: "AI & infra",
    target: "Windows Server Update Services exposed on 8530/8531",
    sourceQueries: { shodan: 'http.html:"SimpleAuthWebService"' },
    assetQuery: { services: ["wsus"], ports: [8530, 8531] },
    netlas: ['http.body:"SimpleAuthWebService"', "port:8530"],
    discovery: [
      'intitle:"WSUS" "{q}"',
      'inurl:SimpleAuthWebService "{q}"',
    ],
    data: [],
  },
  {
    id: "eternalblue",
    label: "SMBv1 / EternalBlue (MS17-010)",
    category: "AI & infra",
    target: "Windows hosts exposing SMBv1 on 445 (MS17-010 candidates)",
    assetQuery: { services: ["smb"], ports: [445] },
    netlas: ["protocol:smb", "port:445 AND protocol:smb"],
    discovery: [
      '"{q}" "Windows 7" "SMB"',
    ],
    data: [],
  },
  {
    id: "wp-mcp",
    label: "WordPress AI Engine MCP (CVE-2025-11749)",
    category: "Commerce & SaaS",
    target: "WordPress sites with the AI Engine plugin and exposed MCP token routes",
    sourceQueries: { shodan: 'http.html:"mcp/v1"' },
    netlas: ['http.body:"/mcp/v1"'],
    discovery: [
      'inurl:wp-json/mcp "{q}"',
      '"{q}" "ai-engine" "mcp"',
    ],
    data: [],
  },
  {
    id: "grav-cms",
    label: "Grav CMS (Twig SSTI sandbox bypass)",
    category: "Commerce & SaaS",
    target: "Grav CMS sites with an exposed admin panel (CVE-2024-28116)",
    sourceQueries: { shodan: "http.component:Grav" },
    discovery: [
      'inurl:admin "{q}" "Grav"',
      '"Grav CMS" "{q}"',
    ],
    netlas: ['http.body:"Grav CMS"'],
    data: [],
  },
  {
    id: "s3-public",
    label: "Public S3 bucket",
    category: "Data exposure",
    target: "Open buckets, backups and customer files",
    discovery: [
      '"{q}" "s3.amazonaws.com"',
      '"{q}" "bucket"',
      '"{q}" "index of"',
    ],
    data: [
      'filetype:sql "INSERT INTO" "{q}"',
      'filetype:csv "{q}"',
      'site:pastebin.com "{q}" aws',
    ],
  },
  {
    id: "gcs-public",
    label: "Public GCS bucket",
    category: "Data exposure",
    target: "Open Google Cloud Storage buckets",
    discovery: [
      '"{q}" "storage.googleapis.com"',
      '"{q}" "gcs"',
      '"{q}" "bucket"',
    ],
    data: [
      'filetype:env "{q}" GOOGLE',
      'site:pastebin.com "{q}" gcp',
    ],
  },
  {
    id: "ftp-anon",
    label: "Anonymous FTP",
    category: "Data exposure",
    target: "Public FTP trees and backup files",
    discovery: [
      '"{q}" "ftp://"',
      '"{q}" inurl:ftp',
      '"{q}" "anonymous ftp"',
    ],
    data: [
      'filetype:csv "{q}"',
      'filetype:sql "INSERT INTO" "{q}"',
      'site:pastebin.com "{q}" ftp',
    ],
  },
  {
    id: "backup-files",
    label: "Exposed backups",
    category: "Data exposure",
    target: "index-of listings, .sql/.zip/.bak backups",
    discovery: [
      '"{q}" inurl:backup',
      '"{q}" "index of /backup"',
      '"{q}" filetype:zip backup',
    ],
    data: [
      'filetype:sql "{q}"',
      'filetype:zip "{q}"',
      'filetype:env "{q}"',
    ],
  },
  {
    id: "git-exposed",
    label: "Exposed .git",
    category: "Data exposure",
    target: "Recoverable repositories and embedded secrets",
    discovery: [
      '"{q}" inurl:.git',
      '"{q}" ".git/config"',
      '"{q}" "HEAD" git',
    ],
    data: [
      'filetype:env "{q}"',
      'site:pastebin.com "{q}" git',
      'filetype:js "{q}" API_KEY',
    ],
  },
  {
    id: "exposed-config",
    label: "Exposed config / .env",
    category: "Data exposure",
    target: "Readable env files, config.php and wp-config",
    discovery: [
      '"{q}" inurl:.env',
      '"{q}" "config.php"',
      '"{q}" "wp-config"',
    ],
    data: [
      'filetype:env "{q}"',
      'filetype:sql "INSERT INTO" "{q}"',
      'site:pastebin.com "{q}"',
    ],
  },
  {
    id: "webmin-pam",
    label: "Webmin MiniServ (CVE-2026-156569)",
    category: "AI & infra",
    target: "Webmin through 2.680 with PAM conversation login (pam_login.cgi auth bypass to a root session)",
    assetQuery: { ports: [10000] },
    sourceQueries: { shodan: 'http.title:"Webmin"', fofa: 'title="Webmin"' },
    netlas: ['http.title:"Webmin"', 'http.body:"MiniServ"'],
    discovery: [
      'intitle:"Webmin" "{q}"',
      'inurl:session_login.cgi "{q}"',
      'inurl:pam_login.cgi "{q}"',
    ],
    data: [],
  },
  {
    id: "daptin-olric",
    label: "Daptin / embedded Olric cache (CVE-2026-156554)",
    category: "AI & infra",
    target: "Daptin <= 0.13.84 with an exposed unauthenticated Olric cache listener (HTTP port - 1000)",
    assetQuery: { ports: [6336, 5336] },
    sourceQueries: { shodan: 'http.title:"Daptin"', fofa: 'body="Daptin API endpoint"' },
    netlas: ['http.body:"Daptin API endpoint"', 'http.title:"Daptin"'],
    discovery: [
      'intitle:"Daptin" "{q}"',
      'inurl:openapi.yaml "Daptin API endpoint" "{q}"',
      '"Daptin" "Olric" "{q}"',
    ],
    data: [],
  },
  {
    id: "gpt4free-mcp",
    label: "gpt4free MCP shell_execute (CVE-2026-156570)",
    category: "AI & infra",
    target: "gpt4free API containers with an unauthenticated /mcp shell_execute tool",
    assetQuery: { ports: [8080, 1337] },
    sourceQueries: { shodan: 'http.html:"gpt4free-mcp-server"', fofa: 'body="gpt4free-mcp-server"' },
    netlas: ['http.body:"gpt4free-mcp-server"', 'http.body:"json-rpc-2.0" AND http.body:"/mcp"'],
    discovery: [
      '"gpt4free" "mcp" "{q}"',
      'intitle:"gpt4free" "{q}"',
      '"gpt4free-mcp-server" "{q}"',
    ],
    data: [],
  },
  {
    id: "mcp-python-interpreter",
    label: "mcp-python-interpreter MCP HTTP (CVE-2026-155815)",
    category: "AI & infra",
    target: "mcp-python-interpreter 1.2.4-1.2.5 with an unauthenticated streamable-HTTP MCP run_python_code tool",
    assetQuery: { ports: [8000] },
    sourceQueries: { shodan: '"run_python_code" "python-interpreter"' },
    netlas: ['http.body:"run_python_code" AND http.body:"python-interpreter"'],
    discovery: [
      '"mcp-python-interpreter" "{q}"',
      '"run_python_code" "python-interpreter" "{q}"',
    ],
    data: [],
  },
  {
    id: "apache-roller-installer",
    label: "Apache Roller installer (CVE-2026-134176)",
    category: "Commerce & SaaS",
    target: "Apache Roller 6.1.6-6.1.7 blogs with a reachable installer page (unauthenticated OGNL RCE)",
    sourceQueries: { shodan: 'http.html:"roller-ui"', fofa: 'body="/roller-ui/"' },
    netlas: ['http.body:"/roller-ui/"', 'http.body:"Apache Roller"'],
    discovery: [
      'inurl:roller-ui "{q}"',
      'inurl:roller-ui/install "{q}"',
      '"Apache Roller" "{q}"',
    ],
    data: [],
  },
];

export function presetFor(id?: string | null): DorkPreset | null {
  if (!id) return null;
  return DORK_PRESETS.find((p) => p.id === id) ?? null;
}
