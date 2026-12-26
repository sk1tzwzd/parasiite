/**
 * Curated offline WordPress plugin/theme vulnerability entries.
 *
 * Each entry matches a detected plugin/theme version STRICTLY BELOW `fixed`
 * (the version that contains the fix). This is a version-fingerprint candidate,
 * not proof of exploitability: a site can be behind a WAF, the vuln may need a
 * feature that is disabled, or the code may be patched backported.
 *
 * Keep this list small and accurate. Add new entries with an NVD/CVE reference;
 * `updated` is shown in scan evidence so operators know the DB age.
 */

export type WpVulnSeverity = "CRITICAL" | "HIGH" | "MEDIUM";

export type WpVulnEntry = {
  /** WordPress.org slug (directory name under wp-content/plugins or /themes). */
  slug: string;
  type: "plugin" | "theme";
  title: string;
  /** Fixed version: affected versions are strictly less than this. */
  fixed: string;
  severity: WpVulnSeverity;
  cve?: string;
  description: string;
  reference: string;
};

export const WP_VULN_DB_UPDATED = "2026-12-15";

export const WP_VULN_DB: WpVulnEntry[] = [
  {
    slug: "contact-form-7",
    type: "plugin",
    title: "Unrestricted file upload via filename sanitisation bypass",
    fixed: "5.3.2",
    severity: "CRITICAL",
    cve: "CVE-2020-35489",
    description:
      "Contact Form 7 before 5.3.2 does not sanitise uploaded file names containing special characters, allowing an unauthenticated attacker to upload executable files to a reachable directory.",
    reference: "https://nvd.nist.gov/vuln/detail/CVE-2020-35489",
  },
  {
    slug: "wp-file-manager",
    type: "plugin",
    title: "Unauthenticated arbitrary file upload / RCE",
    fixed: "6.9",
    severity: "CRITICAL",
    cve: "CVE-2020-25213",
    description:
      "WP File Manager before 6.9 exposes the elFinder connector without authentication, allowing arbitrary file upload and PHP code execution.",
    reference: "https://nvd.nist.gov/vuln/detail/CVE-2020-25213",
  },
  {
    slug: "backup-migration",
    type: "plugin",
    title: "Unauthenticated arbitrary file upload leading to RCE",
    fixed: "1.3.7",
    severity: "CRITICAL",
    cve: "CVE-2023-6553",
    description:
      "Backup Migration through 1.3.6 allows an unauthenticated attacker to upload a crafted backup and overwrite PHP files, resulting in remote code execution.",
    reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-6553",
  },
  {
    slug: "essential-addons-for-elementor-lite",
    type: "plugin",
    title: "Unauthenticated privilege escalation via password reset",
    fixed: "5.7.2",
    severity: "CRITICAL",
    cve: "CVE-2023-32243",
    description:
      "Essential Addons for Elementor before 5.7.2 allows unauthenticated password reset of arbitrary users (including administrators) through the password reset handler.",
    reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-32243",
  },
  {
    slug: "ultimate-member",
    type: "plugin",
    title: "Unauthenticated privilege escalation to administrator",
    fixed: "2.6.7",
    severity: "CRITICAL",
    cve: "CVE-2023-3460",
    description:
      "Ultimate Member before 2.6.7 allows an unauthenticated attacker to update arbitrary user meta, including wp_capabilities, escalating to administrator.",
    reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-3460",
  },
  {
    slug: "royal-elementor-addons",
    type: "plugin",
    title: "Unauthenticated arbitrary file upload",
    fixed: "1.3.79",
    severity: "CRITICAL",
    cve: "CVE-2023-5360",
    description:
      "Royal Elementor Addons before 1.3.79 exposes an unauthenticated file upload handler (wpr_addons_upload_file) that accepts executable files.",
    reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-5360",
  },
  {
    slug: "woocommerce-payments",
    type: "plugin",
    title: "Unauthenticated admin user creation via REST API",
    fixed: "5.6.2",
    severity: "CRITICAL",
    cve: "CVE-2023-28121",
    description:
      "WooCommerce Payments before 5.6.2 allows an unauthenticated attacker to create a new administrator account via the payments REST API by spoofing the X-WCPay-Proxy header.",
    reference: "https://nvd.nist.gov/vuln/detail/CVE-2023-28121",
  },
  {
    slug: "social-warfare",
    type: "plugin",
    title: "Unauthenticated remote code execution via swp_url",
    fixed: "3.9.3",
    severity: "CRITICAL",
    cve: "CVE-2019-9978",
    description:
      "Social Warfare before 3.5.3 (and the 3.9.x branch before 3.9.3) is vulnerable to unauthenticated option update and PHP code execution through the swp_url parameter.",
    reference: "https://nvd.nist.gov/vuln/detail/CVE-2019-9978",
  },
  {
    slug: "wp-statistics",
    type: "plugin",
    title: "Unauthenticated SQL injection via current_page_id",
    fixed: "13.1.6",
    severity: "HIGH",
    cve: "CVE-2022-25148",
    description:
      "WP Statistics through 13.1.5 does not escape/parameterise the current_page_id parameter, allowing an unauthenticated attacker to inject SQL and read database contents.",
    reference: "https://nvd.nist.gov/vuln/detail/CVE-2022-25148",
  },
  {
    slug: "litespeed-cache",
    type: "plugin",
    title: "Unauthenticated privilege escalation / account takeover",
    fixed: "6.5.0.1",
    severity: "CRITICAL",
    cve: "CVE-2024-44000",
    description:
      "LiteSpeed Cache before 6.5.0.1 creates a debug log that can leak password-reset or session information and allows unauthenticated privilege escalation on affected versions.",
    reference: "https://nvd.nist.gov/vuln/detail/CVE-2024-44000",
  },
];
