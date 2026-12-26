/**
 * Panel identifiers and keyword maps for the PANEL_ADMIN connector.
 * Kept dependency-free so client components / `exploits/types.ts` can import it
 * without pulling server-only `node:` modules into the browser bundle.
 */
export const PANEL_IDS = ["JENKINS", "GRAFANA", "RABBITMQ", "TOMCAT", "SOLR", "YARN", "ETCD", "CONSUL"] as const;
export type PanelId = (typeof PANEL_IDS)[number];

/** Panels proven with a supplied credential (APP_ADMIN) vs open-service proofs. */
export const PANEL_NEEDS_CREDENTIAL: Record<PanelId, boolean> = {
  JENKINS: true,
  GRAFANA: true,
  RABBITMQ: true,
  TOMCAT: true,
  SOLR: false,
  YARN: false,
  ETCD: false,
  CONSUL: false,
};

export const PANEL_KEYWORDS: Record<PanelId, RegExp> = {
  JENKINS: /\bjenkins\b/i,
  GRAFANA: /\bgrafana\b/i,
  RABBITMQ: /\brabbitmq\b/i,
  TOMCAT: /\btomcat\b/i,
  SOLR: /\bsolr\b/i,
  YARN: /\b(?:hadoop\s+)?yarn\b/i,
  ETCD: /\betcd\b/i,
  CONSUL: /\bconsul\b/i,
};
