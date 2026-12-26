/**
 * Lightweight Sentry reporting via the envelope ingest API (no heavy SDK).
 * Set SENTRY_DSN to enable.
 */

type ParsedDsn = {
  publicKey: string;
  host: string;
  projectId: string;
};

function parseDsn(dsn: string): ParsedDsn | null {
  try {
    const u = new URL(dsn);
    const projectId = u.pathname.replace(/^\//, "").split("/")[0];
    if (!projectId || !u.username) return null;
    return { publicKey: u.username, host: u.host, projectId };
  } catch {
    return null;
  }
}

export async function captureException(
  err: unknown,
  context?: { path?: string; method?: string; routerKind?: string }
) {
  const dsn = process.env.SENTRY_DSN?.trim();
  if (!dsn) return;
  const parsed = parseDsn(dsn);
  if (!parsed) return;

  const message = err instanceof Error ? err.message : String(err);
  const stack = err instanceof Error ? err.stack : undefined;
  const eventId = crypto.randomUUID().replace(/-/g, "");
  const event = {
    event_id: eventId,
    timestamp: Date.now() / 1000,
    platform: "node",
    level: "error",
    server_name: process.env.HOSTNAME || "parasiite",
    environment: process.env.NODE_ENV || "production",
    release: process.env.SENTRY_RELEASE || "parasiite@0.1.0",
    exception: {
      values: [
        {
          type: err instanceof Error ? err.name : "Error",
          value: message,
          stacktrace: stack
            ? {
                frames: stack
                  .split("\n")
                  .slice(1)
                  .map((line) => ({ filename: line.trim(), function: "?" })),
              }
            : undefined,
        },
      ],
    },
    tags: {
      path: context?.path,
      method: context?.method,
      routerKind: context?.routerKind,
    },
    request: context?.path
      ? {
          url: context.path,
          method: context.method,
        }
      : undefined,
  };

  const url = `https://${parsed.host}/api/${parsed.projectId}/store/`;
  try {
    await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-Sentry-Auth": `Sentry sentry_version=7, sentry_key=${parsed.publicKey}, sentry_client=parasiite/0.1`,
      },
      body: JSON.stringify(event),
      signal: AbortSignal.timeout(5000),
    });
  } catch {
    // never break the app for telemetry
  }
}
