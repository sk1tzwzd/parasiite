/** One-request GraphQL introspection probe. */
import { assertPublicUrl } from "../scanners/ssrf";

const TIMEOUT_MS = 12_000;

export async function checkGraphql(rawUrl: string): Promise<{
  status: number;
  introspection: boolean;
  typeCount: number;
  sampleTypes: string[];
  note: string;
}> {
  const safe = await assertPublicUrl(new URL(rawUrl).toString());
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  try {
    const response = await fetch(safe, {
      method: "POST",
      redirect: "manual",
      signal: controller.signal,
      headers: { "Content-Type": "application/json", Accept: "application/json", "User-Agent": "PARASIITE-GraphQL/1" },
      body: JSON.stringify({ query: "{ __schema { types { name } } }" }),
    });
    const text = (await response.text()).slice(0, 256_000);
    let body: { data?: { __schema?: { types?: Array<{ name?: string }> } }; errors?: unknown } = {};
    try {
      body = JSON.parse(text);
    } catch {
      return { status: response.status, introspection: false, typeCount: 0, sampleTypes: [], note: "Response was not JSON." };
    }
    const types = Array.isArray(body.data?.__schema?.types) ? body.data.__schema.types : [];
    return {
      status: response.status,
      introspection: types.length > 0,
      typeCount: types.length,
      sampleTypes: types.map((entry) => entry.name ?? "").filter((name) => name && !name.startsWith("__")).slice(0, 50),
      note: types.length ? "Introspection is enabled and returned the schema type list." : "Introspection was not confirmed.",
    };
  } finally {
    clearTimeout(timer);
  }
}
