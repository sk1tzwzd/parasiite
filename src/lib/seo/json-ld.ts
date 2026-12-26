/**
 * Escape `<` so an editor-supplied string can never close the JSON-LD script
 * tag early. The resulting bytes remain valid JSON.
 */
export function serializeJsonLd(data: unknown): string {
  return JSON.stringify(data).replace(/</g, "\\u003c");
}
