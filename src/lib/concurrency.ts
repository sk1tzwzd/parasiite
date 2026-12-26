/**
 * Bounded-concurrency map. Runs `fn` over `items` with at most `limit` in
 * flight, preserving input order in the result.
 *
 * Scans are dominated by network round-trips (one HTTP request at a time), so
 * running a handful of independent fetches concurrently cuts wall-clock time
 * roughly linearly without making the request pattern look like a flood.
 * Order is preserved so evidence output stays deterministic.
 */
export async function mapLimit<T, R>(
  items: readonly T[],
  limit: number,
  fn: (item: T, index: number) => Promise<R>
): Promise<R[]> {
  if (items.length === 0) return [];
  const width = Math.max(1, Math.min(limit, items.length));
  const results = new Array<R>(items.length);
  let next = 0;

  const worker = async () => {
    for (;;) {
      const i = next++;
      if (i >= items.length) return;
      results[i] = await fn(items[i]!, i);
    }
  };

  await Promise.all(Array.from({ length: width }, worker));
  return results;
}
