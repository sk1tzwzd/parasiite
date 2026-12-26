const DAY = 86_400_000;

// Count events per day over the last `days` days (oldest -> newest).
export function dailyCounts(dates: (Date | string)[], days = 7): number[] {
  const buckets = new Array(days).fill(0);
  const startOfToday = new Date();
  startOfToday.setHours(0, 0, 0, 0);
  const start = startOfToday.getTime() - (days - 1) * DAY;
  for (const d of dates) {
    const t = (typeof d === "string" ? new Date(d) : d).getTime();
    const idx = Math.floor((t - start) / DAY);
    if (idx >= 0 && idx < days) buckets[idx]++;
  }
  return buckets;
}

// Cumulative running total ending today (useful for "total X" style cards).
export function cumulativeCounts(dates: (Date | string)[], days = 7): number[] {
  const per = dailyCounts(dates, days);
  const startOfToday = new Date();
  startOfToday.setHours(0, 0, 0, 0);
  const windowStart = startOfToday.getTime() - (days - 1) * DAY;
  const base = dates.filter((d) => (typeof d === "string" ? new Date(d) : d).getTime() < windowStart).length;
  const out: number[] = [];
  let acc = base;
  for (const c of per) {
    acc += c;
    out.push(acc);
  }
  return out;
}

// Percent change of the last 7 days vs the previous 7 days.
export function weeklyDelta(dates: (Date | string)[]): number | null {
  const now = Date.now();
  let recent = 0;
  let prior = 0;
  for (const d of dates) {
    const t = (typeof d === "string" ? new Date(d) : d).getTime();
    const age = now - t;
    if (age <= 7 * DAY) recent++;
    else if (age <= 14 * DAY) prior++;
  }
  if (prior === 0) return recent > 0 ? 100 : null;
  return Math.round(((recent - prior) / prior) * 100);
}
