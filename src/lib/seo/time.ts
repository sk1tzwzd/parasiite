type DateParts = {
  year: number;
  month: number;
  day: number;
  hour: number;
  minute: number;
};

function validTimezone(timezone: string): string {
  try {
    new Intl.DateTimeFormat("en", { timeZone: timezone }).format(new Date());
    return timezone;
  } catch {
    return "UTC";
  }
}

export function localParts(date: Date, timezone: string): DateParts {
  const formatter = new Intl.DateTimeFormat("en-GB", {
    timeZone: validTimezone(timezone),
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  });
  const values: Record<string, number> = {};
  for (const part of formatter.formatToParts(date)) {
    if (part.type !== "literal") values[part.type] = Number(part.value);
  }
  return {
    year: values.year ?? 1970,
    month: values.month ?? 1,
    day: values.day ?? 1,
    hour: values.hour === 24 ? 0 : (values.hour ?? 0),
    minute: values.minute ?? 0,
  };
}

/** Convert one local wall-clock time to UTC, correcting across DST offsets. */
export function zonedTimeToUtc(
  year: number,
  month: number,
  day: number,
  hour: number,
  timezone: string,
  minute = 0
): Date {
  let candidate = Date.UTC(year, month - 1, day, hour, minute, 0, 0);
  const target = candidate;
  for (let attempt = 0; attempt < 3; attempt++) {
    const parts = localParts(new Date(candidate), timezone);
    const represented = Date.UTC(parts.year, parts.month - 1, parts.day, parts.hour, parts.minute, 0, 0);
    const delta = target - represented;
    if (delta === 0) break;
    candidate += delta;
  }
  return new Date(candidate);
}

export function localDayStartUtc(date: Date, timezone: string): Date {
  const parts = localParts(date, timezone);
  return zonedTimeToUtc(parts.year, parts.month, parts.day, 0, timezone);
}

export function sameLocalDay(a: Date, b: Date, timezone: string): boolean {
  const left = localParts(a, timezone);
  const right = localParts(b, timezone);
  return left.year === right.year && left.month === right.month && left.day === right.day;
}

export function isWithinPublishWindow(
  date: Date,
  timezone: string,
  startHour: number,
  endHour: number
): boolean {
  const hour = localParts(date, timezone).hour;
  return hour >= startHour && hour < endHour;
}

/**
 * Next useful publish check. Returns a retry slot inside the configured window,
 * or the next day's opening slot when the window has closed.
 */
export function nextPublishSlot(
  date: Date,
  timezone: string,
  startHour: number,
  endHour: number
): Date {
  const parts = localParts(date, timezone);
  if (parts.hour < startHour) {
    return zonedTimeToUtc(parts.year, parts.month, parts.day, startHour, timezone);
  }
  if (parts.hour < endHour) {
    return new Date(date.getTime() + 30 * 60_000);
  }
  const next = localParts(new Date(date.getTime() + 24 * 60 * 60_000), timezone);
  return zonedTimeToUtc(next.year, next.month, next.day, startHour, timezone);
}

export function nextResearchSlot(date: Date, intervalMinutes: number): Date {
  return new Date(date.getTime() + Math.max(360, intervalMinutes) * 60_000);
}
