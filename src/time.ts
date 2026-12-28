export const TIME_ZONE = "Europe/Bratislava";

const partsFormat = new Intl.DateTimeFormat("en-CA", {
  timeZone: TIME_ZONE,
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  hourCycle: "h23",
});

const weekdayFormat = new Intl.DateTimeFormat("sk-SK", { timeZone: TIME_ZONE, weekday: "long" });

function parts(date: Date) {
  const value = Object.fromEntries(partsFormat.formatToParts(date).map((p) => [p.type, p.value]));
  return {
    year: Number(value.year),
    month: Number(value.month),
    day: Number(value.day),
    hour: Number(value.hour),
    minute: Number(value.minute),
  };
}

function offsetMs(date: Date): number {
  const p = parts(date);
  const asUtc = Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute);
  return asUtc - Math.floor(date.getTime() / 60_000) * 60_000;
}

/**
 * Reads a time from the user. Accepts "HH:MM" (today), "YYYY-MM-DDTHH:MM"
 * (local time in Bratislava) and ISO 8601 with an offset. No value means now.
 */
export function parseTime(input: string | undefined, now = new Date()): Date {
  if (!input?.trim()) return now;
  const text = input.trim();
  if (/T.*(Z|[+-]\d{2}:?\d{2})$/.test(text)) {
    const date = new Date(text);
    if (!Number.isNaN(date.getTime())) return date;
  }
  const match = /^(?:(\d{4})-(\d{2})-(\d{2})[T ])?(\d{1,2}):(\d{2})(?::\d{2})?$/.exec(text);
  if (!match) throw new Error(`Nerozumiem času "${text}". Použi HH:MM alebo YYYY-MM-DDTHH:MM.`);
  const today = parts(now);
  const [, year, month, day, hour, minute] = match;
  if (Number(hour) > 23 || Number(minute) > 59) throw new Error(`Neplatný čas "${text}".`);
  const guess = Date.UTC(
    year ? Number(year) : today.year,
    (month ? Number(month) : today.month) - 1,
    day ? Number(day) : today.day,
    Number(hour),
    Number(minute),
  );
  return new Date(guess - offsetMs(new Date(guess - offsetMs(new Date(guess)))));
}

export function clock(date: Date): string {
  const p = parts(date);
  return `${p.hour}:${String(p.minute).padStart(2, "0")}`;
}

export function dayKey(date: Date): string {
  const p = parts(date);
  return `${p.year}-${p.month}-${p.day}`;
}

export function dayLabel(date: Date, now = new Date()): string {
  const p = parts(date);
  const word = `${weekdayFormat.format(date)} ${p.day}. ${p.month}.`;
  if (dayKey(date) === dayKey(now)) return `dnes, ${word}`;
  if (dayKey(date) === dayKey(new Date(now.getTime() + 86_400_000))) return `zajtra, ${word}`;
  return word;
}
