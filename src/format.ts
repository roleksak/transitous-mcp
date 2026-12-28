import { ATTRIBUTION } from "./policy.js";
import { clock, dayKey, dayLabel } from "./time.js";

export interface Place {
  name?: string;
}

export interface Leg {
  mode?: string;
  from?: Place;
  to?: Place;
  startTime?: string;
  endTime?: string;
  scheduledStartTime?: string;
  scheduledEndTime?: string;
  realTime?: boolean;
  cancelled?: boolean;
  displayName?: string;
  routeShortName?: string;
  /** Seconds. */
  duration?: number;
}

export interface Itinerary {
  startTime?: string;
  legs?: Leg[];
}

function vehicle(mode = ""): string {
  if (mode.includes("RAIL") || mode === "LONG_DISTANCE" || mode === "SUBURBAN") return "vlak";
  if (mode === "BUS" || mode === "COACH") return "autobus";
  if (mode === "TRAM") return "električka";
  if (mode === "SUBWAY") return "metro";
  if (mode === "FERRY") return "loď";
  return "spoj";
}

function transfers(count: number): string {
  if (count === 0) return "priamo";
  if (count === 1) return "1 prestup";
  return count < 5 ? `${count} prestupy` : `${count} prestupov`;
}

export function rides(itinerary: Itinerary): Leg[] {
  return (itinerary.legs ?? []).filter((leg) => leg.mode !== "WALK");
}

/** A walk of 3 minutes or more before the first ride must be said aloud. */
function walkFirst(itinerary: Itinerary): string {
  const first = itinerary.legs?.[0];
  const minutes = first?.mode === "WALK" ? Math.round((first.duration ?? 0) / 60) : 0;
  return minutes >= 3 ? `najprv ${minutes} min pešo. ` : "";
}

function stopTime(leg: Leg, end: "start" | "end"): string {
  const actual = (end === "start" ? leg.startTime : leg.endTime) ?? "";
  const planned = (end === "start" ? leg.scheduledStartTime : leg.scheduledEndTime) ?? actual;
  const name = (end === "start" ? leg.from?.name : leg.to?.name) ?? "neznáma zastávka";
  const delay = leg.realTime ? Math.round((Date.parse(actual) - Date.parse(planned)) / 60_000) : 0;
  return `${name} ${clock(new Date(planned))}${delay >= 1 ? ` (mešká ${delay} min)` : ""}`;
}

function ride(leg: Leg): string {
  const line = [vehicle(leg.mode), leg.displayName ?? leg.routeShortName].filter(Boolean).join(" ");
  const cancelled = leg.cancelled ? " POZOR, ZRUŠENÝ." : "";
  return `${line}: ${stopTime(leg, "start")}, príchod ${stopTime(leg, "end")}.${cancelled}`;
}

/** A short Slovak text that Claude can read aloud. */
export function formatConnections(
  from: string,
  to: string,
  requested: Date,
  itineraries: Itinerary[],
  now = new Date(),
): string {
  const header = `${from} → ${to}, ${dayLabel(requested, now)}, od ${clock(requested)}.`;
  if (itineraries.length === 0) return `${header}\nNenašiel som žiadne spojenie.\n${ATTRIBUTION}`;
  const lines = itineraries.map((itinerary, index) => {
    const legs = rides(itinerary);
    const start = new Date(legs[0]!.scheduledStartTime ?? legs[0]!.startTime ?? requested);
    const day = dayKey(start) === dayKey(requested) ? "" : `${dayLabel(start, now)}, `;
    return `${index + 1}. ${day}${transfers(legs.length - 1)}. ${walkFirst(itinerary)}${legs.map(ride).join(" Potom ")}`;
  });
  return [header, ...lines, ATTRIBUTION].join("\n");
}
