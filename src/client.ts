import { RequestRateLimiter, TtlCache } from "./cache.js";
import { rides, type Itinerary } from "./format.js";
import { chooseStop, feedName, type StopMatch } from "./stops.js";

const DEFAULT_BASE_URL = "https://api.transitous.org";

export const MODES = { all: "TRANSIT", train: "RAIL", bus: "BUS,COACH" } as const;

/** A point near Žilina. The stop search prefers stops around it. */
const HOME_AREA = "49.22,18.75";

export interface ConnectionSearchInput {
  from: string;
  to: string;
  time: Date;
  arriveBy?: boolean;
  mode?: keyof typeof MODES;
  maxTransfers?: number;
  limit?: number;
}

export interface Connections {
  from: string;
  to: string;
  itineraries: Itinerary[];
}

export class TransitousApiError extends Error {
  constructor(public readonly status: number) {
    super(`Transitous API request failed with status ${status}`);
    this.name = "TransitousApiError";
  }
}

function validateUserAgent(userAgent: string | undefined): string {
  const value = userAgent?.trim();
  const hasVersion = Boolean(value && /\S+\/\d/.test(value));
  const hasContact = Boolean(value && /(https?:\/\/|mailto:|[^\s]+@[^\s]+)/i.test(value));
  if (!value || !hasVersion || !hasContact) {
    throw new Error(
      "TRANSITOUS_USER_AGENT must include an application name, version, and contact, for example: " +
        "transitous-mcp/0.3.0 (https://github.com/user/transitous-mcp)",
    );
  }
  return value;
}

export class TransitousClient {
  private readonly baseUrl: string;
  private readonly fetchImpl: typeof fetch;
  private readonly userAgent: string | undefined;
  private readonly stopCache = new TtlCache<StopMatch[]>(24 * 60 * 60_000);
  private readonly planCache = new TtlCache<Itinerary[]>(60_000);
  private readonly limiter: RequestRateLimiter;

  constructor(options: {
    baseUrl?: string;
    fetchImpl?: typeof fetch;
    userAgent?: string;
    requestsPerMinute?: number;
  } = {}) {
    this.baseUrl = (options.baseUrl ?? process.env.TRANSITOUS_BASE_URL ?? DEFAULT_BASE_URL).replace(/\/$/, "");
    this.fetchImpl = options.fetchImpl ?? fetch;
    this.userAgent = options.userAgent ?? process.env.TRANSITOUS_USER_AGENT;
    this.limiter = new RequestRateLimiter(
      options.requestsPerMinute ?? Number.parseInt(process.env.TRANSITOUS_REQUESTS_PER_MINUTE ?? "20", 10),
    );
  }

  async searchConnections(input: ConnectionSearchInput, signal?: AbortSignal): Promise<Connections> {
    const [from, to] = await Promise.all([
      this.resolveStop(input.from, signal),
      this.resolveStop(input.to, signal),
    ]);
    const limit = input.limit ?? 3;
    // Round to the minute, so that "now" can hit the cache.
    const time = new Date(Math.floor(input.time.getTime() / 60_000) * 60_000);
    const params = new URLSearchParams({
      fromPlace: from.id!,
      toPlace: to.id!,
      time: time.toISOString(),
      arriveBy: String(input.arriveBy ?? false),
      transitModes: MODES[input.mode ?? "all"],
      numItineraries: String(limit),
      timetableView: "true",
      detailedLegs: "false",
      detailedTransfers: "false",
      directModes: "",
      language: "sk",
    });
    if (input.maxTransfers !== undefined) params.set("maxTransfers", String(input.maxTransfers));

    const key = params.toString();
    let found = this.planCache.get(key);
    if (!found) {
      const plan = await this.request<{ itineraries?: Itinerary[] }>(`/api/v6/plan?${key}`, signal);
      found = plan.itineraries ?? [];
      this.planCache.set(key, found);
    }
    const sorted = found
      .filter((itinerary) => rides(itinerary).length > 0)
      .sort((a, b) => Date.parse(a.startTime ?? "") - Date.parse(b.startTime ?? ""));
    // For "arrive by", the best connections are the last ones before the time.
    const itineraries = input.arriveBy ? sorted.slice(-limit) : sorted.slice(0, limit);
    return { from: from.name!, to: to.name!, itineraries };
  }

  private async resolveStop(query: string, signal?: AbortSignal): Promise<StopMatch> {
    const params = new URLSearchParams({
      text: feedName(query),
      type: "STOP",
      language: "sk",
      numResults: "10",
      place: HOME_AREA,
    });
    const key = params.toString();
    let matches = this.stopCache.get(key);
    if (!matches) {
      matches = await this.request<StopMatch[]>(`/api/v1/geocode?${key}`, signal);
      this.stopCache.set(key, matches);
    }
    const chosen = chooseStop(query, matches);
    if (chosen) return chosen;
    const similar = matches.slice(0, 3).map((match) => match.name).join(", ");
    throw new Error(`Zastávku "${query}" som nenašiel.${similar ? ` Podobné: ${similar}.` : ""}`);
  }

  private async request<T>(path: string, signal?: AbortSignal): Promise<T> {
    const userAgent = validateUserAgent(this.userAgent);
    this.limiter.take();
    const timeout = AbortSignal.timeout(20_000);
    const response = await this.fetchImpl(`${this.baseUrl}${path}`, {
      headers: { Accept: "application/json", "User-Agent": userAgent },
      signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
    });
    if (!response.ok) throw new TransitousApiError(response.status);
    return (await response.json()) as T;
  }
}
