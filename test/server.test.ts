import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { describe, expect, it, vi } from "vitest";

import { TransitousClient } from "../src/client.js";
import { formatConnections } from "../src/format.js";
import { createMcpServer } from "../src/server.js";
import { chooseStop, feedName } from "../src/stops.js";
import { clock, parseTime } from "../src/time.js";

const USER_AGENT = "transitous-mcp-test/1.0.0 (mailto:test@example.com)";
const json = (body: unknown) => new Response(JSON.stringify(body), { status: 200 });

const leg = {
  mode: "REGIONAL_RAIL", displayName: "Os 3413", from: { name: "Skalité zast." }, to: { name: "Žilina" },
  startTime: "2026-12-28T07:40:00Z", scheduledStartTime: "2026-12-28T07:37:00Z",
  endTime: "2026-12-28T08:42:00Z", scheduledEndTime: "2026-12-28T08:42:00Z", realTime: true,
};

describe("time", () => {
  const now = new Date("2026-12-28T07:00:00Z");

  it("reads local Bratislava times in winter and summer", () => {
    expect(parseTime("08:30", now).toISOString()).toBe("2026-12-28T07:30:00.000Z");
    expect(parseTime("2027-07-01T08:30", now).toISOString()).toBe("2027-07-01T06:30:00.000Z");
    expect(clock(parseTime("2027-03-28T03:30", now))).toBe("3:30");
  });

  it("uses now without a value and rejects nonsense", () => {
    expect(parseTime(undefined, now)).toBe(now);
    expect(() => parseTime("zajtra ráno", now)).toThrow("Nerozumiem");
  });
});

describe("stops", () => {
  const matches = [
    { id: "cz", name: "Kyjov zastávka", country: "CZ", modes: ["REGIONAL_RAIL"] },
    { id: "bus", name: "Žilina, AS", country: "SK", modes: ["BUS"] },
    { id: "rail", name: "Žilina", country: "SK", modes: ["REGIONAL_RAIL"] },
    { id: "zast", name: "Skalité zast.", country: "SK", modes: ["REGIONAL_RAIL"] },
  ];

  it("understands the spoken form of a stop name", () => {
    expect(feedName("Skalité zastávka")).toBe("Skalité zast.");
    expect(chooseStop("skalite zastavka", matches)?.id).toBe("zast");
    expect(chooseStop("Žilina", matches)?.id).toBe("rail");
  });

  it("does not guess when no name fits", () => {
    expect(chooseStop("Poprad", matches)).toBeUndefined();
  });
});

describe("answer", () => {
  it("is short Slovak text with planned times and the delay", () => {
    const at = new Date("2026-12-28T07:00:00Z");
    expect(formatConnections("Skalité zast.", "Žilina", at, [{ legs: [leg] }], at)).toBe(
      "Skalité zast. → Žilina, dnes, pondelok 28. 12., od 8:00.\n" +
        "1. priamo. vlak Os 3413: Skalité zast. 8:37 (mešká 3 min), príchod Žilina 9:42.\n" +
        "Dáta: Transitous, transitous.org/sources.",
    );
  });
});

describe("walking", () => {
  it("says a long walk to the first stop", () => {
    const at = new Date("2026-12-28T07:00:00Z");
    const text = formatConnections("A", "B", at, [{ legs: [{ mode: "WALK", duration: 600 }, leg] }], at);
    expect(text).toContain("priamo. najprv 10 min pešo. vlak Os 3413");
  });
});

describe("MCP server", () => {
  async function connect(transitous: TransitousClient) {
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    const client = new Client({ name: "test-client", version: "1.0.0" });
    await createMcpServer(transitous).connect(serverTransport);
    await client.connect(clientTransport);
    return client;
  }

  it("offers one read-only tool that sends the User-Agent", async () => {
    const fetchImpl = vi.fn<typeof fetch>(async (url) =>
      String(url).includes("geocode")
        ? json([
            { type: "STOP", id: "a", name: "Skalité zast.", country: "SK" },
            { type: "STOP", id: "b", name: "Žilina", country: "SK" },
          ])
        : json({ itineraries: [{ startTime: leg.startTime, legs: [leg] }] }),
    );
    const client = await connect(new TransitousClient({ fetchImpl, userAgent: USER_AGENT }));

    const { tools } = await client.listTools();
    expect(tools.map((tool) => tool.name)).toEqual(["find_connections"]);
    expect(tools[0]!.annotations?.readOnlyHint).toBe(true);

    const result = await client.callTool({
      name: "find_connections",
      arguments: { from: "Skalité zastávka", to: "Žilina", time: "2026-12-28T08:00" },
    });
    expect(JSON.stringify(result.content)).toContain("vlak Os 3413");
    const planCall = fetchImpl.mock.calls.find(([url]) => String(url).includes("/plan"))!;
    expect(String(planCall[0])).toContain("fromPlace=a&toPlace=b&time=2026-12-28T07%3A00%3A00.000Z");
    expect(new Headers(planCall[1]?.headers).get("User-Agent")).toBe(USER_AGENT);
  });

  it("refuses to call the API without a contact", async () => {
    const fetchImpl = vi.fn<typeof fetch>();
    const client = await connect(new TransitousClient({ fetchImpl, userAgent: "my-app" }));
    const result = await client.callTool({ name: "find_connections", arguments: { from: "Čadca", to: "Žilina" } });
    expect(result.isError).toBe(true);
    expect(fetchImpl).not.toHaveBeenCalled();
  });
});
