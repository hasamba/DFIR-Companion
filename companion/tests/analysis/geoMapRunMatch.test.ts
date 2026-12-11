import { describe, it, expect } from "vitest";
import { buildGeoMap } from "../../src/analysis/geoMap.js";
import { emptyState, type ForensicEvent, type IOC } from "../../src/analysis/stateTypes.js";

// #3548: dotted IOC values are matched against the description's whole digit/dot runs instead of one
// regex per IOC per event. The matches must be exactly the old boundary regex's. Synthetic values only.

const ip = (id: string, value: string): IOC => ({
  id,
  type: "ip",
  value,
  firstSeen: "2026-01-01T00:00:00Z",
  enrichments: [{ source: "GeoIP", verdict: "unknown", fetchedAt: "2026-01-01T00:00:00Z", lat: 1, lon: 2 }],
});

const ev = (id: string, description: string): ForensicEvent => ({
  id,
  timestamp: `2026-01-01T00:00:0${id.length}Z`,
  description,
  severity: "Low",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
});

const counts = (iocs: IOC[], descriptions: string[]): Record<string, number> => {
  const state = {
    ...emptyState("c"),
    iocs,
    forensicTimeline: descriptions.map((d, i) => ev(`e${i}`, d)),
  };
  return Object.fromEntries(buildGeoMap(state).markers.map((m) => [m.iocId, m.eventCount]));
};

describe("geo map description matching (#3548)", () => {
  it("matches a whole address, never one inside a longer run", () => {
    const got = counts(
      [ip("a", "192.0.2.1"), ip("b", "192.0.2.10")],
      [
        "to 192.0.2.1 ok",
        "to 192.0.2.10",
        "x192.0.2.1y",
        "(192.0.2.1)",
        "192.0.2.1",
        "192.0.2.1.",
        "8192.0.2.1",
        "192.0.2.12",
      ],
    );
    // "x192.0.2.1y", "(192.0.2.1)" and the bare value match; a trailing dot or a longer number does not.
    expect(got).toEqual({ a: 4, b: 1 });
  });

  it("counts an event once per IOC however often the address appears", () => {
    expect(counts([ip("a", "198.51.100.7")], ["198.51.100.7 -> 198.51.100.7"])).toEqual({ a: 1 });
  });

  it("matches every IOC that carries the same address, trimmed and case-folded", () => {
    expect(counts([ip("a", " 198.51.100.7 "), ip("b", "198.51.100.7")], ["seen 198.51.100.7"])).toEqual({
      a: 1,
      b: 1,
    });
  });

  it("still matches values that are not dotted digits by their own regex", () => {
    expect(counts([ip("a", "2001:DB8::1")], ["peer 2001:db8::1 port 443", "peer 2001:db8::10"])).toEqual({
      a: 1,
    });
  });
});
