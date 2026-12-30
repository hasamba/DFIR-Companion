// #4386 — the rules of the unusual-sign-in leads.
import { describe, it, expect } from "vitest";
import { publicNetwork, SignInLeadBuilder, type LeadLookups } from "../../src/analysis/signInLeads.js";
import type { PersonSignIn } from "../../src/analysis/personSignInRow.js";

const US = { country: "US", city: "New York", lat: 40.71, lon: -74.01, asn: "AS64496" };
const DE = { country: "DE", city: "Berlin", lat: 52.52, lon: 13.4, asn: "AS64497" };
const at = (day: number, time = "09:00") => `2026-12-${String(day).padStart(2, "0")}T${time}:00.000Z`;

const signIn = (timestamp: string, over: Partial<PersonSignIn> = {}): PersonSignIn => ({
  timestamp,
  provider: "entra",
  account: "alice@acme.example",
  ip: "192.0.2.10",
  ...US,
  ...over,
});
const berlin = (timestamp: string, over: Partial<PersonSignIn> = {}) =>
  signIn(timestamp, { ip: "203.0.113.20", ...DE, ...over });
const home = (n = 6, over: Partial<PersonSignIn> = {}) =>
  Array.from({ length: n }, (_, i) => signIn(at(i + 1), over));

const NONE: LeadLookups = { geoOf: () => undefined, namedAt: () => [] };
function run(rows: PersonSignIn[], lookups: LeadLookups = NONE) {
  const builder = new SignInLeadBuilder(lookups);
  builder.add([...rows].sort((a, b) => a.timestamp.localeCompare(b.timestamp)));
  return builder.finish();
}
const kinds = (rows: PersonSignIn[], lookups?: LeadLookups) => run(rows, lookups).leads.map((l) => l.kind);

describe("unusual sign-in leads (#4386)", () => {
  it("lists a new country with a new network, and the travel to it, with the history", () => {
    const report = run([...home(), berlin(at(6, "10:00"))]);
    expect(report.leads.map((l) => [l.kind, l.reasons])).toEqual(
      expect.arrayContaining([
        [
          "new-country",
          [
            "First sign-in from Germany for this person.",
            "First sign-in from a new network (AS64497) for this person.",
          ],
        ],
        ["travel", ["Two sign-ins about 6,400 km apart in 60 minutes (about 6,400 km/h)."]],
      ]),
    );
    expect(report.leads[0].history).toEqual({ signIns: 6, days: 5 });
    expect(report.leads.every((l) => l.previous?.ip === "192.0.2.10")).toBe(true);
    expect([report.people, report.peopleWithShortHistory]).toEqual([1, 0]);
  });

  it("claims nothing new with little history", () => {
    const report = run([signIn(at(1)), berlin(at(5))]);
    expect(report.leads).toEqual([]);
    expect(report.peopleWithShortHistory).toBe(1);
    // Five sign-ins inside one day are not enough either.
    const sameDay = ["01:00", "02:00", "03:00", "04:00", "05:00"].map((t) => signIn(at(1, t)));
    expect(kinds([...sameDay, berlin(at(1, "23:00"), { lat: undefined })])).toEqual([]);
  });

  it("stays quiet for a new /24 of a network number already seen", () => {
    expect(kinds([...home(), signIn(at(9), { ip: "198.51.100.4" })])).toEqual([]);
  });

  it("lists a new address block with no network number, and says how it compared", () => {
    const rows = home(6, { asn: undefined });
    const [lead] = run([...rows, signIn(at(9), { ip: "198.51.100.4", asn: undefined })]).leads;
    expect(lead.kind).toBe("new-network");
    expect(lead.reasons[0]).toContain("198.51.100.0/24, compared by address block");
  });

  it("does not call a country new on a history that states no country", () => {
    const bare = Array.from({ length: 50 }, (_, i) =>
      signIn(at(1 + (i % 8), `1${i % 10}:00`), {
        provider: "m365-ual",
        country: undefined,
        city: undefined,
        lat: undefined,
        lon: undefined,
        asn: undefined,
      }),
    );
    expect(kinds([...bare, signIn(at(20))])).toEqual([]);
  });

  it("needs both the distance and the speed for travel", () => {
    const paris = { lat: 48.86, lon: 2.35, city: "Paris", country: "FR" };
    const london = { lat: 51.51, lon: -0.13, city: "London", country: "GB" };
    // 344 km in 5 minutes: fast, too near.
    expect(kinds([signIn(at(1), london), berlin(at(1, "09:05"), paris)])).toEqual([]);
    // 6,400 km in 8 hours: far, slow enough.
    expect(kinds([signIn(at(1)), berlin(at(1, "17:00"))])).toEqual([]);
    expect(kinds([signIn(at(1)), berlin(at(1, "15:00"))])).toEqual(["travel"]);
  });

  it("never pairs one address or one network, and needs coordinates", () => {
    expect(kinds([signIn(at(1)), berlin(at(1, "09:05"), { ip: "192.0.2.10" })])).toEqual([]);
    expect(kinds([signIn(at(1)), berlin(at(1, "09:05"), { ip: "192.0.2.99" })])).toEqual([]);
    expect(kinds([signIn(at(1)), berlin(at(1, "09:05"), { lat: undefined, lon: undefined })])).toEqual([]);
  });

  it("counts a background sign-in for a new place but never for travel", () => {
    const report = run([...home(), berlin(at(6, "10:00"), { interactive: false })]);
    expect(report.leads.map((l) => l.kind)).toEqual(["new-country"]);
    expect(report.leads[0].current.interactive).toBe(false);
  });

  it("folds repeats of one pair of places", () => {
    const report = run([
      signIn(at(1, "09:00")),
      berlin(at(1, "09:30")),
      signIn(at(1, "10:00")),
      berlin(at(1, "10:30")),
    ]);
    expect(report.leads.map((l) => [l.kind, l.repeats])).toEqual([["travel", 3]]);
  });

  it("hides a trusted location, but travel only when both ends are trusted", () => {
    const named = (ips: string[]): LeadLookups => ({
      geoOf: () => undefined,
      namedAt: (ip) => (ips.includes(ip) ? [{ key: "k", name: "branch egress", trusted: true }] : []),
    });
    const rows = [...home(), berlin(at(6, "10:00"))];
    const trustedNew = run(rows, named(["203.0.113.20"]));
    expect(trustedNew.leads.map((l) => l.kind)).toEqual(["travel"]);
    expect(trustedNew.leads[0].current.namedLocation).toBe("branch egress");
    expect(trustedNew.hiddenTrusted).toBe(1);
    const both = run(rows, named(["203.0.113.20", "192.0.2.10"]));
    expect(both.leads).toEqual([]);
    expect(both.hiddenTrusted).toBe(2);
  });

  it("uses a stored GeoIP result only where the log states nothing, and says so", () => {
    const bare = { country: undefined, city: undefined, lat: undefined, lon: undefined, asn: undefined };
    const geo: LeadLookups = {
      namedAt: () => [],
      geoOf: (ip) =>
        ip.startsWith("192.")
          ? { country: "US", lat: 40.71, lon: -74.01 }
          : { country: "Germany", lat: 52.52, lon: 13.4 },
    };
    const report = run([...home(6, bare), signIn(at(6, "10:00"), { ip: "203.0.113.20", ...bare })], geo);
    expect(report.leads.map((l) => l.kind).sort()).toEqual(["new-country", "travel"]);
    expect(report.leads[0].current.placeFrom).toBe("geoip");
    // A GeoIP answer in another country does not lend its coordinates.
    const clash = run(
      [signIn(at(1)), signIn(at(1, "09:05"), { ip: "203.0.113.20", ...bare, country: "US" })],
      geo,
    );
    expect(clash.leads).toEqual([]);
  });

  it("counts an Entra sign-in and its Unified Audit Log copy once", () => {
    const copy = signIn(at(1), { provider: "m365-ual", timestamp: "2026-12-01T09:00:02.000Z" });
    expect(run([signIn(at(1)), copy]).leads).toEqual([]);
    const rows = [...home(3), ...home(3).map((r) => ({ ...r, provider: "m365-ual" as const }))];
    const report = run([...rows, berlin(at(9))]);
    expect(report.leads).toEqual([]);
    expect(report.peopleWithShortHistory).toBe(1);
  });

  it("gives the same answer whatever order equal times arrive in", () => {
    const rows = [...home(), berlin(at(6)), signIn(at(6), { ip: "192.0.2.11" })];
    const builder = (list: PersonSignIn[]) => {
      const b = new SignInLeadBuilder(NONE);
      for (const row of list) b.add([row]);
      return b.finish();
    };
    const swapped = [...rows.slice(0, 6), rows[7], rows[6]];
    expect(builder(swapped)).toEqual(builder(rows));
  });

  it("keeps the newest 500 leads and counts the rest", () => {
    const rows = Array.from({ length: 1300 }, (_, i) => i).flatMap((i) =>
      home(6, { account: `user${i}@acme.example` }).concat(
        berlin(at(9), { account: `user${i}@acme.example` }),
      ),
    );
    const report = run(rows);
    expect([report.leads.length, report.omitted]).toEqual([500, 1300 - 500]);
  });

  it("treats internal addresses as no network", () => {
    expect(["10.1.2.3", "::1", "fd00::1", "fe80::1", "-"].map(publicNetwork)).toEqual(["", "", "", "", ""]);
    expect(publicNetwork("2001:db8:1:2:3::4")).toBe("2001:db8:1:2::/64");
  });
});

describe("review of the unusual sign-in leads (#4386)", () => {
  it("handles 20,000 same-provider rows inside the copy window in linear time", () => {
    const rows = Array.from({ length: 20_000 }, (_, i) =>
      signIn(new Date(Date.parse(at(9)) + Math.floor(i / 5)).toISOString()),
    );
    const builder = new SignInLeadBuilder(NONE);
    const started = performance.now();
    builder.add(rows);
    expect(builder.finish().signIns).toBe(20_000);
    const took = performance.now() - started;
    console.log(`copy window, 20,000 rows: ${Math.round(took)} ms`);
    expect(took).toBeLessThan(5_000);
  });

  // Pinned on purpose: Microsoft 365 audit rows never carry coordinates.
  it("pairs two located sign-ins across one without coordinates", () => {
    const between = signIn(at(6, "09:30"), { provider: "m365-ual", lat: undefined, lon: undefined });
    expect(kinds([...home(), between, berlin(at(6, "10:00"))])).toContain("travel");
  });

  it("says how many people each check could run for", () => {
    const bare = { country: undefined, lat: undefined, lon: undefined };
    const report = run(home(7, bare));
    expect(report.coverage).toEqual({ country: 0, network: 1, travel: 0 });
    expect([report.withoutCountry, report.withoutCoordinates]).toEqual([7, 7]);
    expect(run(home(7)).coverage).toEqual({ country: 1, network: 1, travel: 1 });
  });
});
