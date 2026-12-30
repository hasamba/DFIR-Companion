// #4386 — GET /cases/:id/sign-in-leads over a real app: the issue's scenario, a stored GeoIP result
// with no lookup, a read-only answer, and Undo.
import { describe, it, expect, vi, afterEach } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { AuthObservationStore } from "../../src/analysis/authObservationStore.js";
import { CloudRecordStore } from "../../src/analysis/cloudRecordStore.js";
import type { SignInLeadReport } from "../../src/analysis/signInLeads.js";

afterEach(() => vi.unstubAllGlobals());

async function harness(wired = true) {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-leads-route-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const authObservationStore = new AuthObservationStore(cases);
  const records = new CloudRecordStore(cases);
  const pipeline = buildRuntimePipeline({
    stateStore,
    store: cases,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const app = createApp(cases, {
    pipeline,
    stateStore,
    cloudRecordStore: records,
    ...(wired ? { authObservationStore } : {}),
  });
  const get = async () => {
    const res = await request(app).get("/cases/c1/sign-in-leads");
    return { status: res.status, body: res.body as SignInLeadReport };
  };
  const importM365 = (label: string, rows: unknown[]) =>
    pipeline.importM365("c1", JSON.stringify(rows), {
      label,
      idPrefix: label.replace(/\W/g, ""),
      importedAt: "2026-12-30T00:00:00Z",
    });
  return { app, cases, stateStore, records, authObservationStore, get, importM365 };
}

let n = 0;
const US = {
  location: {
    countryOrRegion: "US",
    city: "New York",
    geoCoordinates: { latitude: 40.71, longitude: -74.01 },
  },
  autonomousSystemNumber: 64496,
};
const DE = {
  location: { countryOrRegion: "DE", city: "Berlin", geoCoordinates: { latitude: 52.52, longitude: 13.4 } },
  autonomousSystemNumber: 64497,
};
const signIn = (user: string, day: number, ip: string, over: object = US, time = "09:00", code = 0) => ({
  id: `00000000-0000-4000-9000-${String(++n).padStart(12, "0")}`,
  createdDateTime: `2026-12-0${day}T${time}:00Z`,
  userPrincipalName: `${user}@acme.example`,
  appDisplayName: "Office 365 Exchange Online",
  ipAddress: ip,
  isInteractive: true,
  resourceTenantId: "00000000-0000-4000-8000-00000000000a",
  status: { errorCode: code },
  ...over,
});
const scenario = () => [
  ...[1, 2, 3, 4, 5, 6].map((d) => signIn("alice", d, "192.0.2.10")),
  signIn("alice", 6, "203.0.113.20", DE, "10:00"),
  signIn("bob", 1, "192.0.2.30"),
  signIn("bob", 5, "203.0.113.30", DE),
  ...[1, 2, 3, 4, 5, 6].map((d) => signIn("carol", d, "192.0.2.40")),
  signIn("carol", 6, "203.0.113.40", DE, "09:10", 50126),
];

describe("GET /cases/:id/sign-in-leads (#4386)", () => {
  it("lists alice alone, and adds no timeline row", async () => {
    const h = await harness();
    await h.importM365("u1.json", scenario());
    const before = (await h.stateStore.load("c1")).forensicTimeline.length;
    const { status, body } = await h.get();
    expect(status).toBe(200);
    expect(new Set(body.leads.map((l) => l.account))).toEqual(new Set(["alice@acme.example"]));
    expect(body.leads.map((l) => l.kind).sort()).toEqual(["new-country", "travel"]);
    expect(body.people).toBe(3);
    expect(body.peopleWithShortHistory).toBe(1);
    expect((await h.stateStore.load("c1")).forensicTimeline).toHaveLength(before);
  });

  it("follows a later import and an Undo", async () => {
    const h = await harness();
    await h.importM365("u1.json", scenario().slice(0, 6));
    expect((await h.get()).body.leads).toEqual([]);
    await h.importM365("u2.json", [signIn("alice", 6, "203.0.113.20", DE, "10:00")]);
    expect((await h.get()).body.leads).toHaveLength(2);
    await h.records.setBatchesActive("c1", await h.records.claimBatches("c1", "u2.json"), false);
    expect((await h.get()).body.leads).toEqual([]);
  });

  it("places an address from a stored GeoIP result and calls nothing", async () => {
    const h = await harness();
    const bare = { location: undefined, autonomousSystemNumber: undefined };
    await h.importM365("u1.json", [
      ...[1, 2, 3, 4, 5, 6].map((d) => signIn("alice", d, "192.0.2.10", bare)),
      signIn("alice", 6, "203.0.113.20", bare, "10:00"),
    ]);
    const geo = (country: string, lat: number, lon: number) => [
      { source: "GeoIP", verdict: "unknown" as const, country, lat, lon, fetchedAt: "2026-12-07T00:00:00Z" },
    ];
    const state = await h.stateStore.load("c1");
    await h.stateStore.save({
      ...state,
      iocs: state.iocs
        .filter((i) => i.value !== "192.0.2.10" && i.value !== "203.0.113.20")
        .concat(
          { id: "g1", type: "ip", value: "192.0.2.10", firstSeen: "", enrichments: geo("US", 40.71, -74.01) },
          { id: "g2", type: "ip", value: "203.0.113.20", firstSeen: "", enrichments: geo("DE", 52.52, 13.4) },
        ),
    });
    vi.stubGlobal(
      "fetch",
      vi.fn(() => Promise.reject(new Error("no lookup is allowed"))),
    );
    const { body } = await h.get();
    expect(body.leads.map((l) => l.kind).sort()).toEqual(["new-country", "travel"]);
    expect(body.leads[0].current.placeFrom).toBe("geoip");
    expect(fetch).not.toHaveBeenCalled();
  });

  it("answers on a closed case, and 501 without the store", async () => {
    const h = await harness();
    await h.importM365("u1.json", scenario());
    expect((await request(h.app).patch("/cases/c1/status").send({ status: "closed" })).status).toBe(200);
    expect((await h.get()).body.leads).toHaveLength(2);
    expect((await (await harness(false)).get()).status).toBe(501);
  });
});

describe("a case that changes while it is read (#4386)", () => {
  async function changing(times: number) {
    const h = await harness();
    await h.importM365("u1.json", scenario());
    const page = h.authObservationStore.personSignInPage.bind(h.authObservationStore);
    let left = times;
    vi.spyOn(h.authObservationStore, "personSignInPage").mockImplementation(async (id, after) => {
      const read = await page(id, after);
      if (left-- > 0) await h.stateStore.save(await h.stateStore.load("c1"));
      return read;
    });
    return h;
  }

  it("drops a reading at the first page a write crossed", async () => {
    const h = await harness();
    await h.importM365("u1.json", scenario());
    let pages = 0;
    vi.spyOn(h.authObservationStore, "personSignInPage").mockImplementation(async () => {
      pages++;
      await h.stateStore.save(await h.stateStore.load("c1"));
      return { signIns: [], next: pages % 5 ? { ms: 0, rowId: pages } : null };
    });
    expect((await h.get()).status).toBe(503);
    expect(pages).toBe(3); // one page an attempt, not five
  });

  it("reads again after one change", async () => {
    const { status, body } = await (await changing(1)).get();
    expect(status).toBe(200);
    expect(body.signIns).toBeGreaterThan(0);
  });

  it("answers 'try again', and keeps nothing, while the case keeps changing", async () => {
    const h = await changing(3);
    const first = await h.get();
    expect(first.status).toBe(503);
    expect(first.body).toMatchObject({ changing: true });
    expect((await h.get()).status).toBe(200);
  });
});

// The panel's "already added" check: the event it posts is found again by its whole description.
describe("Add to timeline (#4386)", () => {
  it("is found by the state search, at the same time and with the same text", async () => {
    const h = await harness();
    const event = {
      timestamp: "2026-12-06T10:00:00.000Z",
      description:
        "Unusual sign-in (lead, not a finding): alice@acme.example. Two sign-ins about 6,400 km apart " +
        "in 60 minutes (about 6,400 km/h). This sign-in from 203.0.113.20. Earlier history: 6 successful " +
        "sign-ins over 5 days.",
      severity: "Low",
      asset: "alice@acme.example",
    };
    expect((await request(h.app).post("/cases/c1/events").send(event)).status).toBe(201);
    const res = await request(h.app).get(
      `/cases/c1/state?timelineLimit=100&q=${encodeURIComponent(event.description)}`,
    );
    const found = (res.body as { forensicTimeline: { timestamp: string; description: string }[] })
      .forensicTimeline;
    expect(found.map((e) => [Date.parse(e.timestamp), e.description])).toEqual([
      [Date.parse(event.timestamp), event.description],
    ]);
  });
});
