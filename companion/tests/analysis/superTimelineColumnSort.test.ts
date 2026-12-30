import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { beforeAll, describe, expect, it } from "vitest";
import { createCanonicalEvent } from "../../src/analysis/canonicalEvent.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { readColumn } from "../../src/analysis/timelineColumns.js";
import { CaseStore } from "../../src/storage/caseStore.js";

const at = (s: number): string => `2026-01-05T10:00:0${s}Z`;
const ev = (id: string, s: number, p: Partial<ForensicEvent> = {}): ForensicEvent => ({
  id,
  timestamp: at(s),
  description: `row ${id} ACME`,
  severity: "Info",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  ...p,
});
const withUser = createCanonicalEvent({
  event: { category: "authentication", type: "signin", outcome: "success" },
  actor: { kind: "account", name: "carol@acme.example" },
  account: { name: "carol@acme.example" },
  time: { observed: at(4), normalized: at(4) },
  evidence: { rawRecords: [{ source: "m365-signin", locator: "record:0" }] },
  producer: { importer: "m365", parserVersion: "1", mappingVersion: "m365-signin-v2" },
});

const ROWS = [
  ev("a", 1, { port: 443, dstIp: "192.0.2.10", severity: "High", viewFields: { action: "deny" } }),
  ev("b", 2, { port: 80, dstIp: "192.0.2.9", severity: "Low", viewFields: { action: "accept" } }),
  ev("c", 3, { port: 3389, dstIp: "192.0.2.100", severity: "Critical" }),
  ev("d", 4, { canonical: withUser }),
  ev("e", 5, { port: 80, viewFields: { user: "Alice@acme.example" } }),
  // A user guessed from the text by the legacy upgrade: stored with its envelope, never shown.
  ev("f", 6, {
    description: "An account was successfully logged on (EventID 4624) - ACME\\bob, LogonType=3",
  }),
];

describe("super-timeline column sort (#4389)", () => {
  let store: SuperTimelineStore;
  beforeAll(async () => {
    const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-cols-")));
    await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    store = new SuperTimelineStore(cases, 1000);
    await store.append("c1", ROWS);
  });

  const ids = async (column: string, dir: "asc" | "desc", extra = {}): Promise<string> =>
    (await store.query("c1", { sort: { column, dir }, ...extra })).events.map((e) => e.id).join("");

  it("sorts numbers as numbers, blanks last both ways, ties in time order", async () => {
    expect(await ids("destination.port", "asc")).toBe("beacdf");
    expect(await ids("destination.port", "desc")).toBe("cabedf");
  });

  it("sorts addresses in numeric order and severity by rank", async () => {
    expect(await ids("destination.ip", "asc")).toBe("bacdef");
    expect(await ids("severity", "desc")).toBe("cabdef");
    expect(await ids("time", "desc")).toBe("fedcba");
  });

  it("sorts envelope and display values as lower-case text, and skips guessed ones", async () => {
    expect(await ids("user", "asc")).toBe("edabcf");
    expect(await ids("action", "asc")).toBe("bacdef");
  });

  it("pages across the whole set, with filters and with a text search", async () => {
    expect(await ids("destination.port", "asc", { offset: 2, limit: 2 })).toBe("ac");
    expect(await ids("destination.port", "asc", { to: at(3) })).toBe("bac");
    expect(await ids("destination.port", "asc", { search: "acme" })).toBe("beacdf");
    expect(await ids("destination.port", "desc", { search: "row", offset: 1, limit: 2 })).toBe("ab");
  });

  it("refuses above the cap and answers in time order", async () => {
    for (const extra of [{}, { search: "acme" }]) {
      const r = await store.query("c1", {
        sort: { column: "destination.port", dir: "asc" },
        sortCap: 3,
        ...extra,
      });
      expect(r.sortRefused).toBe(true);
      expect(r.events.map((e) => e.id).join("")).toBe("abcdef");
      expect(r.total).toBe(6);
    }
  });

  it("reads an unknown column as time order, never as SQL", async () => {
    expect(await ids("payload); DROP TABLE entities;--", "asc")).toBe("abcdef");
    expect(await ids("destination.port", "asc")).toBe("beacdf");
  });

  it("has a SQL key for every column that agrees with the reader on blankness", async () => {
    const { TIMELINE_COLUMNS } = await import("../../src/analysis/timelineColumns.js");
    const stored = await store.getMany("c1", ["a", "b", "c", "d", "e", "f"]);
    for (const { id } of TIMELINE_COLUMNS) {
      const sorted = (await store.query("c1", { sort: { column: id, dir: "asc" } })).events;
      const blank = sorted.map(
        (e) =>
          !readColumn(
            stored.find((s) => s.id === e.id)!,
            id,
          ),
      );
      expect({ id, blank }).toEqual({ id, blank: [...blank].sort((a, b) => Number(a) - Number(b)) });
    }
  });
});
