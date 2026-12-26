import { describe, it, expect } from "vitest";
import {
  inImportRecordPlaces,
  placeDelta,
  placeEvent,
  placeLocated,
  placeLocator,
} from "../../src/analysis/importRecordPlaces.js";
import { canonicalConformanceIssues, createCanonicalEvent } from "../../src/analysis/canonicalEvent.js";

// #4191: a group of records taken out of a CrowdStrike export is imported on its own, so its importer
// numbers the records from the start of the group. The pointers are moved to the uploaded file.

const HASH = `sha256:${"a".repeat(64)}`;
const GROUP_HASH = `sha256:${"b".repeat(64)}`;
// Record 0 of the group is record 1 of the upload, and so on.
const SCOPE = { places: [1, 4, 41, 43], uploadHash: HASH };
const inScope = <T>(fn: () => T, scope: Parameters<typeof inImportRecordPlaces>[0] = SCOPE): Promise<T> =>
  inImportRecordPlaces(scope, async () => fn());

const envelope = (locators: string[], locatorMap?: Record<string, string>, hash?: string) =>
  createCanonicalEvent({
    event: { category: "authentication", type: "sign-in", outcome: "success" },
    actor: { kind: "account", name: "alice@example.com" },
    account: { name: "alice@example.com" },
    time: { observed: "2026-03-01T10:00:00Z", normalized: "2026-03-01T10:00:00.000Z" },
    evidence: {
      rawRecords: locators.map((locator) => ({ source: "synthetic", locator })),
      ...(hash ? { sourceArtifactHash: hash } : {}),
    },
    producer: { importer: "synthetic", parserVersion: "1", mappingVersion: "synthetic-v1" },
    ...(locatorMap ? { locatorMap } : {}),
  });

describe("placeLocator", () => {
  it("moves a record or row pointer to its place in the upload and keeps the tail", async () => {
    expect(await inScope(() => placeLocator("record:0"))).toBe("record:1");
    expect(await inScope(() => placeLocator("row:2"))).toBe("row:41");
    expect(await inScope(() => placeLocator("record:1/event:0"))).toBe("record:4/event:0");
  });

  it("counts from one where the pointer does: lines always, records when the importer says so", async () => {
    expect(await inScope(() => placeLocator("line:1"))).toBe("line:2");
    const fromOne = { ...SCOPE, firstRecord: 1 };
    expect(await inScope(() => placeLocator("record:1"), fromOne)).toBe("record:2");
    expect(await inScope(() => placeLocator("record:4"), fromOne)).toBe("record:44");
    expect(await inScope(() => placeLocator("record:0"), fromOne)).toBe("omitted");
  });

  it("gives no pointer for a number outside the group", async () => {
    expect(await inScope(() => placeLocator("record:4"))).toBe("omitted");
  });

  it("leaves every other form alone", async () => {
    for (const other of ["omitted", "event:e1", "si-39:record:1", "record:1-dup", "record:abc", "row 1"])
      expect(await inScope(() => placeLocator(other))).toBe(other);
  });

  it("changes nothing outside the scope", () => {
    expect(placeLocator("record:0")).toBe("record:0");
    const event = { description: "x (record:0)", canonical: envelope(["record:0"]) };
    expect(placeEvent(event)).toBe(event);
  });
});

describe("placeEvent", () => {
  it("moves the row's pointers, the field pointers and the file hash, and still conforms", async () => {
    const event = {
      description: "sign-in",
      canonical: envelope(["record:0", "record:2"], { account: "record:2" }, GROUP_HASH),
    };
    const before = structuredClone(event);
    const placed = await inScope(() => placeEvent(event));
    expect(placed.canonical.evidence.rawRecords.map((r) => r.locator)).toEqual(["record:1", "record:41"]);
    expect(placed.canonical.evidence.sourceArtifactHash).toBe(HASH);
    expect(canonicalConformanceIssues(placed.canonical)).toEqual([]);
    expect(JSON.stringify(placed.canonical)).not.toMatch(/record:(0|2)"/);
    expect(event).toEqual(before);
  });

  it("places the values of a locatorMap", async () => {
    const canonical = { nested: [{ locatorMap: { "web.bodies.0": "record:1" }, useLocator: "record:3" }] };
    const placed = await inScope(() => placeEvent({ description: "", canonical }));
    expect(placed.canonical.nested[0]).toEqual({
      locatorMap: { "web.bodies.0": "record:4" },
      useLocator: "record:43",
    });
  });

  it("adds no file hash to a row that had none", async () => {
    const placed = await inScope(() => placeEvent({ description: "", canonical: envelope(["record:0"]) }));
    expect(placed.canonical.evidence).not.toHaveProperty("sourceArtifactHash");
  });

  it("moves in the text only the pointers the row cites, each once", async () => {
    // Places that are also group numbers: a second pass would move record:1 again.
    const scope = { places: [1, 2, 3, 40], uploadHash: HASH };
    const canonical = envelope(["record:0", "record:1", "record:2"]);
    const text =
      "granted (record:0), used (record:1, record:2); cmd get record:3 record:21 x-record:1 record:2#ab";
    const placed = await inScope(() => placeEvent({ description: text, canonical }), scope);
    expect(placed.description).toBe(
      "granted (record:1), used (record:2, record:3); cmd get record:3 record:21 x-record:1 record:2#ab",
    );
  });

  it("returns a row with no envelope as it is", async () => {
    const event = { description: "cmd record:0" };
    expect(await inScope(() => placeEvent(event))).toBe(event);
  });
});

describe("placeDelta and placeLocated", () => {
  it("places every event of a delta and a stored record's pointer", async () => {
    const delta = {
      summary: "",
      forensicEvents: [{ description: "", canonical: envelope(["record:3"]) }],
    };
    const placed = await inScope(() => placeDelta(delta));
    expect(placed.forensicEvents[0].canonical.evidence.rawRecords[0].locator).toBe("record:43");
    expect(await inScope(() => placeLocated({ ref: "okta|u1", locator: "record:0" }))).toEqual({
      ref: "okta|u1",
      locator: "record:1",
    });
    const bare: { ref: string; locator?: string } = { ref: "okta|u1" };
    expect(await inScope(() => placeLocated(bare))).toBe(bare);
  });
});
