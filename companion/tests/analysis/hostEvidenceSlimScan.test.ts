// The host-scope evidence scan reads only the fields it counts. On a 100,000-row super-timeline the
// whole-row read took ~9 s on the first open after a start or an import, and everything that needs
// the host list waited for it. The proof is equivalence with the whole-row scan, row shape by row
// shape: current rows take the slim read, any other row still arrives whole.
import { describe, it, expect, beforeAll } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import {
  collectRawHostEvidence,
  emptyRawHostEvidence,
  type RawHostEvidence,
} from "../../src/analysis/hostScopeAggregate.js";
import { CANONICAL_EVENT_SCHEMA_VERSION } from "../../src/analysis/canonicalEvent.js";
import { loadDatabaseSync } from "../../src/analysis/sqliteRuntime.js";
import { HOST_EVIDENCE_PAGE_ROWS } from "../../src/analysis/superTimelineHostScan.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

const canonical = (extra: Record<string, unknown>, schemaVersion: string = CANONICAL_EVENT_SCHEMA_VERSION) =>
  ({ schemaVersion, ...extra }) as never;

function row(n: number, extra: Partial<ForensicEvent> = {}): ForensicEvent {
  return {
    id: ` E${n} `,
    timestamp: `2026-06-01T00:${String(n % 60).padStart(2, "0")}:00Z`,
    description: `event ${n}`,
    severity: "Info",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...extra,
  };
}

const ROWS: ForensicEvent[] = [
  row(1, { asset: "ACME-WS01", sources: ["Hayabusa", "THOR"], severity: "High", canonical: canonical({}) }),
  row(2, { asset: "ACME-WS01", relatedFindingIds: ["f1", "f2"], severity: "Critical" }),
  row(3, { asset: "ACME-WS02", canonical: canonical({ target: { kind: "host", name: "ACME-DC01" } }) }),
  row(4, { asset: "ACME-WS02", canonical: canonical({ target: { kind: "account", name: "alice" } }) }),
  row(5, { asset: "ACME-WS02", canonical: canonical({ session: { terminal: "-" } }) }),
  row(6, { asset: "ACME-WS02", canonical: canonical({ session: { terminal: "ACME-WS03" } }) }),
  row(7, {
    canonical: canonical({
      network: { source: { hostname: "ACME-WS04" }, destination: { hostname: " " } },
    }),
  }),
  row(8, { asset: 'quote " and \\ and ünï \u{1f600}', severity: "Medium", canonical: canonical({}) }),
  row(9, {
    asset: "ACME-OLD",
    canonical: canonical({ target: { kind: "host", name: "ACME-DC01" } }, "1.0.0"),
  }),
  row(10, { asset: "ACME-WS07", canonical: canonical({ session: { terminal: "ACME-WS05" } }, "9.9.9") }),
  row(11, { asset: "ACME-WS06", timestamp: "", severity: "Low" }),
];

const bulk = (count: number): ForensicEvent[] =>
  Array.from({ length: count }, (_, i) =>
    row(100 + i, { asset: `ACME-B${i % 7}`, severity: i % 3 ? "High" : "Low", canonical: canonical({}) }),
  );

async function collect(batches: AsyncIterable<readonly ForensicEvent[]>): Promise<RawHostEvidence> {
  const raw = emptyRawHostEvidence();
  for await (const batch of batches) collectRawHostEvidence(batch, raw);
  return raw;
}

let store: SuperTimelineStore;
let dbPath: string;

beforeAll(async () => {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-host-slim-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  store = new SuperTimelineStore(cases, 100_000);
  await store.append("c1", [...ROWS, ...bulk(HOST_EVIDENCE_PAGE_ROWS + 50)]);
  dbPath = join(cases.caseDir("c1"), "state", "investigation.sqlite");
  // A row stored before the envelope existed: the append above writes one on every row.
  const db = new (loadDatabaseSync())(dbPath);
  db.exec(
    "UPDATE entities SET payload=json_remove(payload,'$.canonical') WHERE kind='superTimeline' AND entity_id=' E2 '",
  );
  // Finding links that are not a list, and envelopes at another version, set after the append.
  db.exec(
    "UPDATE entities SET payload=json_set(payload,'$.relatedFindingIds','f9') WHERE kind='superTimeline' AND entity_id=' E11 '",
  );
  for (const [id, version] of [
    [" E9 ", "1.0.0"],
    [" E10 ", "9.9.9"],
  ])
    db.prepare(
      "UPDATE entities SET payload=json_set(payload,'$.canonical.schemaVersion',?) WHERE kind='superTimeline' AND entity_id=?",
    ).run(version, id);
  db.close();
});

describe("hostEvidenceBatches", () => {
  it("collects exactly what the whole-row scan collects, in the same order", async () => {
    const slim = await collect(store.hostEvidenceBatches("c1"));
    expect(slim).toEqual(await collect(store.eventBatches("c1")));
    expect(slim.assets.get("ACME-WS01")?.findingIds).toEqual(new Set(["f1", "f2"]));
    expect(slim.references.get("ACME-WS02")).toEqual(new Set(["ACME-DC01", "ACME-WS03"]));
  });

  it("carries only the counted fields of a current row", async () => {
    const all: ForensicEvent[] = [];
    for await (const batch of store.hostEvidenceBatches("c1")) all.push(...batch);
    expect(all).toHaveLength(ROWS.length + HOST_EVIDENCE_PAGE_ROWS + 50);
    const description = (n: number) => all.find((e) => e.id === ` E${n} `)?.description;
    expect(description(1)).toBeUndefined();
    // No envelope, an older one, an unknown one, and odd finding links: whole rows.
    for (const n of [2, 9, 10, 11]) expect(description(n)).toBe(`event ${n}`);
  });

  it("yields nothing for a case with no rows", async () => {
    const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-host-slim-empty-")));
    await cases.createCase({ caseId: "c2", name: "n", investigator: "i", aiProvider: null });
    const empty = await collect(new SuperTimelineStore(cases, 10).hostEvidenceBatches("c2"));
    expect(empty.assets.size).toBe(0);
  });
});
