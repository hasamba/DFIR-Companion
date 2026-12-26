import { describe, it, expect } from "vitest";
import { allEvents, importLog, logLedgerApp, undoStep, type LogLedgerApp } from "../helpers/logLedgerApp.js";
import {
  csConnect,
  gwsLoginFailure,
  k8sGetSecret,
  ndjson,
  oktaFailure,
  range,
  storageGetBlob,
} from "../helpers/providerLogFixtures.js";

// #3361 part B: the importers whose records carry the provider's own id go through the case's record
// ledger. Export A holds records 0–19 and export B records 10–29 of one log; imported one after the
// other, the grouped event counts the 30 distinct records, not 40, and B's note names the 10 it skipped.

type Row = Record<string, unknown>;

const countOf = async (h: LogLedgerApp, text: string) =>
  (await allEvents(h)).filter((e) => e.description.includes(text)).reduce((n, e) => n + (e.count ?? 1), 0);

const forensicCountOf = async (h: LogLedgerApp, text: string) =>
  (await h.stateStore.load("c1")).forensicTimeline
    .filter((e) => e.description.includes(text))
    .reduce((n, e) => n + (e.count ?? 1), 0);

// The Reports API's own page envelope: how a Workspace export is saved.
const reportsPage = (rows: readonly Row[]) =>
  JSON.stringify({ kind: "admin#reports#activities", items: rows });

const CASES: ReadonlyArray<{
  name: string;
  build: (i: number) => Row;
  ext: string;
  marker: string;
  serialize?: (rows: readonly Row[]) => string;
}> = [
  { name: "Okta", build: oktaFailure, ext: "json", marker: "Okta user.session.start by alice@example.test" },
  {
    name: "Google Workspace",
    build: gwsLoginFailure,
    ext: "json",
    marker: "login_failure by bob@example.test",
    serialize: reportsPage,
  },
  { name: "Kubernetes audit", build: k8sGetSecret, ext: "log", marker: "K8s get secrets" },
  { name: "Azure Storage", build: storageGetBlob, ext: "json", marker: "Azure Storage GetBlob" },
  { name: "CrowdStrike", build: csConnect, ext: "json", marker: "→ 198.51.100.7:443" },
];

describe.each(CASES)("$name: overlapping exports (#3361)", ({ build, ext, marker, serialize = ndjson }) => {
  const exportOf = (from: number, to: number) => serialize(range(from, to, build));

  it("the grouped count is the union and B's note names the skipped duplicates", async () => {
    const h = await logLedgerApp();
    const noteA = await importLog(h, exportOf(0, 20), `a.${ext}`);
    expect(noteA).not.toContain("duplicate");
    const noteB = await importLog(h, exportOf(10, 30), `b.${ext}`);
    expect(noteB).toContain("10 duplicate record(s) skipped");
    expect(await countOf(h, marker)).toBe(30);
  });

  it("the same export twice adds nothing and says why", async () => {
    const h = await logLedgerApp();
    await importLog(h, exportOf(0, 5), `a.${ext}`);
    const again = await importLog(h, exportOf(0, 5), `a2.${ext}`);
    expect(again).toContain("5 duplicate record(s) skipped");
    expect(await countOf(h, marker)).toBe(5);
  });
});

describe("Google Workspace: the list form, then the same records one per line (#4200)", () => {
  it("every record is a duplicate", async () => {
    const h = await logLedgerApp();
    const rows = range(0, 5, gwsLoginFailure);
    await importLog(h, reportsPage(rows), "page.json");
    const before = (await allEvents(h)).length;
    expect(await importLog(h, ndjson(rows), "lines.json")).toContain("5 duplicate record(s) skipped");
    expect(await allEvents(h)).toHaveLength(before);
  });
});

describe("Google Workspace: API pages saved one after another (#4206)", () => {
  const marker = "login_failure by bob@example.test";
  const pagesOf = (...pages: Row[][]) => pages.map(reportsPage).join("\n");

  it("the list form, then the same records as pages: every record is a duplicate", async () => {
    const h = await logLedgerApp();
    const rows = range(0, 5, gwsLoginFailure);
    await importLog(h, reportsPage(rows), "page.json");
    const before = (await allEvents(h)).length;
    const note = await importLog(h, pagesOf(rows.slice(0, 3), rows.slice(3)), "pages.json");
    expect(note).toContain("5 duplicate record(s) skipped");
    expect(await allEvents(h)).toHaveLength(before);
  });

  it("a record that two pages share counts as it does in one list", async () => {
    const [first, second] = [range(0, 3, gwsLoginFailure), range(2, 5, gwsLoginFailure)];
    const [list, pages] = [await logLedgerApp(), await logLedgerApp()];
    await importLog(list, reportsPage([...first, ...second]), "list.json");
    await importLog(pages, pagesOf(first, second), "pages.json");
    const inList = await countOf(list, marker);
    expect(inList).toBeGreaterThan(0);
    expect(await countOf(pages, marker)).toBe(inList);
  });
});

describe("undo forgets an import's records (#3361)", () => {
  it("Okta: undo of B, then B again adds its new records back", async () => {
    const h = await logLedgerApp();
    // Failed Okta sign-ins are graded Medium, so the forensic timeline holds them (Undo restores it).
    const marker = "Okta user.session.start by alice@example.test";
    await importLog(h, ndjson(range(0, 20, oktaFailure)), "a.json");
    await importLog(h, ndjson(range(10, 30, oktaFailure)), "b.json");
    await undoStep(h, "undo");
    expect(await forensicCountOf(h, marker)).toBe(20);
    const again = await importLog(h, ndjson(range(10, 30, oktaFailure)), "b2.json");
    expect(again).toContain("10 duplicate record(s) skipped");
    expect(await forensicCountOf(h, marker)).toBe(30);
  });
});
