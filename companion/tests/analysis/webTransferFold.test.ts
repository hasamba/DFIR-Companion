// The fold of a web server's file-transfer rows into the gateway's rows of the same requests (#4172), the
// pure half. Synthetic values only.
import { describe, expect, it } from "vitest";
import {
  correlateWithTransfers,
  foldWebTransfers,
  GATEWAY_LOG_MARKER,
  WEB_LOG_MARKER,
} from "../../src/analysis/webTransferFold.js";
import {
  unionWebTransferJoin,
  WEB_JOIN_IDS_MAX,
  webTransferJoinBlockSchema,
  type WebTransferJoinBlock,
} from "../../src/analysis/canonicalWebTransferJoin.js";
import { mergeCanonicalEvents } from "../../src/analysis/canonicalMerge.js";
import { createCanonicalEvent } from "../../src/analysis/canonicalEvent.js";
import { mergeIndexEntry, MERGE_FLAG_LOAD, mergeTrigger } from "../../src/analysis/mergeIndex.js";
import { withoutEchoedRaise } from "../../src/analysis/attackerRaiseMerge.js";
import { deltaSchema, stripAiExtractedFrom } from "../../src/analysis/responseSchema.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { idOf } from "../helpers/webTransferFixtures.js";

const S1 = "10.0.1.4:80";
const range = (from: number, n: number): string[] => Array.from({ length: n }, (_, i) => idOf(from + i));
const block = (
  side: "gateway" | "server",
  list: string[],
  over: Partial<WebTransferJoinBlock> = {},
): WebTransferJoinBlock => ({
  side,
  method: "GET",
  keys: { [S1]: list },
  total: list.length,
  complete: true,
  ...over,
});
function row(id: string, join: WebTransferJoinBlock, over: Partial<ForensicEvent> = {}): ForensicEvent {
  const gateway = join.side === "gateway";
  const timestamp = over.timestamp ?? "2026-12-01T10:00:00.000Z";
  return {
    id,
    timestamp,
    description: `Web file transfer: files named in GET requests ${id.replace(/-again$/, "")}`,
    severity: "Medium",
    mitreTechniques: ["T1505.003", "T1005"],
    relatedFindingIds: [],
    sourceScreenshots: [gateway ? "gateway.jsonl" : "u_ex.log"],
    sources: [gateway ? "App Gateway" : "Web Access Log"],
    srcIp: gateway ? "203.0.113.50" : "10.0.2.4",
    ...(gateway ? {} : { asset: "WEB01" }),
    canonical: {
      ...createCanonicalEvent({
        event: { category: "network", type: "web-file-transfer", outcome: "pattern" },
        time: { observed: timestamp, normalized: timestamp },
        evidence: { rawRecords: [{ source: gateway ? "agw" : "iis-w3c-log", locator: `line:${id}` }] },
        producer: { importer: "t", parserVersion: "1", mappingVersion: "t-v1" },
      }),
      webTransferJoin: join,
    },
    ...over,
  };
}
const gw = (id: string, list: string[], over: Partial<ForensicEvent> = {}, join = {}): ForensicEvent =>
  row(id, block("gateway", list, join), over);
const iis = (id: string, list: string[], over: Partial<ForensicEvent> = {}, join = {}): ForensicEvent =>
  row(id, block("server", list, join), over);
const at = (minute: number): string => `2026-12-01T10:${String(minute).padStart(2, "0")}:00.000Z`;

// protects=a fully paired web server row becomes part of the gateway row, which keeps its identity;
// fails_when=the web server's client address or time wins, or a source or its evidence is lost;
// no_claim=that the importers stamp these blocks (webTransferRequests.test.ts).
describe("a web server row whose requests are all in the gateway log (#4172)", () => {
  it("folds into the gateway row", () => {
    const g = gw("g1", range(1, 12));
    const out = foldWebTransfers([
      g,
      iis("s1", range(1, 12), { timestamp: at(5), relatedFindingIds: ["f1"] }),
    ]);
    expect([...out.absorbedInto]).toEqual([["s1", "g1"]]);
    expect(out.events).toHaveLength(1);
    const [e] = out.events;
    expect(e).toMatchObject({ id: "g1", timestamp: g.timestamp, srcIp: "203.0.113.50", asset: "WEB01" });
    expect(e.description).toBe(`${g.description} ${WEB_LOG_MARKER} 12 requests on WEB01]`);
    expect(e.sources).toEqual(["App Gateway", "Web Access Log"]);
    expect(e.sourceScreenshots).toEqual(["gateway.jsonl", "u_ex.log"]);
    expect(e.relatedFindingIds).toEqual(["f1"]);
    expect(e.canonical?.evidence.rawRecords.map((r) => r.locator)).toEqual(["line:g1", "line:s1"]);
    expect(e.canonical?.webTransferJoin?.keys).toEqual(g.canonical?.webTransferJoin?.keys);
  });

  // #4300: only a name the fold itself gave is replaced; a gateway row's own computer stays.
  it("keeps a computer name the gateway row has of its own", () => {
    const [e] = foldWebTransfers([gw("g1", range(1, 3), { asset: "GW01" }), iis("s1", range(1, 3))]).events;
    expect(e.asset).toBe("GW01");
  });

  it("adds up several folded rows and computers in one note", () => {
    const rows = ["WEB04", "WEB02", "WEB03", "WEB01"].map((asset, i) =>
      iis(`s${i}`, range(1 + i * 3, 3), { asset }),
    );
    const [e] = foldWebTransfers([gw("g1", range(1, 12)), ...rows]).events;
    expect(e.description).toContain(`${WEB_LOG_MARKER} 12 requests on WEB01, WEB02, WEB03 and 1 more]`);
    expect(e.asset).toBe("WEB01");
  });

  it("names no computer when the log has none, and never lets a name break the note", () => {
    const plain = foldWebTransfers([gw("g1", range(1, 1)), iis("s1", range(1, 1), { asset: undefined })]);
    expect(plain.events[0].description).toMatch(/\[also in the web server log: 1 request\]$/);
    const odd = foldWebTransfers([gw("g1", range(1, 2)), iis("s1", range(1, 2), { asset: "WEB]0[1" })]);
    expect(odd.events[0].description).toMatch(/\[also in the web server log: 2 requests on WEB01\]$/);
    expect(foldWebTransfers(odd.events).events[0]).toBe(odd.events[0]);
  });

  it("takes the worse grade, and a repeated import of the raw grade does not lower it", () => {
    const [e] = foldWebTransfers([
      gw("g1", range(1, 3)),
      iis("s1", range(1, 3), { severity: "High" }),
    ]).events;
    expect(e).toMatchObject({ severity: "High", taggerRaisedFrom: "Medium" });
  });

  it("keeps the stricter sharing marking and an analyst's promotion", () => {
    const s = iis("s1", range(1, 3), {
      provenance: ["[promoted]"],
      promotedAt: at(9),
      sharingMarking: { label: "RED" },
    });
    const [e] = foldWebTransfers([gw("g1", range(1, 3)), s]).events;
    expect(e).toMatchObject({
      provenance: ["[promoted]"],
      promotedAt: at(9),
      sharingMarking: { label: "RED" },
    });
  });
});

// protects=which gateway row takes a web server row whose requests are in several; fails_when=the choice
// depends on the order of the rows; no_claim=that one of them is the better row for the analyst.
describe("requests in several gateway rows (#4172)", () => {
  const target = (rows: ForensicEvent[]): string | undefined => foldWebTransfers(rows).absorbedInto.get("s1");

  it("folds into the row with the most requests, then the earliest, then the lowest ID", () => {
    const s = iis("s1", range(1, 5));
    const most = [gw("g1", range(1, 2)), gw("g2", range(3, 3), { timestamp: at(20) })];
    expect(target([s, ...most])).toBe("g2");
    expect(target([...most].reverse().concat(s))).toBe("g2");
    const s4 = iis("s1", range(1, 4));
    expect(target([gw("g1", range(1, 2), { timestamp: at(9) }), gw("g2", range(3, 2)), s4])).toBe("g2");
    expect(target([gw("g2", range(3, 2)), gw("g1", range(1, 2)), s4])).toBe("g1");
  });

  it("notes each gateway row with its own requests, and each names the log and its file", () => {
    const { events } = foldWebTransfers([
      gw("g1", range(1, 2)),
      gw("g2", range(3, 3)),
      iis("s1", range(1, 5)),
    ]);
    expect(events.map((e) => /\[also[^\]]*\]/.exec(e.description)?.[0])).toEqual([
      `${WEB_LOG_MARKER} 2 requests on WEB01]`,
      `${WEB_LOG_MARKER} 3 requests on WEB01]`,
    ]);
    for (const e of events) {
      expect(e.sources).toContain("Web Access Log");
      expect(e.sourceScreenshots).toContain("u_ex.log");
    }
  });

  it("counts an ID in two gateway rows for the earlier one", () => {
    const { events } = foldWebTransfers([
      gw("g2", range(1, 3), { timestamp: at(9) }),
      gw("g1", range(1, 3)),
      iis("s1", range(1, 3)),
    ]);
    expect(events.map((e) => [e.id, e.description.includes(WEB_LOG_MARKER)])).toEqual([
      ["g2", false],
      ["g1", true],
    ]);
  });
});

// protects=a row is folded on proof only; fails_when=any of these pairs, or a row with one unpaired request
// disappears; no_claim=that the unpaired request did not pass the gateway.
describe("what is not folded (#4172)", () => {
  const stays = (g: ForensicEvent, s: ForensicEvent): void => {
    const out = foldWebTransfers([g, s]);
    expect(out.absorbedInto.size).toBe(0);
    expect(out.events[0]).toBe(g);
    expect(out.events[1]).toBe(s);
  };

  it("another ID, method, server address or port is no pair", () => {
    const g = gw("g1", range(1, 3));
    stays(g, iis("s1", range(20, 3)));
    stays(g, iis("s1", range(1, 3), {}, { method: "POST" }));
    stays(g, iis("s1", [], {}, { keys: { "10.0.1.9:80": range(1, 3) }, total: 3 }));
    stays(g, iis("s1", [], {}, { keys: { "10.0.1.4:8080": range(1, 3) }, total: 3 }));
  });

  it("a row paired in part stays whole and says how many", () => {
    const g = gw("g1", range(1, 9));
    const s = iis("s1", range(1, 12));
    const out = foldWebTransfers([g, s]);
    expect(out.absorbedInto.size).toBe(0);
    expect(out.events[0]).toBe(g);
    expect(out.events[1]).toEqual({
      ...s,
      description: `${s.description} ${GATEWAY_LOG_MARKER} 9 of 12 requests, matched by request ID]`,
    });
    // The rest arrives: the row folds, and its note goes with it.
    const later = foldWebTransfers([...out.events, gw("g2", range(10, 3), { timestamp: at(30) })]);
    expect([...later.absorbedInto]).toEqual([["s1", "g1"]]);
    expect(later.events.some((e) => e.description.includes(GATEWAY_LOG_MARKER))).toBe(false);
  });

  it("a row with a request it cannot list stays, however many are paired", () => {
    const s = iis("s1", range(1, 11), {}, { total: 12, complete: false });
    const out = foldWebTransfers([gw("g1", range(1, 11)), s]);
    expect(out.absorbedInto.size).toBe(0);
    expect(out.events[1].description).toContain("11 of 12 requests");
  });

  it("a row past the limit keeps its text", () => {
    const list = range(1, WEB_JOIN_IDS_MAX);
    stays(gw("g1", list), iis("s1", list, {}, { total: WEB_JOIN_IDS_MAX + 9, complete: false }));
  });

  it("a row joined with one that lists no request stays: nobody knows what that one held", () => {
    const s = iis("s1", range(1, 12));
    const { webTransferJoin: _none, ...canonical } = s.canonical!;
    const bare = { ...s, id: "s2", canonical };
    for (const pair of [
      [s, bare],
      [bare, s],
    ]) {
      const out = correlateWithTransfers([gw("g1", range(1, 12)), ...pair]);
      expect(out.events).toHaveLength(2);
      const kept = out.events.find((e) => e.id !== "g1");
      expect(kept?.canonical?.webTransferJoin?.complete).toBe(false);
      // Its count would read "12 of 12", which is not known.
      expect(kept?.description).toBe(s.description);
    }
  });

  it("a stale count goes when the gateway rows are gone", () => {
    const [, s] = foldWebTransfers([gw("g1", range(1, 9)), iis("s1", range(1, 12))]).events;
    expect(foldWebTransfers([s]).events[0].description).toBe(iis("s1", []).description);
  });
});

// protects=repeating a merge or an import changes nothing; fails_when=a count grows, a note doubles or a
// row comes back; no_claim=the record ledger, which normally drops a repeated import before this.
describe("repeated merges and imports (#4172)", () => {
  const first = (): ForensicEvent[] =>
    foldWebTransfers([gw("g1", range(1, 12)), iis("s1", range(1, 12))]).events;

  it("the next merge leaves the row alone", () => {
    const [e] = first();
    expect(foldWebTransfers([e]).events[0]).toBe(e);
  });

  it("the web server log again folds again and changes nothing", () => {
    const [e] = first();
    const again = correlateWithTransfers([e, { ...iis("s1", range(1, 12)), id: "s1-again" }]);
    expect(again.absorbedInto.get("s1-again")).toBe("g1");
    expect(again.events).toEqual([e]);
  });

  it("the gateway log again meets its own row, which now has a computer name", () => {
    const [e] = first();
    const again = correlateWithTransfers([e, { ...gw("g1", range(1, 12)), id: "g1-again" }]);
    expect(again.events).toHaveLength(1);
    expect(again.absorbedInto.get("g1-again")).toBe("g1");
    expect(again.events[0]).toMatchObject({ id: "g1", description: e.description, asset: "WEB01" });
  });

  it("leads a row through both steps to where it ends", () => {
    const twice = [iis("s1", range(1, 3)), { ...iis("s1", range(1, 3)), id: "s1-again" }];
    const out = correlateWithTransfers([...twice, gw("g1", range(1, 3))]);
    expect(out.events.map((e) => e.id)).toEqual(["g1"]);
    expect(out.absorbedInto.get("s1")).toBe("g1");
    expect(out.absorbedInto.get("s1-again")).toBe("g1");
  });
});

// protects=two readings of one row as one block; fails_when=an incomplete reading makes a complete row, or a
// seen ID the row does not list stays; no_claim=which row's text the merge keeps.
describe("two blocks of one row (#4172)", () => {
  it("are complete only when both are, and count each request once", () => {
    const a = block("server", range(1, 3));
    const b = block("server", range(3, 3));
    expect(unionWebTransferJoin(a, b)).toEqual(block("server", range(1, 5)));
    const part = { ...b, total: 9, complete: false };
    expect(unionWebTransferJoin(a, part)).toMatchObject({ total: 9, complete: false });
    expect(unionWebTransferJoin(a, a)).toEqual(a);
    expect(unionWebTransferJoin(a, block("gateway", range(9, 1)))).toBe(a);
    const over = unionWebTransferJoin(block("server", range(1, 2000)), block("server", range(2001, 100)));
    expect(over).toMatchObject({ total: 2048, complete: false });
    expect(webTransferJoinBlockSchema.safeParse(over).success).toBe(true);
  });

  it("run where a repeated import meets the stored row", () => {
    const a = gw("g1", range(1, 3), {}, { seenBy: { WEB01: range(1, 1) } }).canonical!;
    const merged = mergeCanonicalEvents(a, gw("g1", range(2, 3)).canonical)!;
    expect(merged.webTransferJoin).toMatchObject({
      total: 4,
      complete: true,
      seenBy: { WEB01: range(1, 1) },
    });
  });
});

// protects=the incremental merge reads these rows and a noted row does not slow it, and only an importer
// writes the block; fails_when=a stored row is not loaded, or a model's or agent's block is kept;
// no_claim=the merge result itself (webTransferJoinImport.test.ts).
describe("the block outside the fold (#4172)", () => {
  it("marks its rows to be loaded, and a note is no trigger", () => {
    const [g, s] = foldWebTransfers([gw("g1", range(1, 9)), iis("s1", range(1, 12))]).events;
    const [folded] = foldWebTransfers([gw("g1", range(1, 3)), iis("s1", range(1, 3))]).events;
    for (const e of [g, s, folded]) {
      expect(mergeIndexEntry(e).flags & MERGE_FLAG_LOAD).toBe(MERGE_FLAG_LOAD);
      expect(mergeTrigger(e)).toBeNull();
    }
  });

  it("is dropped from what a model or an agent writes", () => {
    const delta = deltaSchema.parse({
      findings: [],
      iocs: [],
      mitreTechniques: [],
      forensicEvents: [gw("g1", range(1, 3))],
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: "",
      summary: "",
    });
    expect(delta.forensicEvents?.[0].canonical?.webTransferJoin).toBeDefined();
    for (const cleaned of [stripAiExtractedFrom(delta), withoutEchoedRaise(delta, [], "agent")]) {
      expect(cleaned.forensicEvents?.[0].canonical).toBeDefined();
      expect(cleaned.forensicEvents?.[0].canonical?.webTransferJoin).toBeUndefined();
    }
  });
});

// protects=every record pointer of a folded row stays on the gateway row, whatever the fold order (#4296);
// fails_when=the fold drops pointers past a count, or which ones it keeps depends on the order;
// no_claim=the importer's own per-row cap, or two records with one source and locator counting once.
describe("record pointers of folded rows (#4296)", () => {
  const cited = (id: string, from: number): ForensicEvent => {
    const e = iis(id, range(from, 6));
    const rawRecords = Array.from({ length: 40 }, (_, i) => ({
      source: "iis-w3c-log",
      locator: `line:${id}-${i}`,
    }));
    return { ...e, canonical: { ...e.canonical!, evidence: { ...e.canonical!.evidence, rawRecords } } };
  };
  const a = (): ForensicEvent => cited("s1", 1);
  const b = (): ForensicEvent => cited("s2", 7);
  const g = (): ForensicEvent => gw("g1", range(1, 12));
  const pointers = (events: ForensicEvent[]): string[] =>
    events[0].canonical!.evidence.rawRecords.map((p) => `${p.source}|${p.locator}`).sort();
  const inSteps = (first: ForensicEvent, then: ForensicEvent): ForensicEvent[] =>
    foldWebTransfers([...foldWebTransfers([g(), first]).events, then]).events;

  it("keeps all of them from several rows folded at once", () => {
    const { events } = foldWebTransfers([g(), a(), b()]);
    expect(events).toHaveLength(1);
    expect(pointers(events)).toHaveLength(81);
  });

  it("keeps the same set whichever row folds first", () => {
    const [ab, ba] = [inSteps(a(), b()), inSteps(b(), a())];
    expect(pointers(ab)).toHaveLength(81);
    expect(pointers(ba)).toEqual(pointers(ab));
  });

  it("adds nothing when a folded row arrives again", () => {
    const once = inSteps(a(), b());
    const again = foldWebTransfers([...once, { ...b(), id: "s2-again" }]);
    expect(again.absorbedInto.get("s2-again")).toBe("g1");
    expect(again.events).toEqual(once);
  });
});

// protects=the same line number in the logs of two web servers is two records on the folded row (#4298);
// fails_when=one of them is dropped, or one record is listed twice; no_claim=two files of ONE server, which
// a pointer cannot tell apart.
describe("record pointers of two web servers (#4298)", () => {
  const S2 = "10.0.1.5:80";
  const line4 = (id: string, keys: WebTransferJoinBlock["keys"]): ForensicEvent => {
    const e = iis(id, [], {}, { keys, total: Object.values(keys).flat().length });
    const rawRecords = [{ source: "iis-w3c-log", locator: "line:4" }];
    return { ...e, canonical: { ...e.canonical!, evidence: { ...e.canonical!.evidence, rawRecords } } };
  };
  const a = (): ForensicEvent => line4("s1", { [S1]: range(1, 6) });
  const b = (): ForensicEvent => line4("s2", { [S2]: range(7, 6) });
  const g = (): ForensicEvent =>
    gw("g1", [], {}, { keys: { [S1]: range(1, 6), [S2]: range(7, 6) }, total: 12 });
  const servers = (events: ForensicEvent[]): (string | undefined)[] =>
    events[0]
      .canonical!.evidence.rawRecords.filter((p) => p.source === "iis-w3c-log")
      .map((p) => p.server)
      .sort();
  const fold = (...rows: ForensicEvent[]): ForensicEvent[] => foldWebTransfers(rows).events;

  it("keeps both and names each server, in any order", () => {
    for (const out of [fold(g(), a(), b()), fold(...fold(g(), a()), b()), fold(...fold(g(), b()), a())]) {
      expect(out).toHaveLength(1);
      expect(servers(out)).toEqual([S1, S2]);
    }
  });

  it("counts a record folded again once, and two rows of one server once", () => {
    const once = fold(...fold(g(), a()), b());
    expect(fold(...once, { ...b(), id: "s2-again" })).toEqual(once);
    const sameServer = line4("s3", { [S1]: range(1, 6) });
    expect(servers(fold(g(), a(), sameServer))).toEqual([S1]);
  });

  it("names no server for a row of two addresses", () => {
    const both = line4("s1", { [S1]: range(1, 6), [S2]: range(7, 6) });
    expect(servers(fold(g(), both))).toEqual([undefined]);
  });
});
