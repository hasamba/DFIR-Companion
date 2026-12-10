// #3528 — the one-IOC chain read past the 25-row display cap.
//
// The chain panel shows the 25 earliest extraction events, the count of the rest and the first and
// last dated time. The one-IOC read used to fetch EVERY candidate row of the value into the main
// thread (397k rows, 78 s, for a value named by every row); the worker now picks the rows the
// chain shows and computes the count and the times itself. The answer must be the reference
// builder's answer over the whole case, for every shape the cap and the duplicated matcher can
// get wrong: ties across the timelines, one id in both timelines, authoritative links beyond the
// cap, undated rows, a collapsed row's end time as the latest sighting, FTS phrase hits the exact
// rule rejects, and a key too short to match by value.
import { describe, it, expect, beforeAll } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { loadDatabaseSync } from "../../src/analysis/sqliteRuntime.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { createIocProvenanceReads } from "../../src/analysis/iocProvenanceRead.js";
import { buildIocProvenanceChains, type IocProvenanceChain } from "../../src/analysis/iocProvenanceChain.js";
import { emptyState, type Finding, type ForensicEvent, type IOC } from "../../src/analysis/stateTypes.js";

const CASE = "c-3528";
const HOT = "10.0.0.5"; // a made-up internal IP named by nearly every row
const SHA = "EF".repeat(32);
const T = (minute: number): string => new Date(Date.UTC(2026, 5, 1, 0, minute)).toISOString();

const row = (
  id: string,
  timestamp: string,
  description: string,
  extra: Partial<ForensicEvent> = {},
): ForensicEvent => ({
  id,
  timestamp,
  description,
  severity: "Info",
  mitreTechniques: [],
  relatedFindingIds: [],
  sourceScreenshots: [],
  ...extra,
});

const IOCS: IOC[] = [
  { id: "i-hot", type: "ip", value: HOT, firstSeen: T(0) },
  // Authoritative: the linked rows sit AFTER the 25 earliest structured hits, one id is in both
  // timelines, one is missing, one is repeated.
  {
    id: "i-sha",
    type: "hash",
    value: SHA,
    firstSeen: T(0),
    extractedFrom: ["s-auth-late", "dup-auth", "s-missing", "s-auth-late"],
  },
  { id: "i-short", type: "other", value: "ab", firstSeen: T(0), extractedFrom: ["f-short"] },
  // An FTS phrase hit (unicode61 folds the accent, joins adjacent tokens) that the exact rule rejects.
  { id: "i-accent", type: "domain", value: "cafe-host.example", firstSeen: T(0) },
  { id: "i-phrase", type: "other", value: "evil tool", firstSeen: T(0) },
  { id: "i-none", type: "domain", value: "nowhere.example", firstSeen: T(0) },
  // Every link dangles: the value match takes over.
  { id: "i-dangling", type: "domain", value: "beacon.example", firstSeen: T(0), extractedFrom: ["s-gone"] },
  // An empty link id: the SQL lookup cannot fetch by it, but the builder still resolves it against
  // a candidate row stored with an empty id.
  { id: "i-empty-link", type: "domain", value: "empty-link.example", firstSeen: T(0), extractedFrom: [""] },
  // Legacy payload shapes the store keeps as written: no id, a null id, a numeric end time.
  { id: "i-legacy", type: "domain", value: "legacy.example", firstSeen: T(0) },
];
const FINDINGS: Finding[] = [
  {
    id: "fd-1",
    severity: "High",
    title: "beacon",
    description: "",
    relatedIocs: ["i-hot", "i-sha"],
    sourceScreenshots: [],
    mitreTechniques: [],
    firstSeen: T(0),
    lastUpdated: T(0),
    status: "open",
  },
];

function forensicRows(): ForensicEvent[] {
  const out: ForensicEvent[] = [];
  for (let i = 0; i < 40; i++) {
    // Every fifth row ties with a super row's timestamp.
    out.push(
      row(`f-${i}`, T(i * 2), `conn from ${HOT} to WS-${i}`, { severity: i % 7 === 0 ? "High" : "Low" }),
    );
  }
  out.push(row("dup-1", T(3), `forensic copy naming ${HOT}`));
  out.push(row("f-extra", T(1), `one more early row naming ${HOT}`)); // puts a tie across rows 25/26
  out.push(row("dup-auth", T(500), "forensic copy of the linked row"));
  out.push(row("f-short", T(4), "short key link"));
  out.push(row("f-undated", "", `undated row naming ${HOT}`));
  out.push(row("f-sha-desc", T(1), `description only: ${SHA}`)); // a token hit, never structured
  for (let i = 0; i < 30; i++)
    out.push(row(`f-sha-${i}`, T(10 + i), "hash on disk", { sha256: SHA.toLowerCase() }));
  out.push(row("f-path-phrase", T(2), "path field with a space", { path: "Evil Tool" }));
  return out;
}

function superRows(): ForensicEvent[] {
  const out: ForensicEvent[] = [];
  for (let i = 0; i < 60; i++) {
    out.push(row(`s-${i}`, T(i * 2), `proxy saw ${HOT} on hop ${i}`));
  }
  out.push(row("dup-1", T(5), `super copy naming ${HOT}`));
  out.push(row("s-collapsed", T(7), `collapsed repeats of ${HOT}`, { count: 12, endTimestamp: T(9000) }));
  out.push(row("s-field", T(8), "firewall row", { dstIp: HOT }));
  out.push(row("s-near", T(9), "near miss 10.0.0.50 and 10.0.0.5x"));
  out.push(row("s-undated", "", `undated super row naming ${HOT}`));
  out.push(row("s-auth-late", T(800), "a linked row whose text never names the value"));
  out.push(row("dup-auth", T(900), "super copy of the linked row"));
  out.push(row("s-sha-up", T(11), "hash upper-cased", { md5: undefined, sha256: SHA }));
  out.push(row("s-accent", T(12), "dns query café-host.example resolved"));
  out.push(row("s-phrase", T(13), "launched evil tool from temp"));
  out.push(row("s-beacon-1", T(14), "dns beacon.example"));
  out.push(row("s-beacon-2", T(15), "dns BEACON.EXAMPLE again"));
  out.push(row("", T(16), "row with no id naming empty-link.example"));
  out.push(row("s-empty-2", T(17), "second row naming empty-link.example"));
  // Rewritten in place below into legacy payload shapes the validated append no longer accepts.
  out.push(row("s-legacy-noid", T(18), "legacy row without id naming legacy.example"));
  out.push(row("s-legacy-nullid", T(19), "legacy row with a null id naming legacy.example"));
  out.push(row("s-legacy-num", T(20), "legacy numeric end naming legacy.example", { count: 2 }));
  return out;
}

let stateStore: StateStore;
let superStore: SuperTimelineStore;

async function reference(): Promise<Record<string, IocProvenanceChain>> {
  const state = await stateStore.load(CASE);
  const supers: ForensicEvent[] = [];
  for await (const batch of superStore.eventBatches(CASE)) supers.push(...batch);
  return buildIocProvenanceChains(state.iocs, [...state.forensicTimeline, ...supers], state.findings);
}

describe("one-IOC chain read picks the shown rows in the worker (#3528)", () => {
  beforeAll(async () => {
    const root = await mkdtemp(join(tmpdir(), "dfir-ioc-chain-rows-"));
    const cases = new CaseStore(root);
    await cases.createCase({ caseId: CASE, name: "n", investigator: "i", aiProvider: null });
    stateStore = new StateStore(cases);
    superStore = new SuperTimelineStore(cases, 100_000);
    await stateStore.save({
      ...emptyState(CASE),
      iocs: IOCS,
      findings: FINDINGS,
      forensicTimeline: forensicRows(),
    });
    await superStore.append(CASE, superRows());
    // Legacy migration keeps payloads as written: an absent id, a JSON null id, a numeric end time.
    const db = new (loadDatabaseSync())(stateStore.databasePath(CASE));
    try {
      const rewrite = db.prepare(
        "UPDATE entities SET payload = ? WHERE kind = 'superTimeline' AND entity_id = ?",
      );
      const payloadOf = (id: string): Record<string, unknown> =>
        JSON.parse(
          String(
            (
              db
                .prepare("SELECT payload FROM entities WHERE kind = 'superTimeline' AND entity_id = ?")
                .get(id) as {
                payload: string;
              }
            ).payload,
          ),
        ) as Record<string, unknown>;
      const { id: _drop, ...noId } = payloadOf("s-legacy-noid");
      rewrite.run(JSON.stringify(noId), "s-legacy-noid");
      rewrite.run(JSON.stringify({ ...payloadOf("s-legacy-nullid"), id: null }), "s-legacy-nullid");
      rewrite.run(JSON.stringify({ ...payloadOf("s-legacy-num"), endTimestamp: 2027 }), "s-legacy-num");
    } finally {
      db.close();
    }
  });

  it("answers exactly the reference chain for every IOC, without fetching every candidate", async () => {
    const ref = await reference();
    const original = stateStore.iocProvenanceCandidates;
    let candidateCalls = 0;
    stateStore.iocProvenanceCandidates = (...args) => {
      candidateCalls++;
      return original.apply(stateStore, args);
    };
    try {
      const reads = createIocProvenanceReads({ stateStore, superTimelineStore: superStore });
      for (const ioc of IOCS) expect(await reads.chain(CASE, ioc.id)).toEqual(ref[ioc.id]);
    } finally {
      stateStore.iocProvenanceCandidates = original;
    }
    expect(candidateCalls).toBe(0);
  });

  it("the reference really exercises the cap, the ties and the authoritative tail", async () => {
    const ref = await reference();
    const hot = ref["i-hot"];
    expect(hot.extraction).toHaveLength(25);
    expect(hot.extractionTruncated).toBeGreaterThan(70);
    expect(hot.extractionLatest).toBe(T(9000)); // the collapsed row's end time
    expect(hot.extraction[0].eventId).toBe("f-undated"); // "" sorts first
    const sha = ref["i-sha"];
    expect(sha.extractionAuthoritative).toBe(true);
    expect(sha.extraction.map((e) => e.eventId)).not.toContain("s-auth-late"); // past the cap
    expect(sha.extraction.map((e) => e.eventId)).not.toContain("f-sha-desc");
    expect(sha.extractionLatest).toBe(T(900)); // the super copy of dup-auth wins
    expect(ref["i-short"].extraction.map((e) => e.eventId)).toEqual(["f-short"]);
    expect(ref["i-accent"].extraction).toEqual([]);
    expect(ref["i-phrase"].extraction.map((e) => e.eventId)).toEqual(["f-path-phrase"]);
    expect(ref["i-dangling"].extractionAuthoritative).toBe(false);
    expect(ref["i-dangling"].extraction.map((e) => e.eventId)).toEqual(["s-beacon-1", "s-beacon-2"]);
    // Rows 25 and 26 tie (f-9 and s-9 share a minute): feed order decides which one is shown.
    expect(hot.extraction[24].eventId).toBe("f-9");
    expect(hot.extraction.map((e) => e.eventId)).not.toContain("s-9");
    expect(ref["i-legacy"].extraction).toHaveLength(3); // an absent and a null id are two sightings
    expect(ref["i-legacy"].extractionLatest).toBe(2027); // the original value, not its string form
    expect(ref["i-empty-link"].extractionAuthoritative).toBe(true);
    expect(ref["i-empty-link"].extraction.map((e) => e.eventId)).toEqual([""]);
  });

  it("answers null for an IOC the case does not hold", async () => {
    const reads = createIocProvenanceReads({ stateStore, superTimelineStore: superStore });
    expect(await reads.chain(CASE, "i-unknown")).toBeNull();
  });

  // A legacy or stale term index: the read op answers needsIndex and the writer op builds the index
  // and answers. Since #3503 nothing else rebuilds it on case open, so a chain click can be first.
  it("a chain click is the first read on a database with no term index", async () => {
    const db = new (loadDatabaseSync())(stateStore.databasePath(CASE));
    db.exec(
      "DROP TRIGGER IF EXISTS entities_terms_delete; DROP TABLE IF EXISTS event_terms; " +
        "DELETE FROM storage_meta WHERE key='event_terms_version';",
    );
    db.close();
    const reads = createIocProvenanceReads({ stateStore, superTimelineStore: superStore });
    const hot = await reads.chain(CASE, "i-hot");
    const ref = await reference();
    expect(hot).toEqual(ref["i-hot"]);
    expect(hot?.extraction).toHaveLength(25);
    for (const ioc of IOCS) expect(await reads.chain(CASE, ioc.id)).toEqual(ref[ioc.id]);
  });
});
