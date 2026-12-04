import { describe, it, expect } from "vitest";
import {
  createSecondLookResolver,
  resolveSecondLookRequests,
  type SecondLookRequest,
  type SecondLookResolution,
} from "../../src/analysis/secondLook.js";
import { hostPart, shortHost } from "../../src/analysis/iocAnchors.js";
import { sameMachine } from "../../src/analysis/correlateHost.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

// #3345: the second look matches the window page by page instead of holding the whole pool. The
// answer must be the one the whole-pool matcher gave, for every page split.

/**
 * The whole-pool matcher as it stood before #3345, kept verbatim as the oracle: filter, sort every
 * match by time (stable, undated last), take the first perTerm promotable rows, then report those
 * plus the first perTerm already-analysed rows in that order.
 */
function referenceResolve(
  requests: readonly SecondLookRequest[],
  candidates: readonly ForensicEvent[],
  analysed: ReadonlySet<string>,
  perTerm: number,
  distinct?: ReadonlySet<string>,
): SecondLookResolution[] {
  const ms = (e: ForensicEvent): number => {
    const t = Date.parse(e.timestamp);
    return Number.isNaN(t) ? Infinity : t;
  };
  const inWindow = (e: ForensicEvent, from?: string, to?: string): boolean => {
    const t = Date.parse(e.timestamp);
    if (Number.isNaN(t)) return true;
    if (from && !Number.isNaN(Date.parse(from)) && t < Date.parse(from)) return false;
    if (to && !Number.isNaN(Date.parse(to)) && t > Date.parse(to)) return false;
    return true;
  };
  const hostOk = (e: ForensicEvent, host?: string): boolean =>
    !host ||
    (!!e.asset &&
      shortHost(e.asset) === shortHost(host) &&
      sameMachine(hostPart(e.asset), hostPart(host), distinct));
  const hay = (e: ForensicEvent): string =>
    [e.description, e.message, e.asset, e.path, e.processName, e.parentName, e.artifactName]
      .concat(e.sources ?? [], e.mitreTechniques ?? [])
      .filter(Boolean)
      .join("  ")
      .toLowerCase();
  return requests.map((request) => {
    const matched = candidates
      .filter((e) => inWindow(e, request.from, request.to) && hostOk(e, request.host))
      .filter((e) => request.keywords.some((k) => hay(e).includes(k)))
      .sort((a, b) => ms(a) - ms(b));
    const promotable = matched.filter((e) => !analysed.has(e.id)).slice(0, perTerm);
    const chosen = new Set(promotable.map((e) => e.id));
    const ids: string[] = [];
    let seen = 0;
    for (const e of matched) {
      if (chosen.has(e.id)) ids.push(e.id);
      else if (analysed.has(e.id) && seen < perTerm) {
        seen += 1;
        ids.push(e.id);
      }
    }
    return { request, matchedEventIds: ids, promotable };
  });
}

const EAST = "ws01.east.example.test";
const WEST = "ws01.west.example.test";
const HOSTS = [EAST, WEST, "WS01", "SRV-B", "srv-b.corp.example.test", ""];
const BASE = Date.parse("2026-05-20T09:00:00.000Z");

// Realistic Velociraptor-shaped rows: MFT entries, a few service installs, some undated rows (an
// installed-apps table has no clock) and many rows that share a timestamp (one collection second).
function row(i: number): ForensicEvent {
  const undated = i % 13 === 0;
  const tied = i % 5 === 0; // every fifth row shares its predecessor's second
  const t = BASE + (tied ? i - 1 : i) * 1000;
  const service = i % 9 === 4;
  return {
    id: `r${i}`,
    timestamp: undated ? "" : new Date(t).toISOString(),
    description: service
      ? `Service installed: PSEXESVC on ${HOSTS[i % HOSTS.length] || "unknown"}`
      : `MFT entry modified: C:\\Users\\user${i % 7}\\AppData\\Local\\Temp\\file_${i}.tmp`,
    path: `C:\\Users\\user${i % 7}\\AppData\\Local\\Temp\\file_${i}.tmp`,
    ...(HOSTS[i % HOSTS.length] ? { asset: HOSTS[i % HOSTS.length] } : {}),
    artifactName: service ? "Windows.EventLogs.System" : "Windows.NTFS.MFT",
    sources: ["Velociraptor"],
    severity: "Info",
    mitreTechniques: service ? ["T1569.002"] : [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  };
}

const request = (k: string, extra: Partial<SecondLookRequest> = {}): SecondLookRequest => ({
  source: "question",
  tag: `[second-look: ${k}]`,
  label: k,
  keywords: [k],
  reason: k,
  ...extra,
});

const REQUESTS: SecondLookRequest[] = [
  request("psexesvc"), // many matches, more than perTerm, with analysed ones among them
  request("t1569.002", { host: EAST }), // an FQDN restriction: never the west twin
  request("file_1", { host: "ws01" }), // a bare restriction: both FQDNs, unless dismissed
  request("user3", {
    from: new Date(BASE + 40_000).toISOString(),
    to: new Date(BASE + 90_000).toISOString(),
  }),
  request("srv-b", { host: "srv-b" }),
  request("nothing-anywhere"), // a lead
];

const POOL = Array.from({ length: 240 }, (_, i) => row(i));
const ANALYSED = new Set(["r4", "r13", "r22", "r31", "r40", "r58", "r130"]);

function paged(
  pool: readonly ForensicEvent[],
  size: number,
  perTerm: number,
  distinct?: ReadonlySet<string>,
) {
  const resolver = createSecondLookResolver(REQUESTS, ANALYSED, { perTerm }, distinct);
  for (let i = 0; i < pool.length; i += size) resolver.add(pool.slice(i, i + size));
  return resolver.finish();
}

const ids = (rs: SecondLookResolution[]) =>
  rs.map((r) => ({ matched: r.matchedEventIds, promotable: r.promotable.map((e) => e.id) }));

describe("the page-by-page second-look matcher (#3345)", () => {
  for (const perTerm of [1, 3, 12]) {
    for (const size of [1, 7, 50, POOL.length]) {
      it(`matches the whole-pool answer: perTerm ${perTerm}, pages of ${size}`, () => {
        expect(ids(paged(POOL, size, perTerm))).toEqual(
          ids(referenceResolve(REQUESTS, POOL, ANALYSED, perTerm)),
        );
      });
    }
  }

  it("honours the analyst's different-hosts decision for a bare restriction on every page split", () => {
    const distinct = new Set(["ws01"]);
    const expected = referenceResolve(REQUESTS, POOL, ANALYSED, 12, distinct);
    expect(ids(paged(POOL, 7, 12, distinct))).toEqual(ids(expected));
    // The decision changes the bare request's answer, so the case is actually exercised.
    expect(ids(expected)[2]).not.toEqual(ids(referenceResolve(REQUESTS, POOL, ANALYSED, 12))[2]);
  });

  it("keeps the earliest rows across equal timestamps in arrival order, undated rows last", () => {
    const same = new Date(BASE).toISOString();
    const pool = [
      { ...row(1), id: "u1", timestamp: "", description: "beacon" },
      { ...row(2), id: "t1", timestamp: same, description: "beacon" },
      { ...row(3), id: "t2", timestamp: same, description: "beacon" },
      { ...row(4), id: "u2", timestamp: "not-a-date", description: "beacon" },
      { ...row(5), id: "t3", timestamp: same, description: "beacon" },
    ];
    const resolver = createSecondLookResolver([request("beacon")], new Set(), { perTerm: 4 });
    for (const e of pool) resolver.add([e]);
    const [res] = resolver.finish();
    expect(res.matchedEventIds).toEqual(["t1", "t2", "t3", "u1"]);
    expect(res.promotable.map((e) => e.id)).toEqual(["t1", "t2", "t3", "u1"]);
  });

  it("finds a match on the last page, long after the first", () => {
    const resolver = createSecondLookResolver([request("evil.example.test")], new Set(), {});
    for (let page = 0; page < 20; page += 1) {
      const rows = Array.from({ length: 500 }, (_, i) => row(page * 500 + i));
      if (page === 19) rows[480] = { ...rows[480], description: "beacon to evil.example.test" };
      resolver.add(rows);
    }
    const [res] = resolver.finish();
    expect(res.matchedEventIds).toEqual(["r9980"]);
  });

  it("keeps at most perTerm promotable and perTerm analysed rows per request, however many match", () => {
    const resolver = createSecondLookResolver([request("mft entry")], new Set(["r2", "r3", "r5", "r7"]), {
      perTerm: 2,
    });
    for (let page = 0; page < 10; page += 1)
      resolver.add(Array.from({ length: 100 }, (_, i) => row(page * 100 + i)));
    const [res] = resolver.finish();
    expect(res.promotable).toHaveLength(2);
    expect(res.matchedEventIds).toHaveLength(4);
  });

  it("is still what resolveSecondLookRequests answers for a whole pool", () => {
    expect(ids(resolveSecondLookRequests(REQUESTS, POOL, ANALYSED, { perTerm: 5 }))).toEqual(
      ids(referenceResolve(REQUESTS, POOL, ANALYSED, 5)),
    );
  });
});
