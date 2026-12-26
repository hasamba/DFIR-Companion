import { describe, it, expect } from "vitest";
import {
  correlateStorageKeyToRead,
  STORAGE_KEY_JOINS_MAX,
} from "../../src/analysis/azureStorageKeyToRead.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";

let seq = 0;
const at = (hOffset: number) =>
  new Date(Date.parse("2024-05-14T12:00:00Z") + hOffset * 3_600_000).toISOString();

function listing(
  over: {
    time?: number;
    account?: string;
    outcome?: string;
    /** A folded row: how many records, and the hour of the last one. */
    count?: number;
    last?: number;
    /** The hours of the listings, as an import since #4175 stores them. */
    times?: number[];
  } = {},
): ForensicEvent {
  return {
    id: `l${++seq}`,
    timestamp: at(over.time ?? 0),
    ...(over.last !== undefined ? { endTimestamp: at(over.last) } : {}),
    ...(over.count !== undefined ? { count: over.count } : {}),
    description: "Azure storageAccounts/listKeys/action",
    severity: "High",
    mitreTechniques: ["T1552.001"],
    relatedFindingIds: [],
    sourceScreenshots: [],
    canonical: {
      event: { category: "cloud", type: "storage-key-list", outcome: over.outcome ?? "success" },
      cloud: {
        resource: `/subscriptions/x/resourceGroups/rg/providers/Microsoft.Storage/storageAccounts/${over.account ?? "acct1"}`,
      },
      ...(over.times ? { storageKeyListings: { times: over.times.map((h) => Date.parse(at(h))) } } : {}),
    },
  } as unknown as ForensicEvent;
}

function read(
  over: {
    time?: number;
    account?: string;
    mechanism?: string;
    outcome?: string;
    count?: number;
    text?: string;
    mappingVersion?: string;
  } = {},
): ForensicEvent {
  return {
    id: `r${++seq}`,
    timestamp: at(over.time ?? 0),
    description: `Azure Storage ${over.text ?? "GetBlob (StorageRead)"}`,
    severity: "Low",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...(over.count !== undefined ? { count: over.count } : {}),
    canonical: {
      event: { category: "cloud", type: "storage-object-op", outcome: over.outcome ?? "success" },
      cloud: { resource: `${over.account ?? "acct1"}/cont1/obj1` },
      authentication: { mechanism: over.mechanism ?? "account-key" },
      ...(over.mappingVersion ? { producer: { mappingVersion: over.mappingVersion } } : {}),
    },
  } as unknown as ForensicEvent;
}

/** The "Storage account-key use" row of one import (#4155): exact 1 ms buckets at the given hours. */
function use(buckets: [hour: number, reads: number, writes: number, deletes: number][]): ForensicEvent {
  const dated = buckets.map(([hour, ...n]) => [Date.parse(at(hour)), ...n]);
  return {
    id: `u${++seq}`,
    timestamp: at(buckets[0][0]),
    description: "Storage account-key use on acct1",
    severity: "Low",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    canonical: {
      event: { category: "cloud", type: "storage-key-use", outcome: "success" },
      cloud: { resource: "acct1" },
      storageKeyUse: { account: "acct1", width: 1, buckets: dated, undated: 0 },
    },
  } as unknown as ForensicEvent;
}

describe("correlateStorageKeyToRead", () => {
  it("joins a listing to a later account-key read on the same account", () => {
    const events = [listing({ time: 0 }), read({ time: 2 })];
    const out = correlateStorageKeyToRead(events);
    const join = out.find((e) => e.description.includes("Storage key listed"));
    expect(join).toBeDefined();
    expect(join!.description).toContain("acct1");
    expect(join!.description).toContain("temporal coexistence only");
    expect(join!.description).toContain("never proof the same actor used the listed key");
  });

  // Codex review (P2): a matched read row can itself be a cloudBulkRead-aggregated group (count
  // > 1). The join must report the real read count, not the number of distinct rows.
  it("sums each matched read's own count, not just the number of matched rows", () => {
    const events = [listing({ time: 0 }), read({ time: 2, count: 100 })];
    const out = correlateStorageKeyToRead(events);
    const join = out.find((e) => e.description.includes("Storage key listed"))!;
    expect(join.description).toContain("100 account-key-authenticated");
    expect(join.count).toBe(100);
  });

  it("does not fire when there is no matching read", () => {
    const events = [listing({ time: 0 })];
    const out = correlateStorageKeyToRead(events);
    expect(out.some((e) => e.description.includes("Storage key listed"))).toBe(false);
    expect(out).toEqual(events); // untouched — the existing High listKeys row stands alone
  });

  it("does not join a read to a DIFFERENT account's listing", () => {
    const events = [listing({ time: 0, account: "acct1" }), read({ time: 2, account: "acct2" })];
    const out = correlateStorageKeyToRead(events);
    expect(out.some((e) => e.description.includes("Storage key listed"))).toBe(false);
  });

  it("does not join a failed listing attempt", () => {
    const events = [listing({ time: 0, outcome: "failure" }), read({ time: 2 })];
    const out = correlateStorageKeyToRead(events);
    expect(out.some((e) => e.description.includes("Storage key listed"))).toBe(false);
  });

  it("does not join a non-account-key read (OAuth reads say nothing about a listed key)", () => {
    const events = [listing({ time: 0 }), read({ time: 2, mechanism: "oauth" })];
    const out = correlateStorageKeyToRead(events);
    expect(out.some((e) => e.description.includes("Storage key listed"))).toBe(false);
  });

  it("does not join a read outside the default 24h window", () => {
    const events = [listing({ time: 0 }), read({ time: 30 })];
    const out = correlateStorageKeyToRead(events);
    expect(out.some((e) => e.description.includes("Storage key listed"))).toBe(false);
  });

  it("a read joins only the NEAREST preceding listing when two overlap", () => {
    const events = [listing({ time: 0 }), listing({ time: 5 }), read({ time: 6 })];
    const out = correlateStorageKeyToRead(events);
    const joins = out.filter((e) => e.description.includes("Storage key listed"));
    expect(joins).toHaveLength(1);
    expect(joins[0].timestamp).toBe(at(5)); // the nearer listing, not the one at t=0
  });

  // #4155: a case imported before the use rows has only its operation rows, split by their category.
  it("splits the rows of an earlier import by class and says the numbers can be incomplete", () => {
    const out = correlateStorageKeyToRead([
      listing({ time: 0 }),
      read({ time: 1, count: 3 }),
      read({ time: 2, count: 4, text: "PutBlob (StorageWrite)" }),
      read({ time: 3, text: "DeleteBlob (StorageDelete)" }),
    ]);
    const join = out.find((e) => e.description.includes("Storage key listed"))!;
    expect(join.description).toContain("3 account-key-authenticated read(s), 4 write(s) and 1 delete(s)");
    expect(join.description).toContain("counted from the kept rows of an earlier import");
    expect(join.count).toBe(8);
  });

  it("adds an earlier import to a new one, and does not count a new import's rows twice", () => {
    const out = correlateStorageKeyToRead([
      listing({ time: 0 }),
      read({ time: 1, count: 3 }),
      use([
        [2, 5, 0, 0],
        [3, 0, 7, 0],
      ]),
      read({ time: 2, count: 5, mappingVersion: "azure-storage-log-v2" }),
    ]);
    const join = out.find((e) => e.description.includes("Storage key listed"))!;
    expect(join.description).toContain("8 account-key-authenticated read(s), 7 write(s) and 0 delete(s)");
    expect(join.description).toContain("counted from the kept rows of an earlier import");
  });

  // #4175: a row folded before the listing times were stored knows its first and last one only.
  it("covers the last listing of an old folded row and says the others are not known", () => {
    const out = correlateStorageKeyToRead([listing({ time: 0, last: 72, count: 3 }), use([[73, 2, 0, 0]])]);
    const join = out.find((e) => e.description.includes("Storage key listed"))!;
    expect(join.description).toContain("2 account-key read(s)");
    expect(join.description).toContain("only the first and the last listing time are known");
  });

  it("does not say so of a row that stores its times, or of one call's records", () => {
    const stored = listing({ time: 0, last: 72, count: 3, times: [0, 30, 72] });
    const oneCall = listing({ time: 0, last: 0.001, count: 3 });
    for (const l of [stored, oneCall]) {
      const out = correlateStorageKeyToRead([l, use([[1, 2, 0, 0]])]);
      const join = out.find((e) => e.description.includes("Storage key listed"))!;
      expect(join.description).not.toContain("listing time are known");
    }
  });

  it("cuts nothing from the longest text: every note, a range in each number, the longest account name", () => {
    const account = "stsynbackupsarchive00001";
    const width = 3_600_000;
    const start = Math.floor(Date.parse(at(0)) / width);
    const busy = use([[1, 0, 0, 0]]);
    busy.canonical!.storageKeyUse = {
      account,
      width: width * 2,
      buckets: Array.from({ length: 60 }, (_, i) => [Math.floor(start / 2) + i, 99_999, 99_999, 99_999]),
      undated: 99_999,
      from: Date.parse(at(1)),
      to: Date.parse(at(90)),
    };
    const out = correlateStorageKeyToRead([
      listing({ time: 0, last: 72, count: 3, account }),
      listing({ time: 1, account }),
      read({ time: 73, account }),
      busy,
    ]);
    const text = out.find((e) => e.description.includes("more than once"))!.description;
    expect(text).toMatch(/\d–\d+ account-key read/);
    expect(text).toContain("or before the next listing on another row");
    expect(text.match(/ \[/g)).toHaveLength(4);
    expect(text).toMatch(/99999 operation\(s\) with no readable time are not counted\]$/);
  });

  it("counts a wide bucket that touches several windows of one row once", () => {
    const width = 100 * 3_600_000;
    const wide = use([[1, 0, 0, 0]]);
    wide.canonical!.storageKeyUse = {
      account: "acct1",
      width,
      buckets: [[Math.floor(Date.parse(at(0)) / width) + 1, 7, 0, 0]],
      undated: 0,
    };
    const times = Array.from({ length: 6 }, (_, i) => i * 40);
    const out = correlateStorageKeyToRead([listing({ time: 0, last: 200, count: 6, times }), wide]);
    const join = out.find((e) => e.description.includes("Storage key listed"))!;
    expect(join.description).toContain("0–7 account-key read(s)");
    expect(join.count).toBe(7);
  });

  it("gives two callers whose first listings share one time a row each", () => {
    const out = correlateStorageKeyToRead([
      listing({ time: 0, last: 100, count: 2, times: [0, 100] }),
      listing({ time: 0, last: 50, count: 2, times: [0, 50] }),
      use([
        [51, 1, 0, 0],
        [101, 0, 1, 0],
      ]),
    ]);
    const joins = out.filter((e) => e.description.includes("Storage key listed"));
    expect(joins).toHaveLength(2);
    expect(new Set(joins.map((e) => e.id)).size).toBe(2);
    expect(correlateStorageKeyToRead(out)).toHaveLength(out.length);
  });

  it("caps total joins and discloses the overflow", () => {
    const events: ForensicEvent[] = [];
    for (let i = 0; i < STORAGE_KEY_JOINS_MAX + 3; i++) {
      events.push(listing({ time: i * 48, account: `acct-${i}` }));
      events.push(read({ time: i * 48 + 1, account: `acct-${i}` }));
    }
    const out = correlateStorageKeyToRead(events);
    const joins = out.filter((e) => e.description.includes("Storage key listed"));
    expect(joins.length).toBe(STORAGE_KEY_JOINS_MAX);
    expect(out.some((e) => e.description.includes("further storage key"))).toBe(true);
  });

  // #4224: a row of an earlier merge that is no longer true goes; one that cannot be made again stays.
  const joined = (events: ForensicEvent[]) => events.filter((e) => e.id.startsWith("storage-key-to-read|"));

  it("removes a row whose operations moved to a nearer listing", () => {
    const first = correlateStorageKeyToRead([listing({ time: 0 }), use([[2, 2, 0, 0]])]);
    expect(joined(first).map((e) => e.timestamp)).toEqual([at(0)]);
    const next = correlateStorageKeyToRead([...first, listing({ time: 1 })]);
    expect(joined(next).map((e) => [e.timestamp, e.count])).toEqual([[at(1), 2]]);
  });

  it("replaces the row of a listing row that now starts earlier", () => {
    const operations = use([[2, 2, 0, 0]]);
    const first = correlateStorageKeyToRead([listing({ time: 0 }), operations]);
    const next = correlateStorageKeyToRead([
      ...joined(first),
      operations,
      listing({ time: -5, last: 0, count: 2, times: [-5, 0] }),
    ]);
    expect(joined(next).map((e) => [e.timestamp, e.count])).toEqual([[at(-5), 2]]);
  });

  it("keeps a row it cannot make again when an unrelated later listing, or another account, joins", () => {
    // The writes of an import from before the use rows have left the timeline, so only the row holds them.
    const [old] = joined(
      correlateStorageKeyToRead([
        listing({ time: 0 }),
        read({ time: 2, count: 90, text: "PutBlob (StorageWrite)" }),
      ]),
    );
    const next = correlateStorageKeyToRead([
      listing({ time: 0 }),
      old,
      listing({ time: 120 }),
      read({ time: 121 }),
      listing({ time: 1, account: "acct2" }),
      read({ time: 2, account: "acct2" }),
    ]);
    expect(joined(next)).toHaveLength(3);
    expect(joined(next)).toContainEqual(old);
  });

  // #4240: the older row covers the time after each of its listings, not only after the first.
  describe("a row that covers several listings (#4240)", () => {
    const operation = use([[50, 1, 0, 0]]);
    const nearer = listing({ time: 49 });
    const daysApart = listing({ time: 0, last: 48, count: 2, times: [0, 48] });

    it.each([
      ["stored listing times", daysApart, daysApart],
      ["first and last time only", listing({ last: 48, count: 2 }), listing({ last: 48, count: 2 })],
      [
        "a listing row that now starts earlier",
        daysApart,
        listing({ time: -5, last: 48, count: 3, times: [-5, 0, 48] }),
      ],
    ])("removes it when its operations moved after a later listing: %s", (_name, before, now) => {
      const old = joined(correlateStorageKeyToRead([before, operation]));
      expect(old.map((e) => [e.timestamp, e.count])).toEqual([[at(0), 1]]);
      expect(old[0].description).toContain("more than once");
      const next = correlateStorageKeyToRead([...old, now, operation, nearer]);
      expect(joined(next).map((e) => [e.timestamp, e.count])).toEqual([[at(49), 1]]);
    });

    // v0.51.0 counted only after the first listing, and its operations may have left the timeline.
    it.each([
      [48, 49],
      [240, 100],
    ])("keeps a row of v0.51.0 (listings 0 and %i h) when another caller lists at %i h", (last, other) => {
      const old: ForensicEvent = {
        id: `storage-key-to-read|acct1|${at(0)}`,
        timestamp: at(0),
        description:
          `Storage key listed for acct1 at ${at(0)}; 90 account-key-authenticated read(s) occurred on the ` +
          "same account within 24h after — temporal coexistence only, never proof the same actor used the listed key",
        severity: "Medium",
        mitreTechniques: ["T1552.001"],
        relatedFindingIds: [],
        sourceScreenshots: [],
        count: 90,
      };
      const next = correlateStorageKeyToRead([
        old,
        listing({ time: 0, last, count: 2, times: [0, last] }),
        listing({ time: other }),
        use([[other + 1, 1, 0, 0]]),
      ]);
      expect(joined(next)).toHaveLength(2);
      expect(joined(next)).toContainEqual(old);
    });
  });

  it("keeps the limit, and one line for the rest, over two passes", () => {
    const pair = (hour: number, account: string) => [
      listing({ time: hour, account }),
      read({ time: hour + 1, account }),
    ];
    const total = STORAGE_KEY_JOINS_MAX + 2;
    const all = Array.from({ length: total }, (_, i) => pair(i * 48, `acct-${i}`));
    // The second import brings the two earliest listings, which push the two latest past the limit.
    const first = correlateStorageKeyToRead(all.slice(2).flat());
    expect(joined(first)).toHaveLength(STORAGE_KEY_JOINS_MAX);
    const next = correlateStorageKeyToRead([...first, ...all.slice(0, 2).flat()]);
    expect(joined(next)).toHaveLength(STORAGE_KEY_JOINS_MAX);
    const omitted = next.filter((e) => e.id === "storage-key-to-read-omitted");
    expect(omitted.map((e) => e.description)).toEqual([expect.stringMatching(/^2 further storage key/)]);
    // Back under the limit: the line about hidden rows goes too.
    const fewer = correlateStorageKeyToRead([...omitted, ...all[0]]);
    expect(fewer.some((e) => e.id === "storage-key-to-read-omitted")).toBe(false);
  });
});
