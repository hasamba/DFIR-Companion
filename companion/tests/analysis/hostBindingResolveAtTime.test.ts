import { describe, it, expect } from "vitest";
import {
  ipResolverFor,
  resolveAccountAtTime,
  resolveIpAtTime,
  type HostBinding,
  type HostBindingIndex,
} from "../../src/analysis/hostBinding.js";

// #3557: ipResolverFor (the searched lookup lateral direction uses) must return exactly what the linear
// filter returns — same bindings, same order — whatever the list's time spellings, sort order or the
// tolerance. resolveIpAtTime / resolveAccountAtTime stay the plain filter.
// Verbatim copy of the pre-#3557 resolver, the reference every case below is checked against.
function reference(
  list: readonly HostBinding[] | undefined,
  atTime: string,
  toleranceMs: number,
): HostBinding[] {
  if (!list) return [];
  const at = Date.parse(atTime);
  if (!Number.isFinite(at)) return [];
  return list.filter((b) => {
    const t = Date.parse(b.sampleTime);
    return Number.isFinite(t) && Math.abs(t - at) <= toleranceMs;
  });
}

let seed = 3557;
function rand(): number {
  seed = (seed * 1103515245 + 12345) % 2147483648;
  return seed / 2147483648;
}

const BASE = Date.UTC(2026, 0, 1);
function spell(ms: number, style: number): string {
  const iso = new Date(ms).toISOString();
  if (style === 0) return iso; // 2026-01-01T00:00:00.000Z
  if (style === 1) return iso.replace(".000Z", "Z"); // no millis when whole seconds
  if (style === 2)
    return new Date(ms + 2 * 3600_000)
      .toISOString()
      .replace("Z", "+02:00")
      .replace(/\.\d{3}/, ""); // wrong on purpose: offset re-spelled
  if (style === 3) return iso.replace("T", " ").replace("Z", ""); // local-time spelling
  return "not a time";
}

function binding(i: number, sampleTime: string): HostBinding {
  return { host: `WS-${i % 7}`, sampleTime, sourceKind: "logon-sample", evidenceEventId: `ev${i}` };
}

function makeList(n: number, styles: number[], sorted: boolean): HostBinding[] {
  const list = Array.from({ length: n }, (_, i) => {
    const ms = BASE + Math.floor((rand() * 6 * 3600_000) / 1000) * 1000 + (rand() < 0.3 ? 500 : 0);
    return binding(i, spell(ms, styles[Math.floor(rand() * styles.length)]));
  });
  return sorted ? list.sort((a, b) => a.sampleTime.localeCompare(b.sampleTime)) : list;
}

function index(list: HostBinding[]): HostBindingIndex {
  return { byIp: new Map([["10.0.0.5", list]]), byAccount: new Map([["corp\\alice", list]]) };
}

const TOLERANCES = [0, 1, 500, 59_999.5, 60_000, 3600_000, Infinity, -1, Number.NaN];

function checkAll(list: HostBinding[]): void {
  const idx = index(list);
  const probes = [
    ...list.slice(0, 20).map((b) => b.sampleTime),
    new Date(BASE - 1).toISOString(),
    new Date(BASE + 3 * 3600_000).toISOString(),
    new Date(BASE + 7 * 3600_000).toISOString(),
    "garbage",
  ];
  const resolve = ipResolverFor(idx);
  for (const at of probes) {
    for (const tol of TOLERANCES) {
      const want = reference(list, at, tol);
      const got = resolve("10.0.0.5", at, tol);
      expect(got).toEqual(want);
      got.forEach((b, i) => expect(b).toBe(want[i])); // the same binding objects, not copies
      expect(resolve(" 10.0.0.5 ", at, tol)).toEqual(want); // same canonical key
      expect(resolveIpAtTime(idx, "10.0.0.5", at, tol)).toEqual(want);
      expect(resolveAccountAtTime(idx, "CORP\\alice", at, tol)).toEqual(want);
    }
  }
}

describe("resolveIpAtTime / resolveAccountAtTime match the linear filter (#3557)", () => {
  it("sorted canonical ISO times", () => checkAll(makeList(400, [0], true)));
  it("mixed millisecond precision (lexical order is not time order)", () =>
    checkAll(makeList(400, [0, 1], true)));
  it("mixed offsets and local spellings", () => checkAll(makeList(400, [0, 1, 2, 3], true)));
  it("unparseable sample times are skipped", () => checkAll(makeList(300, [0, 1, 4], true)));
  it("an unsorted list keeps its own order", () => checkAll(makeList(300, [0, 1, 2], false)));
  it("duplicates and boundaries", () => {
    const t = (s: number) => new Date(BASE + s * 1000).toISOString();
    checkAll([0, 0, 1, 1, 1, 60, 60, 61, 3600, 3600].map((s, i) => binding(i, t(s))));
  });
  it("an empty list and a missing key", () => {
    const resolve = ipResolverFor(index([]));
    expect(resolve("10.0.0.5", new Date(BASE).toISOString(), 60_000)).toEqual([]);
    expect(resolve("10.9.9.9", new Date(BASE).toISOString(), 60_000)).toEqual([]);
  });
  it("the plain resolver still sees a list edited in place after a lookup", () => {
    const t = (s: number) => new Date(BASE + s * 1000).toISOString();
    const list = [0, 10, 20].map((s, i) => binding(i, t(s)));
    const idx = index(list);
    expect(resolveIpAtTime(idx, "10.0.0.5", t(10), 0)).toEqual([list[1]]);
    list[1] = binding(7, t(15));
    expect(resolveIpAtTime(idx, "10.0.0.5", t(10), 0)).toEqual([]);
    expect(resolveIpAtTime(idx, "10.0.0.5", t(15), 0)).toEqual([list[1]]);
  });
});
