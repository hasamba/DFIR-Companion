import { describe, it, expect } from "vitest";
import { launchedInTime, launchedOn, launchNote, latestPerHost } from "../../src/analysis/huntSettleTime.js";
import {
  buildCollectionInventory,
  emptySettledClasses,
  inventorySignature,
} from "../../src/analysis/collectionInventory.js";
import type { VeloHuntJob } from "../../src/analysis/veloHuntStore.js";

const EARLY = "2026-08-26T09:00:00.000Z";
const END = "2026-08-26T20:00:00.000Z";
const LATE = "2026-08-26T21:00:00.000Z";

describe("hunt launch time per host (#3204)", () => {
  it("stamps each reached host and keeps an unreadable time as unknown", () => {
    expect(launchedOn(["ws01", "ws02"], EARLY)).toEqual({ ws01: EARLY, ws02: EARLY });
    expect(launchedOn(["ws01"], "garbage")).toEqual({ ws01: "" });
    expect(launchedOn(["ws01"], undefined)).toEqual({ ws01: "" });
  });

  it("merges by the latest readable launch per host", () => {
    const a = { ws01: EARLY, ws02: LATE };
    const b = { ws01: LATE, ws02: "", ws03: EARLY };
    expect(latestPerHost(a, b)).toEqual({ ws01: LATE, ws02: LATE, ws03: EARLY });
    expect(latestPerHost({ ws01: "" }, { ws01: EARLY })).toEqual({ ws01: EARLY });
  });

  it("filters by the window end: at or after settles, before or unknown does not", () => {
    const at = { ws01: EARLY, ws02: END, ws03: LATE, ws04: "" };
    expect(["ws01", "ws02", "ws03", "ws04", "ws05"].map((h) => launchedInTime(at, h, END))).toEqual([
      false,
      true,
      true,
      false,
      false,
    ]);
    expect(launchedInTime(at, "ws01", undefined)).toBe(true);
    expect(launchedInTime(at, "ws01", "not a date")).toBe(true);
  });

  it("names one launch time or the range across hosts", () => {
    expect(launchNote({ ws01: EARLY })).toBe(`; launched ${EARLY}`);
    expect(launchNote({ ws01: LATE, ws02: EARLY })).toBe(`; latest launch per host from ${EARLY} to ${LATE}`);
    expect(launchNote({ ws01: "" })).toBe("");
  });

  it("emptySettledClasses applies the window end to the inventory's empty lines", () => {
    const job: VeloHuntJob = {
      bundleId: "b",
      bundleName: "B",
      artifacts: ["Windows.Forensics.Prefetch"],
      emptyArtifacts: ["Windows.Forensics.Prefetch"],
      huntId: "H.1",
      launchedAt: EARLY,
      waitMinutes: 5,
      collectAt: EARLY,
      status: "imported",
      reachedClients: [{ clientId: "C.1", hostname: "WS01", fqdn: "", os: "windows" }],
    };
    const inv = buildCollectionInventory({ events: [], hunts: [job] });
    expect([...emptySettledClasses(inv, "WS01")]).toEqual(["execution"]);
    expect([...emptySettledClasses(inv, "WS01", END)]).toEqual([]);
    expect(inv.hunts[0].detail).toContain(`launched ${EARLY}`);
  });

  it("adds the launch time to the skip-hash only for a job with an empty", () => {
    const base: VeloHuntJob = {
      bundleId: "b",
      bundleName: "B",
      artifacts: ["Windows.Forensics.Prefetch"],
      huntId: "H.1",
      launchedAt: EARLY,
      waitMinutes: 5,
      collectAt: EARLY,
      status: "imported",
    };
    const empty = { ...base, emptyArtifacts: ["Windows.Forensics.Prefetch"] };
    expect(inventorySignature([{ ...empty, launchedAt: LATE }])).not.toBe(inventorySignature([empty]));
    expect(inventorySignature([{ ...base, launchedAt: LATE }])).toBe(inventorySignature([base]));
  });
});
