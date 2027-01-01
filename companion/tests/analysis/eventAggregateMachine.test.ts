// Two machines never share a grouped row, whatever key the importer built (the shared rule in
// eventAggregate.ts). tests/guardrails/importLaws.test.ts asks the same of each import format.
import { describe, expect, it } from "vitest";
import { aggregateEvents, createEventAggregator, groupKeyOf } from "../../src/analysis/eventAggregate.js";
import type { MappedEvent } from "../../src/analysis/siemImport.js";

const row = (over: Partial<MappedEvent>): MappedEvent => ({
  timestamp: "2026-05-14T12:00:00.000Z",
  description: "Test alert",
  severity: "Medium",
  mitre: [],
  aggKey: "tool|rule",
  ...over,
});

describe("grouping keeps machines apart", () => {
  it("when the importer's key names no machine", () => {
    const { events } = aggregateEvents([row({ asset: "ACME-WS01" }), row({ asset: "ACME-WS02" })]);
    expect(events.map((e) => e.asset).sort()).toEqual(["ACME-WS01", "ACME-WS02"]);
  });

  it("when a length cap cut the machine's name in the key", () => {
    const long = `ACME-${"X".repeat(40)}`;
    const capped = (host: string) => `tool|${host.toLowerCase()}`.slice(0, 20);
    const rows = [`${long}1`, `${long}2`].map((asset) => row({ asset, aggKey: capped(asset) }));
    expect(aggregateEvents(rows).events).toHaveLength(2);
  });

  it("and still folds the same machine, in any letter case", () => {
    const { events } = aggregateEvents([row({ asset: "ACME-WS01" }), row({ asset: "acme-ws01" })]);
    expect(events.map((e) => e.count)).toEqual([2]);
  });

  it("leaves a key that names the machine as it was, and a flow two sensors saw as one row", () => {
    expect(groupKeyOf(row({ asset: "ACME-WS01", aggKey: "tool|acme-ws01|rule" }))).toBe(
      "tool|acme-ws01|rule",
    );
    const seen = (asset: string) => row({ asset, keyedWithoutAsset: true });
    expect(aggregateEvents([seen("sensor-a"), seen("sensor-b")]).events).toHaveLength(1);
  });

  it("does not take a short name inside another word for the machine", () => {
    const key = (asset: string) => groupKeyOf({ aggKey: "falco|webshell written|/var/www", asset });
    expect(key("web")).not.toBe(key("www2"));
    expect(key("web")).toContain("web|falco");
    expect(groupKeyOf({ aggKey: "falco|web|rule", asset: "WEB" })).toBe("falco|web|rule");
  });

  it("uses a budget's own keys as they are, so its row limit holds", () => {
    const agg = createEventAggregator({ finalKeys: true });
    for (const asset of ["ACME-WS01", "ACME-WS02"]) agg.add(row({ asset, aggKey: "budget|Low|*" }));
    expect(agg.finish().events).toHaveLength(1);
  });
});
