import { describe, it, expect } from "vitest";
import { aggregateEvents, capEvents } from "../../src/analysis/eventAggregate.js";
import type { MappedEvent } from "../../src/analysis/siemImport.js";
import type { Severity } from "../../src/analysis/stateTypes.js";

// When an import has more rows than its limit, rows of equal grade and count used to be kept
// earliest-first, so an attack late in a long export lost all of its lesser rows. They are now kept
// by how close they are in time to the import's own High and Critical rows.

const day = (d: number, hour = 0): string => new Date(Date.UTC(2026, 0, d, hour)).toISOString();

function row(name: string, severity: Severity, timestamp: string): MappedEvent {
  return { timestamp, description: name, severity, mitre: [], aggKey: name };
}

const names = (rows: MappedEvent[], maxEvents: number): string[] =>
  aggregateEvents(rows, { maxEvents })
    .events.map((e) => e.description)
    .sort();

describe("which rows survive the import row limit", () => {
  it("keeps the Low rows nearest in time to a High row, before or after it", () => {
    const rows = [
      row("day1", "Low", day(1)),
      row("day2", "Low", day(2)),
      row("just before", "Low", day(20, 11)),
      row("alert", "High", day(20, 12)),
      row("just after", "Low", day(20, 13)),
      row("day28", "Low", day(28)),
    ];
    expect(names(rows, 3)).toEqual(["alert", "just after", "just before"]);
  });

  it("shares the room between several High rows", () => {
    const rows = [
      row("first alert", "High", day(5)),
      row("second alert", "Critical", day(25)),
      ...[1, 2, 3, 4].map((h) => row(`first+${h}`, "Low", day(5, h))),
      ...[1, 2, 3, 4].map((h) => row(`second+${h}`, "Low", day(25, h))),
    ];
    expect(names(rows, 6)).toEqual([
      "first alert",
      "first+1",
      "first+2",
      "second alert",
      "second+1",
      "second+2",
    ]);
  });

  it("still puts the grade first: a distant Medium row outranks a near Low one", () => {
    const rows = [
      row("near low", "Low", day(20, 1)),
      row("far medium", "Medium", day(1)),
      row("alert", "High", day(20)),
    ];
    expect(names(rows, 2)).toEqual(["alert", "far medium"]);
  });

  it("keeps the earliest rows, as before, when nothing is graded High", () => {
    const rows = [row("c", "Low", day(3)), row("a", "Low", day(1)), row("b", "Medium", day(9))];
    expect(names(rows, 2)).toEqual(["a", "b"]);
  });

  it("keeps the newest Info rows, as before, whatever else is in the import", () => {
    const rows = [
      row("alert", "High", day(1)),
      row("near info", "Info", day(1, 1)),
      row("newest info", "Info", day(9)),
    ];
    expect(names(rows, 2)).toEqual(["alert", "newest info"]);
  });

  it("keeps an importer's own undated summary row", () => {
    const rows = [
      row("alert", "High", day(5)),
      row("near", "Low", day(5, 1)),
      row("nearer", "Low", day(5, 0)),
      row("summary: 40 more files skipped", "Low", ""),
    ];
    expect(names(rows, 2)).toEqual(["alert", "summary: 40 more files skipped"]);
  });

  it("reads a High row that carries no usable time without dropping the others", () => {
    const rows = [row("undated alert", "High", ""), row("a", "Low", day(1)), row("b", "Low", day(2))];
    expect(names(rows, 2)).toEqual(["a", "undated alert"]);
  });

  it("anchors a grouped High row on the time it was High, not on the group's first, harmless time", () => {
    const grouped = (severity: Severity, timestamp: string): MappedEvent => ({
      ...row(`grouped ${severity}`, severity, timestamp),
      aggKey: "grouped",
    });
    const rows = [
      grouped("Low", day(1, 8)),
      grouped("High", day(1, 20)),
      row("beside the harmless one", "Low", day(1, 9)),
      row("beside the alert", "Low", day(1, 21)),
    ];
    expect(names(rows, 2)).toEqual(["beside the alert", "grouped High"]);
  });

  it("cuts a joined list the same way", () => {
    const rows = [row("day1", "Low", day(1)), row("near", "Low", day(20, 1)), row("alert", "High", day(20))];
    const { events } = aggregateEvents(rows, { maxEvents: 10 });
    expect(
      capEvents(events, 2)
        .map((e) => e.description)
        .sort(),
    ).toEqual(["alert", "near"]);
  });
});
