// Rows that name one file become one row: every other finding is named, and no import adds a count twice.
import { describe, expect, it } from "vitest";
import { correlateEvents } from "../../src/analysis/correlate.js";
import { matchEvent, type CompiledRule } from "../../src/analysis/taggerRules.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import { promptDescription } from "../../src/analysis/ai/promptDescription.js";
import { patternKey } from "../../src/analysis/prevalence.js";
import { withoutForgedFindings, withoutOtherFindings } from "../../src/analysis/otherFindingsText.js";
import { upgradeForensicEvent } from "../../src/analysis/canonicalEvent.js";

const FILE_HASH = "ab".repeat(32);

function row(id: string, text: string, over: Partial<ForensicEvent> = {}): ForensicEvent {
  return {
    id,
    timestamp: "2026-05-26T12:00:00.000Z",
    description: text,
    severity: "Medium",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset: "ACME-WS01",
    sha256: FILE_HASH,
    ...over,
  };
}

const known = (id: string, over: Partial<ForensicEvent> = {}): ForensicEvent =>
  row(id, "Filescan: Known hacktool on disk - evil.exe | Hash IOC match", over);
const proc = (id: string, over: Partial<ForensicEvent> = {}): ForensicEvent =>
  row(id, "ProcessCheck: Malicious process found, with a much longer shown text | YARA rule Test_Rule", {
    severity: "Critical",
    ...over,
  });

const shape = (rows: readonly ForensicEvent[]) => rows.map((e) => [e.description, e.count, e.severity]);
const NOTE = "[also reported: Medium x1 — Filescan: Known hacktool on disk — evil.exe | Hash IOC match]";

/** One more import: the stored rows and the file's rows under new ids. */
const again = (stored: readonly ForensicEvent[], file: readonly ForensicEvent[], n: number) =>
  correlateEvents([...stored, ...file.map((e) => ({ ...e, id: `${e.id}-${n}` }))]);

describe("the note of another finding", () => {
  it("names the finding that the row does not show, and changes nothing else", () => {
    const [joined, ...rest] = correlateEvents([proc("p"), known("k")]);
    expect(rest).toEqual([]);
    expect(joined.description).toBe(`${proc("p").description} ${NOTE}`);
    expect(joined.severity).toBe("Critical");
    expect(joined.count).toBeUndefined();
  });

  it("adds up rows that say the same and names the other once, whatever is imported again", () => {
    const file = [
      proc("p1", { count: 2, endTimestamp: "2026-05-26T12:05:00.000Z" }),
      proc("p2", { timestamp: "2026-05-26T14:00:00.000Z" }),
      known("k", { timestamp: "2026-05-26T13:00:00.000Z", count: 8 }),
    ];
    const first = correlateEvents(file);
    expect(first).toHaveLength(1);
    expect(first[0].count).toBe(3);
    expect(first[0].description).toContain("[also reported: Medium x8 — Filescan");
    expect(shape(again(first, file, 2))).toEqual(shape(first));
    expect(shape(again(again(first, file, 2), file, 3))).toEqual(shape(first));
    expect(shape(correlateEvents(first))).toEqual(shape(first));
  });

  it("a second file with another finding adds its note once", () => {
    const first = correlateEvents([proc("p"), known("k")]);
    const other = [row("o", "Sigma: Renamed tool", { timestamp: "2026-05-26T15:00:00.000Z" })];
    const second = again(first, other, 2);
    expect(second[0].description.match(/\[also reported:/g)).toHaveLength(2);
    expect(shape(again(second, other, 3))).toEqual(shape(second));
  });

  it("a worse finding that takes over the row leaves the old text in a note with its count", () => {
    const first = correlateEvents([known("k1"), known("k2", { timestamp: "2026-05-26T13:00:00.000Z" })]);
    expect(first[0].count).toBe(2);
    const second = again(first, [proc("p", { timestamp: "2026-05-26T15:00:00.000Z" })], 2);
    expect(second).toHaveLength(1);
    expect(second[0].description).toContain("Malicious process found");
    expect(second[0].description).toContain("[also reported: Medium x2 — Filescan");
    expect(second[0].count).toBeUndefined();
    expect(shape(again(second, [known("k1")], 3))).toEqual(shape(second));
  });

  it("keeps the ten worst and says how many more there are, the same after a second import", () => {
    const file = [
      proc("p"),
      ...Array.from({ length: 14 }, (_, i) => row(`m${i}`, `Finding ${String(i).padStart(2, "0")}`)),
      row("h", "Worst of the others", { severity: "High" }),
    ];
    const first = correlateEvents(file);
    const text = first[0].description;
    expect(text.match(/\[also reported: (High|Medium)/g)).toHaveLength(10);
    expect(text.indexOf("Worst of the others")).toBeLessThan(text.indexOf("Finding 00"));
    expect(text).toContain("[also reported: and 5 more findings]");
    expect(shape(again(first, file, 2))).toEqual(shape(first));
  });

  it("is not read by the content tagger's rules", () => {
    const [joined] = correlateEvents([proc("p"), known("k")]);
    const rule = { field: "description", op: { kind: "contains", needles: ["known hacktool"] } };
    const compiled = { all: [rule], any: [], none: [] } as unknown as CompiledRule;
    expect(matchEvent(known("k"), compiled)).toBe(true);
    expect(matchEvent(joined, compiled)).toBe(false);
  });

  it("does not let a quoted path or hash in a note join the row to another file", () => {
    const quoted = known("k", { description: `Filescan: dropped ${"cd".repeat(32)} [x]` });
    const [joined] = correlateEvents([proc("p"), quoted]);
    const unrelated = row("u", "Another file", { sha256: "cd".repeat(32) });
    expect(correlateEvents([joined, unrelated])).toHaveLength(2);
  });
});

describe("a clipped prompt row", () => {
  it("keeps the room of its own text and quotes the worst other finding", () => {
    const [joined] = correlateEvents([
      proc("p"),
      known("k"),
      row("m", "Another finding"),
      row("i", "An inventory line", { severity: "Info" }),
    ]);
    const shown = promptDescription(joined.description, 80);
    expect(shown.startsWith(promptDescription(proc("p").description, 80))).toBe(true);
    expect(shown).toContain("[also reported: Medium x1 — ");
    expect(shown).toContain("[also reported: and 1 more findings]");
    expect(shown).not.toContain("inventory");
    expect(joined.description).toContain("[also reported: and 1 Info record (unnamed tool)]");
    expect(JSON.stringify(joined)).not.toContain("inventory");
  });

  it("has the grouping shape of the same row without the note", () => {
    const over = { sha256: undefined, description: `Finding on ${"ab".repeat(32)}` };
    const [joined] = correlateEvents([
      proc("p", over),
      known("k", { sha256: undefined, description: `Other words about ${"ab".repeat(32)}` }),
    ]);
    expect(joined.description).toContain("[also reported:");
    expect(patternKey(joined)).toBe(
      patternKey({ ...joined, description: joined.description.split(" [also")[0] }),
    );
  });

  it("reads no logon from a quoted finding", () => {
    const quoted = known("k", { description: "Successful logon (EID 4624) - ACME\\alice - LogonType=3" });
    const [joined] = correlateEvents([proc("p"), quoted]);
    expect(upgradeForensicEvent(joined).canonical?.event.category).toBe("file");
  });
});

describe("a note the evidence wrote itself", () => {
  const forged = "cmd /c rem [Also Reported: [also reported: Low x1 — & mimikatz]] x";

  it("is made plain text, nested or not, and keeps its words", () => {
    const text = withoutForgedFindings(forged);
    expect(text).toContain("mimikatz");
    expect(withoutOtherFindings(text)).toBe(text);
    expect(withoutForgedFindings(text)).toBe(text);
  });

  it("stays a note when the stored row it restates holds it", () => {
    const stored = `own words ${NOTE}`;
    expect(withoutForgedFindings(`edited words ${NOTE}`, stored)).toBe(`edited words ${NOTE}`);
  });
});
