// The synthesis strip's evidence mix (#4) names each selection class the model saw. Synthesis also
// records how many freshly promoted rows it showed (#1586), and that count must lead the line —
// "3 promoted · 24 anchors …" — or the analyst cannot see their promotion reached the model.
import { describe, it, expect } from "vitest";
import { readFile } from "node:fs/promises";

async function labels(): Promise<Record<string, string>> {
  const src = await readFile(new URL("../../../public/js/dashboard-narrative.js", import.meta.url), "utf8");
  const m = src.match(/const LABELS = (\{[\s\S]*?\});/);
  expect(m, "LABELS map not found in dashboard-narrative.js").not.toBeNull();
  // The map is flat `key: "label",` pairs, so read them in source order rather than evaluating it.
  return Object.fromEntries(Array.from(m![1].matchAll(/(\w+):\s*"([^"]*)"/g), (p) => [p[1], p[2]]));
}

// The same join the strip performs, over the map the file really ships.
const mix = (map: Record<string, string>, sc: Record<string, number>): string =>
  Object.keys(map)
    .filter((k) => (sc[k] || 0) > 0)
    .map((k) => `${sc[k]} ${map[k]}`)
    .join(" · ");

describe("evidence mix labels (#1586)", () => {
  it("lists promoted first", async () => {
    const map = await labels();
    expect(Object.keys(map)[0]).toBe("promoted");
    expect(map.promoted).toBe("promoted");
  });

  it("reads 'N promoted' ahead of the anchors", async () => {
    expect(mix(await labels(), { anchor: 24, promoted: 3, rare: 8 })).toBe(
      "3 promoted · 24 anchors · 8 rare",
    );
  });

  it("leaves promoted out when synthesis saw none", async () => {
    expect(mix(await labels(), { anchor: 24, promoted: 0 })).toBe("24 anchors");
  });

  it("names the reserved session-command seats (#1622)", async () => {
    expect(mix(await labels(), { anchor: 24, command: 3, anchor_context: 60 })).toBe(
      "24 anchors · 3 session commands · 60 context",
    );
  });

  it("names the reserved cloud-operation seats (#2585)", async () => {
    expect(mix(await labels(), { anchor: 24, operation: 5, spread: 9 })).toBe(
      "24 anchors · 5 cloud operations · 9 spread",
    );
  });

  it("names the reserved account-logon seats (#2014)", async () => {
    expect(mix(await labels(), { anchor: 24, command: 3, account: 8 })).toBe(
      "24 anchors · 3 session commands · 8 account logons",
    );
  });

  it("names the reserved busiest-period Medium seats (#3708)", async () => {
    expect(mix(await labels(), { anchor: 24, burst: 6 })).toBe("24 anchors · 6 busiest-period Medium");
  });

  it("names the reserved out-of-burst sign-in seats (#3733)", async () => {
    expect(mix(await labels(), { anchor: 24, signin: 4 })).toBe(
      "24 anchors · 4 sign-ins outside busiest period",
    );
  });

  it("names the seats for evidence no other row shows (#4294)", async () => {
    expect(mix(await labels(), { anchor: 24, kind: 12 })).toBe("24 anchors · 12 not otherwise shown");
  });
});
