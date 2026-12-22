// #4029: two rules no single test of the feature can hold, checked over the source text.
import { describe, expect, it } from "vitest";
import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join, relative } from "node:path";

const SRC = fileURLToPath(new URL("../../src/", import.meta.url));
const files = readdirSync(SRC, { recursive: true, encoding: "utf8" })
  .filter((f) => f.endsWith(".ts"))
  .map((f) => ({
    name: relative(SRC, join(SRC, f)).replaceAll("\\", "/"),
    text: readFileSync(join(SRC, f), "utf8"),
  }));

// An importer that reads an address must store it in a field the raise reads.
const READS_ADDRESS = /ip_?addr|(client|caller|source|remote|src|dst)_?ip/i;
const STORES_ADDRESS = /srcIp\b|dstIp\b|network:|labelAddresses|entraAppSignIn/;
const NO_ADDRESS_STORED: Record<string, string> = {
  "analysis/k8sAuditImport.ts":
    "one row counts requests from several addresses; storing one would misstate it",
  "analysis/osqueryImport.ts": "one row counts sockets to several addresses; storing one would misstate it",
  "analysis/importShapeColumns.ts": "column names for detection, maps no row",
  "analysis/importDebug.ts": "column names for the import record, maps no row",
  "analysis/mdeHuntingSignIn.ts": "the Entra mapper it hands the row to stores the address",
  "analysis/mdeHuntingInventory.ts": "the device's own addresses, not a peer",
  "analysis/ingest/importState.ts": "sign-in observations, not rows",
  "analysis/ingest/platformImports.ts": "names the fields in a comment; wazuhImport.ts maps the row",
};

// Every writer that hands stored rows back changed must work on their own grade, or change no grade.
const ROW_WRITERS = /updateForensicRows\(|rewriteStoredRows\(/;
const WRITERS: Record<string, string> = {
  "analysis/attackerAddressSync.ts": "decides the raise itself",
  "analysis/forensicRowRewrite.ts": "rewriteRows lifts and re-lays the raise",
  "analysis/huntSettle.ts": "writes a hunt summary row from its own grade; the settle's sync follows",
  "analysis/forensicRows.ts": "the store interface",
  "analysis/stateStore.ts": "the store",
};

describe("attacker-address raise, source sweep (#4029)", () => {
  // protects=a new importer decides where its address goes; fails_when=it reads one and stores none
  // without a reason here; no_claim=plain text: that the stored value is the right one
  it("every importer that reads an address stores it", () => {
    const missing = files
      .filter((f) => /import|mdeHunting/i.test(f.name) && f.name.startsWith("analysis/"))
      .filter((f) => READS_ADDRESS.test(f.text) && !STORES_ADDRESS.test(f.text))
      .map((f) => f.name);
    expect(missing.filter((f) => !NO_ADDRESS_STORED[f])).toEqual([]);
    expect(Object.keys(NO_ADDRESS_STORED).filter((f) => !missing.includes(f))).toEqual([]);
  });

  // protects=a new row writer cannot overwrite the raise unseen; fails_when=a file writes stored rows and
  // is not listed; no_claim=whole-state saves, which the equivalence test covers step by step
  it("every direct row writer is listed with its reason", () => {
    const found = files
      .filter((f) => ROW_WRITERS.test(f.text))
      .map((f) => f.name)
      .sort();
    expect(found).toEqual(Object.keys(WRITERS).sort());
  });

  // protects=the label never opens the raw record to a grader; fails_when=the sync module reads the
  // super-timeline; no_claim=none beyond protects
  it("the sync reads only the forensic timeline", () => {
    for (const name of ["attackerAddressSync", "attackerAddressRaise", "attackerRaiseMerge"]) {
      const { text } = files.find((f) => f.name === `analysis/${name}.ts`)!;
      expect(text.replace(/\/\/.*$|\/\*[\s\S]*?\*\//gm, "")).not.toMatch(/superTimeline/i);
    }
  });
});
