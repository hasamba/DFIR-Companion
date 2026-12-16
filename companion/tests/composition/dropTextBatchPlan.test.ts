import { describe, expect, it } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import {
  DROP_BATCH_FILE_MAX_BYTES,
  planDropWork,
  type DropSniff,
  type DropWorkItem,
} from "../../src/composition/dropBatchPlan.js";
import { readsAsWholeText, sniffDropTextFile } from "../../src/composition/dropTextSniff.js";
import { WINLOG_MIN } from "../../src/composition/dropStreamed.js";
import type { DropFileStat } from "../../src/analysis/dropScan.js";

// #3676 — the drop folder's TEXT batches: a contiguous run of small uncompressed files of one
// text-batch kind (Defender advanced hunting, SIEM, GCP / Azure activity) with one declared host.
// A text run and a gzip CloudTrail run never share a batch, and only a file the one-at-a-time path
// would read whole as text may join one.

const file = (relpath: string, size = 2048): DropFileStat => ({ relpath, size, mtimeMs: 1 });
const text = (kind: string, assetHost = ""): DropSniff => ({ kind, gzip: false, mode: "text", assetHost });
const aws: DropSniff = { kind: "aws", gzip: true, assetHost: "" };

const shape = (work: DropWorkItem[]): string[] =>
  work.map((w) =>
    w.type === "batch" ? `${w.mode}:${w.files.map((f) => f.relpath).join(",")}` : `solo:${w.file.relpath}`,
  );

describe("drop text batch plan (#3676)", () => {
  it("batches a run of small text files of one kind; another kind or a gzip run breaks it", () => {
    const files = ["a.jsonl", "b.jsonl", "c.json", "d.json", "e.json.gz", "f.json.gz", "g.jsonl"].map((r) =>
      file(r),
    );
    const sniffs = new Map<string, DropSniff>([
      ["a.jsonl", text("mdehunting")],
      ["b.jsonl", text("mdehunting")],
      ["c.json", text("cloud")],
      ["d.json", text("cloud")],
      ["e.json.gz", aws],
      ["f.json.gz", aws],
      ["g.jsonl", text("mdehunting")],
    ]);
    expect(shape(planDropWork(files, sniffs))).toEqual([
      "text:a.jsonl,b.jsonl",
      "text:c.json,d.json",
      "stream:e.json.gz,f.json.gz",
      "solo:g.jsonl",
    ]);
  });

  it("never mixes a gzip and a text file of the same kind, and never batches a kind outside the list", () => {
    const files = ["a.json", "b.json.gz", "c.json", "d.json"].map((r) => file(r));
    const sniffs = new Map<string, DropSniff>([
      ["a.json", text("siem")],
      ["b.json.gz", { kind: "siem", gzip: true, assetHost: "" }],
      ["c.json", text("m365")],
      ["d.json", text("aws")],
    ]);
    expect(planDropWork(files, sniffs).every((w) => w.type === "solo")).toBe(true);
  });

  it("splits by declared host and by the per-file size cap", () => {
    const files = [
      file("asset=H1/a.json"),
      file("asset=H1/b.json"),
      file("asset=H2/c.json"),
      file("asset=H2/d.json", DROP_BATCH_FILE_MAX_BYTES + 1),
    ];
    const sniffs = new Map<string, DropSniff>([
      ["asset=H1/a.json", text("siem", "H1")],
      ["asset=H1/b.json", text("siem", "H1")],
      ["asset=H2/c.json", text("siem", "H2")],
      ["asset=H2/d.json", text("siem", "H2")],
    ]);
    expect(shape(planDropWork(files, sniffs))).toEqual([
      "text:asset=H1/a.json,asset=H1/b.json",
      "solo:asset=H2/c.json",
      "solo:asset=H2/d.json",
    ]);
  });
});

describe("drop text sniff mirrors processDropFile's routing (#3676)", () => {
  const deps = { maxBytes: 64 * 1024 * 1024, rawExtClaimed: (ext: string) => ext === ".claimed" };
  const head = Buffer.from('{"Timestamp":"2026-01-01T00:00:00Z","ActionType":"X","DeviceName":"h"}\n');

  it("reads a small native-text file whole", () => {
    expect(readsAsWholeText(file("a.jsonl"), head, deps)).toBe(true);
  });

  it("not: gzip, a zip, an image, a raw tool input, a claimed extension, over the drop ceiling, or the in-parts size", () => {
    expect(readsAsWholeText(file("a.json.gz"), gzipSync(head), deps)).toBe(false);
    expect(readsAsWholeText(file("a.zip"), Buffer.from([0x50, 0x4b, 0x03, 0x04, 1, 2]), deps)).toBe(false);
    expect(readsAsWholeText(file("a.png"), head, deps)).toBe(false);
    expect(readsAsWholeText(file("a.evtx"), head, deps)).toBe(false);
    expect(readsAsWholeText(file("a.claimed"), head, deps)).toBe(false);
    expect(readsAsWholeText(file("a.jsonl", 2048), head, { ...deps, maxBytes: 1024 })).toBe(false);
    expect(
      readsAsWholeText(file("a.jsonl", Math.max(WINLOG_MIN, DROP_BATCH_FILE_MAX_BYTES + 1)), head, deps),
    ).toBe(false);
  });

  it("sniffs the kind on the head and refuses kinds outside the text list or taken by a custom importer", async () => {
    const dir = await mkdtemp(join(tmpdir(), "dfir-text-sniff-"));
    await writeFile(join(dir, "a.jsonl"), head);
    const f = file("a.jsonl", head.length);
    const as = (kind: string) => () => kind;
    expect(await sniffDropTextFile(join(dir, "a.jsonl"), f, as("mdehunting"), deps)).toEqual({
      kind: "mdehunting",
      gzip: false,
      mode: "text",
      assetHost: "",
    });
    expect(await sniffDropTextFile(join(dir, "a.jsonl"), f, as("csv"), deps)).toBeUndefined();
    expect(await sniffDropTextFile(join(dir, "a.jsonl"), f, as("aws"), deps)).toBeUndefined();
    const custom = { ...deps, customKind: (k: string) => k === "mdehunting" };
    expect(await sniffDropTextFile(join(dir, "a.jsonl"), f, as("mdehunting"), custom)).toBeUndefined();
    expect(
      await sniffDropTextFile(join(dir, "gone.jsonl"), file("gone.jsonl"), as("mdehunting"), deps),
    ).toBeUndefined();
  });
});
