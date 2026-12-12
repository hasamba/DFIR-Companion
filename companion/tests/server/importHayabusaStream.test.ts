import { afterEach, describe, expect, it, vi } from "vitest";
import { mkdtemp, open, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ImportMetaStore } from "../../src/analysis/importMeta.js";
import { decodeImportedText } from "../../src/ingest/decodeText.js";
import {
  parseHayabusaRecordsYielding,
  parseHayabusaTimelineYielding,
} from "../../src/analysis/hayabusaImport.js";
import { readHayabusaJsonLinesFile } from "../../src/analysis/hayabusaJsonLinesFile.js";
import { decideHayabusaDiskStream, streamedImportHint } from "../../src/routes/importWindowsLogStream.js";
import { createDropStreamer } from "../../src/composition/dropStreamed.js";
import { createImportDebugRecorder } from "../../src/analysis/importDebug.js";

// #3594: a Hayabusa JSON Lines timeline over the whole-read cap (a held hunt-wide Velociraptor
// Hayabusa result, or a large file via Import-from-path) reads from disk line by line and imports
// exactly as the whole-text Hayabusa importer would. Synthetic data only.

const SBID = "9c440b78-a34f-40b3-99d6-dca98173b1ce";
const row = (i: number, extra: Record<string, unknown> = {}) => ({
  ClientId: "C.0000000000000001",
  Fqdn: "ws-alpha.example.test",
  Timestamp: `2026-03-01 10:00:${String(i % 60).padStart(2, "0")}.000 +00:00`,
  Computer: i % 2 ? "ws-alpha.example.test" : "ws-bravo.example.test",
  Channel: "Sec",
  EventID: 4624 + (i % 3),
  RecordID: 1000 + i,
  Level: ["low", "med", "high", "crit"][i % 4],
  RuleTitle: `Synthetic Rule ${i % 5}`,
  Details: `TgtUser: user${i % 7} ¦ SrcIP: 192.0.2.${i % 9}`,
  ...extra,
});
const frag = (part: number, chunk: string) => ({
  Timestamp: `2026-03-01 11:00:0${part}.000 +00:00`,
  Computer: "ws-alpha.example.test",
  Channel: "Microsoft-Windows-PowerShell/Operational",
  EventID: 4104,
  Level: "high",
  RuleTitle: "Synthetic PowerShell Keywords",
  RecordID: 900 + part,
  Details: `ScriptBlock: ${chunk} ¦ ScriptBlockID: ${SBID} ¦ MessageNumber: ${part} ¦ MessageTotal: 2`,
});

/** JSON Lines with a blank line, a malformed line, CRLF endings and a split 4104 block. */
function timeline(count = 40): string {
  const lines = Array.from({ length: count }, (_, i) => JSON.stringify(row(i)));
  lines.splice(5, 0, "", "{not json", "  ");
  lines.push(JSON.stringify(frag(1, "function Invoke-Synth { $x = 'AAA")));
  lines.push(JSON.stringify(frag(2, "BBB'; Write-Output $x }")));
  return lines.join("\r\n") + "\n";
}

async function tmpFile(name: string, content: string | Buffer): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "dfir-hayabusa-"));
  const full = join(dir, name);
  await writeFile(full, content);
  return full;
}

describe("readHayabusaJsonLinesFile (#3594)", () => {
  it("gives the whole-text parse's result, line rules and script-block rejoin included", async () => {
    for (const content of [
      timeline(),
      Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(timeline())]),
    ]) {
      const path = await tmpFile("All Windows.EventLogs.Hayabusa.json", content);
      const whole = await parseHayabusaTimelineYielding(decodeImportedText(await readFile(path)));
      const extracted = await readHayabusaJsonLinesFile(path);
      expect(extracted).not.toBeNull();
      const streamed = await parseHayabusaRecordsYielding(extracted!);
      expect(streamed).toEqual(whole);
      expect(streamed.total).toBe(42); // 40 rows + two script-block fragments (each given the whole script)
    }
  });

  it("is null when no line is a JSON record", async () => {
    expect(await readHayabusaJsonLinesFile(await tmpFile("x.json", "not json\n\n"))).toBeNull();
  });
});

async function decide(kind: string, content: string | Buffer, cap: number, gzip = false) {
  const fh = await open(await tmpFile("f.json", content), "r");
  try {
    return await decideHayabusaDiskStream({ kind, handle: fh, size: (await fh.stat()).size, gzip }, cap);
  } finally {
    await fh.close();
  }
}

describe("decideHayabusaDiskStream (#3594)", () => {
  it("streams Hayabusa JSON Lines over the cap", async () => {
    expect(await decide("hayabusa", timeline(3), 10)).toBe(true);
  });

  it("keeps the whole read at or under the cap, and for gzip, UTF-16, CSV, one JSON document or another kind", async () => {
    const text = timeline(3);
    expect(await decide("hayabusa", text, Buffer.byteLength(text))).toBe(false);
    expect(await decide("hayabusa", text, 10, true)).toBe(false);
    expect(await decide("hayabusa", Buffer.from([0xff, 0xfe, 0x7b, 0x00]), 1)).toBe(false);
    expect(await decide("hayabusa", "Timestamp,RuleTitle,Level\n2026,x,high\n", 1)).toBe(false);
    expect(await decide("hayabusa", JSON.stringify([row(1), row(2)]), 1)).toBe(false);
    expect(await decide("siem", text, 10)).toBe(false);
  });
});

describe("drop folder streamer — a Hayabusa JSON Lines file over the drop cap (#3594)", () => {
  const ingestDiskFile = vi.fn(async () => ({
    storedName: "0001_x",
    addedEvents: 1,
    addedIocs: 0,
    disclosure: [],
  }));
  const streamer = (dropMaxBytes: number) =>
    createDropStreamer({ resolveImportKind: () => "hayabusa", ingestDiskFile, dropMaxBytes });

  it("streams it instead of answering null (the caller's oversize refusal)", async () => {
    ingestDiskFile.mockClear();
    const full = await tmpFile("All Windows.EventLogs.Hayabusa.json", timeline(5));
    const r = await streamer(64)(
      "c1",
      full,
      "hunt/results/All Windows.EventLogs.Hayabusa.json",
      createImportDebugRecorder(),
    );
    expect(r).toEqual({ ok: true });
    expect(ingestDiskFile).toHaveBeenCalledWith(
      "c1",
      "hayabusa",
      expect.anything(),
      "All Windows.EventLogs.Hayabusa.json",
      undefined,
      expect.anything(),
    );
  });

  it("leaves an under-cap file to the whole read", async () => {
    ingestDiskFile.mockClear();
    const full = await tmpFile("h.json", timeline(5));
    expect(
      await streamer(64 * 1024 * 1024)("c1", full, "h.json", createImportDebugRecorder(), true),
    ).toBeNull();
    expect(ingestDiskFile).not.toHaveBeenCalled();
  });
});

describe("POST /cases/:id/import-file — a Hayabusa JSON Lines file over the import cap (#3594)", () => {
  afterEach(() => {
    delete process.env.DFIR_MAX_IMPORT_FILE_MB;
  });

  it("imports from the stored copy with the whole-text importer's note", async () => {
    process.env.DFIR_MAX_IMPORT_FILE_MB = "0.001"; // ~1 KB: the file below is over it
    const root = await mkdtemp(join(tmpdir(), "dfir-hayabusa-e2e-"));
    const store = new CaseStore(join(root, "cases"));
    const stateStore = new StateStore(store);
    const pipeline = buildRuntimePipeline({
      provider: undefined,
      synthesisProvider: undefined,
      stateStore,
      store,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });
    const fileTwin = vi.spyOn(pipeline, "importWindowsLogFile");
    const wholeText = vi.spyOn(pipeline, "importHayabusa");
    const app = createApp(store, { pipeline, stateStore, importMetaStore: new ImportMetaStore(store) });
    await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });

    const path = join(root, "hayabusa-timeline.jsonl");
    await writeFile(path, timeline());
    const res = await request(app).post("/cases/c1/import-file").send({ path });
    expect(res.status, JSON.stringify(res.body)).toBe(202);
    expect(res.body.kind).toBe("hayabusa");

    const end = Date.now() + 60_000;
    let note = "";
    while (!note) {
      if (Date.now() > end) throw new Error("timed out");
      await new Promise((r) => setTimeout(r, 100));
      note = JSON.stringify(await stateStore.load("c1")).match(/Hayabusa import \(json\)[^"]*/)?.[0] ?? "";
    }
    expect(note).toContain("from 42 record(s)");
    expect(fileTwin).toHaveBeenCalledTimes(1);
    expect(wholeText).not.toHaveBeenCalled();
  }, 90_000);
});

describe("streamedImportHint (#3594)", () => {
  it("charges a streamed Hayabusa timeline by its size, as a whole read is, and nothing else", () => {
    expect(streamedImportHint("hayabusa", 300)).toEqual({ incomingBytes: 300, wholeRead: true });
    expect(streamedImportHint("siem", 300)).toEqual({ incomingBytes: 300 });
    expect(streamedImportHint("velociraptor", 300)).toEqual({ incomingBytes: 300 });
  });
});

describe("a declared host reaches a Hayabusa timeline above and below the cap alike (#3594)", () => {
  afterEach(() => {
    delete process.env.DFIR_MAX_IMPORT_FILE_MB;
  });

  async function importAssets(capMb: string): Promise<string[]> {
    process.env.DFIR_MAX_IMPORT_FILE_MB = capMb;
    const root = await mkdtemp(join(tmpdir(), "dfir-hayabusa-host-"));
    const store = new CaseStore(join(root, "cases"));
    const stateStore = new StateStore(store);
    const pipeline = buildRuntimePipeline({
      provider: undefined,
      synthesisProvider: undefined,
      stateStore,
      store,
      imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    });
    const app = createApp(store, { pipeline, stateStore, importMetaStore: new ImportMetaStore(store) });
    await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
    // Hostless rows: only the declaration can name the PC.
    const lines = Array.from({ length: 30 }, (_, i) => {
      const { ClientId: _c, Fqdn: _f, Computer: _p, ...r } = row(i);
      return JSON.stringify(r);
    });
    const path = join(root, "hayabusa-timeline.jsonl");
    await writeFile(path, lines.join("\n") + "\n");
    const res = await request(app).post("/cases/c1/import-file").send({ path, assetHost: "WS-DECLARED" });
    expect(res.status, JSON.stringify(res.body)).toBe(202);
    const end = Date.now() + 60_000;
    for (;;) {
      const state = await stateStore.load("c1");
      if (JSON.stringify(state).includes("Hayabusa import (json)"))
        return [...new Set(state.forensicTimeline.map((e) => e.asset ?? ""))].sort();
      if (Date.now() > end) throw new Error("timed out");
      await new Promise((r) => setTimeout(r, 100));
    }
  }

  it("gives the same hosts streamed (over the cap) as read whole", async () => {
    const streamed = await importAssets("0.001");
    const whole = await importAssets("256");
    expect(streamed).toEqual(whole);
    expect(streamed).toContain("WS-DECLARED");
  }, 120_000);
});
