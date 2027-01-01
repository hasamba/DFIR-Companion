// GUARDRAIL: a format that can be read from disk reads the same as when it is read whole.
//
// Large and gzipped exports take a second reader of their own. Every kind one of the four deciders would
// stream is found by asking them, so a new streamed reader fails here until it has a case. Each case
// brings the same records in twice, once whole and once streamed, proves from the job that the streamed
// reader ran, and compares everything importDoorways.ts can observe. The size thresholds are met with
// white space, which no parser keeps, so the two files say exactly the same.
import { mkdtemp, open, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { CLOUD_STREAM_MIN_BYTES } from "../../src/analysis/cloudStreamLimits.js";
import { IMPORT_KINDS } from "../../src/analysis/importerSpec.js";
import { readsFromDisk } from "../../src/routes/importCloudStream.js";
import { decideVeloDiskStream } from "../../src/routes/importVeloStream.js";
import {
  decideHayabusaDiskStream,
  decideWindowsLogDiskStream,
} from "../../src/routes/importWindowsLogStream.js";
import { timeBudget } from "../helpers/poll.js";
import { expectEveryPart } from "./importParts.js";
import { OBSERVABLES, startRig, type Doorway, type Fixture, type Rig, type Seen } from "./importDoorways.js";
import { IMPORT_SAMPLES, type ImportSample } from "./importSamples.js";

const ROWS = [1, 2, 3, 4, 5, 6].map((n) => ({ host: "ACME-WS01", addr: `203.0.113.${n}`, minute: n * 7 }));
const CAP_MB = "0.002";

const sampleOf = (kind: string): ImportSample => {
  const found = IMPORT_SAMPLES.find((s) => s.kind === kind);
  if (!found) throw new Error(`${kind} streams and has no sample in importSamples.ts`);
  return found;
};

const jsonLines = (text: string): string =>
  (JSON.parse(text) as object[]).map((r) => JSON.stringify(r)).join("\n") + "\n";

/** The sample's records in the layout the streamed reader takes. */
function layout(kind: string): { file: string; text: string } {
  const s = sampleOf(kind);
  const text = s.render(ROWS);
  if (kind === "siem") return { file: "winlogbeat.ndjson", text: jsonLines(text) };
  if (kind !== "hayabusa") return { file: s.file, text };
  const records = ROWS.map((r, i) => ({
    Timestamp: `2026-05-14T12:${String(r.minute).padStart(2, "0")}:00.000Z`,
    RuleTitle: "Suspicious Command",
    Level: i % 2 ? "high" : "info",
    Computer: r.host,
    Channel: "Security",
    EventID: 4688,
    RecordID: i + 1,
    Details: { CmdLine: `net use \\\\${r.addr}\\share` },
  }));
  return { file: "timeline.jsonl", text: records.map((r) => JSON.stringify(r)).join("\n") + "\n" };
}

/**
 * The same records, made `bytes` longer with white space. The first two lines stay as they are, since
 * detection reads only the file's head.
 */
function padded(text: string, bytes: number): string {
  const lines = text.trimEnd().split("\n");
  const pad = " ".repeat(Math.ceil(bytes / (lines.length - 2)));
  const longer = (l: string): string => (l.startsWith("{") ? `{${pad}${l.slice(1)}` : `${l}${pad}`);
  return lines.map((l, i) => (i < 2 ? l : longer(l))).join("\n") + "\n";
}

interface Pair {
  name: string;
  kind: string;
  /** Which server: the default one, or the one whose whole-file cap is CAP_MB. */
  capped?: boolean;
  whole(): { doorway: Doorway; fixture: Fixture };
  streamed(): { doorway: Doorway; fixture: Fixture };
}

const fixtureOf = (kind: string, file: string, text: string, bytes?: Buffer): Fixture => ({
  name: kind,
  kind,
  file,
  text,
  ...(bytes ? { bytes } : {}),
});

const gzipped = (kind: string): Pair => ({
  name: `${kind}, gzip`,
  kind,
  whole: () => {
    const { file, text } = layout(kind);
    return { doorway: "upload", fixture: fixtureOf(kind, file, text) };
  },
  streamed: () => {
    const { file, text } = layout(kind);
    return { doorway: "upload", fixture: fixtureOf(kind, `${file}.gz`, text, gzipSync(text)) };
  },
});

/** Just under the threshold read whole, just over it streamed. */
const atSize = (kind: string, threshold: number, capped = false): Pair => {
  const file = (over: number): Fixture => {
    const { file: name, text } = layout(kind);
    return fixtureOf(kind, name, padded(text, threshold + over - Buffer.byteLength(text)));
  };
  const near = capped ? 300 : 64 * 1024;
  return {
    name: `${kind}, at ${threshold} bytes`,
    kind,
    capped,
    whole: () => ({ doorway: "path", fixture: file(-near) }),
    streamed: () => ({ doorway: "path", fixture: file(near) }),
  };
};

const CLOUD = ["m365", "aws", "guardduty", "graph", "cloud", "azurestoragelog", "azureappgateway"] as const;
const CAP_BYTES = Math.floor(Number(CAP_MB) * 1024 * 1024);

const PAIRS: readonly Pair[] = [
  ...CLOUD.map(gzipped),
  atSize("graph", CLOUD_STREAM_MIN_BYTES),
  ...["siem", "evtxxml", "azuretraffic", "azuredns"].map((k) => atSize(k, CLOUD_STREAM_MIN_BYTES)),
  atSize("velociraptor", CAP_BYTES, true),
  atSize("hayabusa", CAP_BYTES, true),
  // Plaso always streams from a path; its dedicated route is the one reader that takes the whole text.
  {
    name: "plaso, dedicated route",
    kind: "plaso",
    whole: () => ({ doorway: "dedicated", fixture: fixtureOf("plaso", ...plaso()) }),
    streamed: () => ({ doorway: "path", fixture: fixtureOf("plaso", ...plaso()) }),
  },
];
function plaso(): [string, string] {
  const { file, text } = layout("plaso");
  return [file, text];
}

const EXTRA_RUN = "the streamed reader records a `deterministic` run of its own (bulkImportSink.ts)";
const NO_INDEX_ROWS =
  "DEFECT, open: read by path the import index shows 0 rows; the format route, reading the whole text, " +
  "shows the count";

const UNCOUNTED =
  "DEFECT, open: rows the streamed reader writes straight to the super-timeline are not counted, so the " +
  "import card and the message under-report them";

/** Where the two readers are known to differ, by pair and observable. Each must still differ. */
const DIFFERS: Record<string, Partial<Record<keyof Seen, string>>> = Object.fromEntries(
  ["graph, gzip", "azurestoragelog, gzip", `graph, at ${CLOUD_STREAM_MIN_BYTES} bytes`]
    .concat(`velociraptor, at ${CAP_BYTES} bytes`)
    .map((pair) => [pair, { importMeta: UNCOUNTED, notified: UNCOUNTED }]),
);
DIFFERS[`velociraptor, at ${CAP_BYTES} bytes`] = {
  ...DIFFERS[`velociraptor, at ${CAP_BYTES} bytes`],
  runs: EXTRA_RUN,
};
DIFFERS["plaso, dedicated route"] = { indexed: NO_INDEX_ROWS };
DIFFERS["azurestoragelog, gzip"] = { ...DIFFERS["azurestoragelog, gzip"], runs: EXTRA_RUN };

/** The stored bytes differ by design (gzip, white space), so their hash is not compared. */
const COMPARED = OBSERVABLES.filter((k) => k !== "custody");

/** One test file takes the gzip pairs, the other the size pairs, so each stays short. */
export function runStreams(part: number, of: number): void {
  const mine = PAIRS.filter((_, i) => i % of === part);
  describe("the streamed reader reads what the whole-file reader reads", () => {
    let rig: Rig;
    let capped: Rig;
    beforeAll(async () => {
      [rig, capped] = await Promise.all([startRig(), startRig({ DFIR_MAX_IMPORT_FILE_MB: CAP_MB })]);
    }, timeBudget(180_000));
    afterAll(async () => {
      await Promise.all([rig?.stop(), capped?.stop()]);
    });

    it("runs every pair: one test file for each part", () => expectEveryPart("importStreams", "runStreams"));

    it("has a case for every kind a decider would stream", async () => {
      const dir = await mkdtemp(join(tmpdir(), "dfir-guard-streams-"));
      const path = join(dir, "lines");
      await writeFile(path, '{"a":1}\n{"a":2}\n');
      const handle = await open(path);
      const streams: string[] = [];
      for (const kind of IMPORT_KINDS) {
        const a = { kind, handle, size: 1e12, gzip: false };
        const yes =
          readsFromDisk(kind, a.size, false) ||
          (await decideVeloDiskStream({ ...a, sinkWired: true })).streams ||
          (await decideWindowsLogDiskStream(a)) ||
          (await decideHayabusaDiskStream(a, 1));
        if (yes) streams.push(kind);
      }
      await handle.close();
      await rm(dir, { recursive: true, force: true });
      expect([...new Set(PAIRS.map((p) => p.kind))].sort()).toEqual(streams.sort());
    });

    async function read(
      on: Rig,
      pair: Pair,
      side: "whole" | "streamed",
    ): Promise<{ seen: Seen; streaming: unknown }> {
      const { doorway, fixture } = pair[side]();
      const caseId = await on.open(`${side}-${pair.name.replace(/\W+/g, "-")}`, fixture);
      const said = await on.send(doorway, caseId, fixture);
      expect(said.status, `${side}: ${said.body}`).toBeLessThan(300);
      const seen = await on.see(caseId, said);
      const { jobs } = (await (await fetch(`${on.server.base}/api/jobs?caseId=${caseId}`)).json()) as {
        jobs: { kind: string; parameters?: { streaming?: boolean; kind?: string } }[];
      };
      const job = jobs.find((j) => j.kind === "import");
      return { seen, streaming: job?.parameters?.streaming };
    }

    it.concurrent.each(mine)("$name", { timeout: timeBudget(180_000) }, async (pair) => {
      const on = pair.capped ? capped : rig;
      const whole = await read(on, pair, "whole");
      const streamed = await read(on, pair, "streamed");
      expect(streamed.streaming, "the streamed reader ran").toBe(true);
      expect(whole.streaming ?? false, "the whole-file reader ran").toBe(false);
      expect(whole.seen.super.length, "the records were read").toBeGreaterThan(0);
      const known = DIFFERS[pair.name] ?? {};
      const differs = COMPARED.filter(
        (k) => JSON.stringify(whole.seen[k]) !== JSON.stringify(streamed.seen[k]),
      );
      const shown = Object.fromEntries(
        differs.map((k) => [k, { whole: whole.seen[k], streamed: streamed.seen[k] }]),
      );
      expect(
        Object.fromEntries(Object.entries(shown).filter(([k]) => !(k in known))),
        "the streamed reader differs",
      ).toEqual({});
      expect(
        Object.keys(known).filter((k) => !(differs as string[]).includes(k)),
        "no longer differs",
      ).toEqual([]);
    });
  });
}
