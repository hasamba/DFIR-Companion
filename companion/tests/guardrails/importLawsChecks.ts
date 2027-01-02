// GUARDRAIL: what must hold for an import of ANY format, checked through the real server.
//
// Most import bugs were not wrong parsing. They were a rule one format or one entry path did not keep:
// two machines folded into one because a key was cut short (#3311, #3317, 0bad665fb, ddc92daa8,
// f56524346), rows gone without a word (#2064, #2140), an undo that left something behind (#2220, #2221,
// #2619), a path that skipped a step its sibling runs (#1891, #2930, #4179), a second import that doubled
// the case (#3778, #3901). Each law below is one of those rules, asked of every format in importSamples.ts.
import { writeFile, mkdir, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { IMPORT_KINDS } from "../../src/analysis/importerSpec.js";
import { timeBudget } from "../helpers/poll.js";
import { startGuardServer, type GuardServer } from "./guardServer.js";
import { sayings, type Event } from "./snapshot.js";
import {
  IMPORT_SAMPLES,
  VARIANT_SAMPLES,
  WITHOUT_A_SAMPLE,
  sampleId,
  type ImportSample,
  type Row,
} from "./importSamples.js";
import { expectEveryPart } from "./importParts.js";

interface Snapshot {
  forensic: Event[];
  all: Event[];
  iocs: Record<string, unknown>[];
}

// Names a short key, a first-dot split or a length cap would fold together.
const LONG = "ACME-WORKSTATION-FINANCE-SECOND-FLOOR-BUILDING-A-TEST-";
const HOSTS = ["192.0.2.10", "192.0.2.11", `${LONG}01`, `${LONG}02`];
const ADDRS = ["203.0.113.7", "203.0.113.70", "198.51.100.7"];

const twoOf = (values: readonly string[], row: (value: string, i: number) => Row): Row[] =>
  values.map((value, i) => row(value, i));
const byHost = twoOf(HOSTS, (host) => ({ host, addr: "203.0.113.7", minute: 5 }));
const byAddr = twoOf(ADDRS, (addr, i) => ({ host: "ACME-WS01", addr, minute: 10 + i }));

const ALL_SAMPLES = [...IMPORT_SAMPLES, ...VARIANT_SAMPLES];

/** What enrichment wrote beside an indicator: it runs in the background, on its own clock. */
const ENRICHMENT = new Set(["enrichedBy", "enrichments", "intelChecks"]);
/** What Undo puts back: the forensic rows and the indicators. */
const said = (s: Snapshot): string =>
  JSON.stringify([s.forensic, s.iocs], (key, value: unknown) => (ENRICHMENT.has(key) ? undefined : value));

/** Samples that break a law today. Each test runs as expected to fail, so a fixed one turns red. */
const BROKEN: Record<string, readonly string[]> = {
  // The flow key is the addresses and network; the VM name annotates its address (no defect).
  host: ["azuretraffic", "gcpflowlog"],
  // DEFECT, open: every message of one program is one row, and the row shows one address.
  addr: ["macos"],
  // DEFECT, open: the WER row's wording depends on what the case already holds, so it is added twice.
  again: ["wer"],
  // A disk-image log is named by a hash of its bytes, so a re-saved copy reads as another log.
  layout: ["diskimagelog"],
  // DEFECT, open: an import that adds only super-timeline rows (or nothing) pushes no Undo step, so Undo
  // takes back the import BEFORE it (or answers 400 when there is none).
  undo: [
    "azuredns",
    "caparesult",
    "diskimagelog",
    "leapp",
    "macfsevent",
    "macos",
    "macspotlightusage",
    "mobsfpermission",
    "sqliterowstate",
  ],
};
// A hang guard only. A slow Windows runner takes three times as long as a good one for these.
vi.setConfig({ testTimeout: timeBudget(60_000) });

const law = (name: string, s: ImportSample) =>
  (BROKEN[name] ?? []).includes(sampleId(s)) ? it.fails : it.concurrent;

/** The samples one test file takes, so each file stays short: every `of`th, from `part`. */
export function runImportLaws(part: number, of: number): void {
  const SAMPLES = ALL_SAMPLES.filter((_, i) => i % of === part);
  describe("import laws", () => {
    let server: GuardServer;
    let dropDir = "";
    beforeAll(async () => {
      server = await startGuardServer();
      dropDir = await mkdtemp(join(tmpdir(), "dfir-guard-files-"));
    }, timeBudget(60_000));
    afterAll(async () => {
      await server?.stop();
      await rm(dropDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
    });

    const getJson = async <T>(path: string): Promise<T> =>
      (await fetch(server.base + path)).json() as Promise<T>;

    async function snapshot(caseId: string): Promise<Snapshot> {
      const state = await getJson<{ forensicTimeline: Event[]; iocs: Snapshot["iocs"] }>(
        `/cases/${caseId}/state`,
      );
      const all = await getJson<{ events: Event[] }>(`/cases/${caseId}/super-timeline?limit=500`);
      return { forensic: state.forensicTimeline, all: all.events, iocs: state.iocs };
    }

    async function imported(caseId: string, s: ImportSample, text: string): Promise<Snapshot> {
      await server.createCase(caseId);
      await server.importText(caseId, s, text);
      return snapshot(caseId);
    }

    it("covers every import format, or says which it does not", () => {
      const sampled = IMPORT_SAMPLES.map((s) => s.kind);
      const known = IMPORT_KINDS.filter((k) => k !== "unknown");
      expect([...sampled, ...WITHOUT_A_SAMPLE].sort()).toEqual([...known].sort());
      // A new format gets a sample, not a place on the list. Lower this number when the list gets shorter.
      expect(WITHOUT_A_SAMPLE.length).toBe(3);
      // A second form belongs to a sampled format, and no two samples share a kind and a file name.
      expect(VARIANT_SAMPLES.filter((v) => !sampled.includes(v.kind))).toEqual([]);
      const names = ALL_SAMPLES.map((s) => `${s.kind} ${s.file}`);
      expect(new Set(names).size).toBe(names.length);
    });

    it("runs every sample: one test file for each part", () =>
      expectEveryPart("importLaws", "runImportLaws"));

    const withHost = SAMPLES.filter((s) => s.hasHost);

    for (const s of withHost)
      law("host", s)(`${s.kind} ${s.file}: machines whose names are alike stay apart`, async () => {
        const { all } = await imported(`host-${sampleId(s)}`, s, s.render(byHost));
        const named = all.map((e) => `${e.asset ?? ""} ${e.description}`.toUpperCase());
        expect(HOSTS.filter((h) => !named.some((n) => n.includes(h.toUpperCase())))).toEqual([]);
      });

    for (const s of SAMPLES.filter((x) => x.hasAddr))
      law("addr", s)(`${s.kind} ${s.file}: every record is somewhere in the case`, async () => {
        const { all, iocs } = await imported(`addr-${sampleId(s)}`, s, s.render(byAddr));
        const text = JSON.stringify([all, iocs]);
        expect(
          ADDRS.filter((a) => !new RegExp(`(?<![\\d.])${a.replaceAll(".", "\\.")}(?!\\d)`).test(text)),
        ).toEqual([]);
      });

    for (const s of SAMPLES)
      law("undo", s)(`${s.kind} ${s.file}: undo puts back exactly what was there`, async () => {
        const caseId = `undo-${sampleId(s)}`;
        const before = await imported(caseId, s, s.render(byAddr.slice(0, 1)));
        await server.importText(caseId, s, s.render(byAddr), 2);
        // The super-timeline keeps its rows by design (mkdocs-docs/reference/importing.md).
        const undone = await server.post(`/cases/${caseId}/import/undo`, {});
        expect(undone.status).toBe(200);
        expect(said(await snapshot(caseId))).toEqual(said(before));
      });

    for (const s of SAMPLES)
      law("again", s)(`${s.kind} ${s.file}: importing the same file again adds nothing`, async () => {
        const caseId = `again-${sampleId(s)}`;
        const once = await imported(caseId, s, s.render(byAddr));
        await server.importText(caseId, s, s.render(byAddr), 2);
        const twice = await snapshot(caseId);
        expect([twice.forensic.length, twice.all.length]).toEqual([once.forensic.length, once.all.length]);
      });

    for (const s of SAMPLES)
      law("layout", s)(
        `${s.kind} ${s.file}: the path, the line ends and the order change nothing`,
        async () => {
          const text = s.render(byAddr);
          const plain = await imported(`plain-${sampleId(s)}`, s, text);
          expect(plain.all.length).toBeGreaterThan(0);

          const windows = await imported(`crlf-${sampleId(s)}`, s, `\uFEFF${text.replaceAll("\n", "\r\n")}`);
          // A report's head is written from its first record, so its records cannot be reordered from here.
          const other = s.form === "document" ? text : s.render([...byAddr].reverse());
          const reversed = await imported(`order-${sampleId(s)}`, s, other);

          // Its own folder, not a prefixed name: a user or an artifact name can be read from the file name.
          const file = join(dropDir, sampleId(s), s.file);
          await mkdir(dirname(file), { recursive: true });
          await writeFile(file, text);
          await server.createCase(`file-${sampleId(s)}`);
          const res = await server.post(`/cases/file-${sampleId(s)}/import-file`, { path: file });
          expect(res.status, await res.text()).toBeLessThan(300);
          await server.settled(`file-${sampleId(s)}`, 1);
          const fromDisk = await snapshot(`file-${sampleId(s)}`);

          for (const [name, other] of Object.entries({ windows, reversed, fromDisk })) {
            expect(sayings(other.all), `${name}: super-timeline`).toEqual(sayings(plain.all));
            expect(sayings(other.forensic), `${name}: forensic timeline`).toEqual(sayings(plain.forensic));
          }
        },
      );
  });
}
