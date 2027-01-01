// GUARDRAIL: it does not matter how a file gets in.
//
// There are five ways to bring one file into a case, and each was written at its own time. A way in that
// skips a step its siblings take is the largest class of bug in this project. This brings the same file in
// every way and compares the rows, grades, IOCs, tags and stored-file custody, so a step added to one way
// is missed on the others here. It does not see: replay, held files, Velociraptor pulls and log lines.
//
// Undo is not compared: an import through the drop folder or a push has no Undo step, by design.
// importPaths*.test.ts each run a part of the samples.
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { pollBudget, pollFor, timeBudget } from "../helpers/poll.js";
import { startGuardServer, type GuardServer } from "./guardServer.js";
import {
  IMPORT_SAMPLES,
  TAGGED_SAMPLES,
  VARIANT_SAMPLES,
  type ImportSample,
  sampleId,
} from "./importSamples.js";
import { caseRoutes } from "./routeInputHarness.js";
import { expectEveryPart } from "./importParts.js";
import { sayings, type Event } from "./snapshot.js";

/** The dedicated route of a format, where its name is not `import-<kind>`. */
const DEDICATED: Record<string, string> = { cloud: "import-cloud-activity" };
const ROWS = ["203.0.113.7", "203.0.113.70", "198.51.100.7"].map((addr, i) => ({
  host: "ACME-WS01",
  addr,
  minute: 10 + i,
}));

type Left = Record<string, unknown> & {
  forensic: string[];
  iocs: string[];
  tags: string[];
  custody: unknown[];
};

/**
 * DEFECT, open: the drop folder and a push record no import-meta (what "last import added" shows) when the
 * import added only super-timeline rows, while an upload does. Everything else is still compared.
 */
const NO_IMPORT_META = [
  "diskimagelog",
  "leapp",
  "macfsevent",
  "macos",
  "macspotlightusage",
  "sqliterowstate",
];

/** The samples one test file takes, so each file stays short: every `of`th, from `part`. */
export function runPaths(part: number, of: number): void {
  const mine = <T>(all: readonly T[]) => all.filter((_, i) => i % of === part);
  describe("every way in leaves the same case", () => {
    let server: GuardServer;
    let files = "";
    const routes = new Set(caseRoutes().map((r) => r.path));

    beforeAll(async () => {
      server = await startGuardServer();
      files = await mkdtemp(join(tmpdir(), "dfir-guard-paths-"));
    }, timeBudget(60_000));
    afterAll(async () => {
      await server?.stop();
      await rm(files, { recursive: true, force: true });
    });

    const getJson = async (path: string): Promise<Record<string, unknown>> =>
      (await (await fetch(server.base + path)).json()) as Record<string, unknown>;

    async function accepted(res: Response): Promise<void> {
      expect(res.status, await res.text()).toBeLessThan(300);
    }

    const ways: Record<string, (caseId: string, s: ImportSample, text: string) => Promise<void>> = {
      upload: async (caseId, s, text) =>
        accepted(await server.post(`/cases/${caseId}/import`, { filename: s.file, text })),
      path: async (caseId, s, text) => {
        const file = join(files, s.kind, s.file);
        await mkdir(dirname(file), { recursive: true });
        await writeFile(file, text);
        await accepted(await server.post(`/cases/${caseId}/import-file`, { path: file }));
      },
      dedicated: async (caseId, s, text) => {
        const body = { filename: s.file, text, json: text, csv: text, log: text };
        await accepted(await server.post(`/cases/${caseId}/${dedicatedRoute(s)}`, body));
      },
      drop: async (caseId, s, text) => {
        const dir = join(server.casesRoot, caseId, "drop");
        await mkdir(dir, { recursive: true });
        await writeFile(join(dir, s.file), text);
      },
      push: async (caseId, s, text) => {
        const { token } = (await (await server.post(`/cases/${caseId}/push-token/generate`, {})).json()) as {
          token: string;
        };
        await accepted(
          await fetch(`${server.base}/cases/${caseId}/push`, {
            method: "POST",
            headers: { "content-type": "application/json", "x-dfir-key": token },
            body: JSON.stringify({ text, filename: s.file, source: "test" }),
          }),
        );
      },
    };

    const dedicatedRoute = (s: ImportSample): string => DEDICATED[s.kind] ?? `import-${s.kind}`;

    /** Everything an import is meant to leave behind. */
    async function left(caseId: string): Promise<Left> {
      // The drop folder and a push record no import-meta when no forensic row or indicator was added, so
      // the wait is for the rows themselves.
      await pollFor(
        `${caseId} to hold its import`,
        async () => {
          const held = (await getJson(`/cases/${caseId}/super-timeline?limit=1`)) as { events: unknown[] };
          const custodyNow = (await getJson(`/cases/${caseId}/custody`)) as { records: unknown[] };
          const jobs = (await getJson(`/api/jobs?caseId=${caseId}`)) as { jobs: { status: string }[] };
          const busy = jobs.jobs.some((j) => /queued|running|waiting/.test(j.status));
          return held.events.length && custodyNow.records.length && !busy ? true : null;
        },
        { timeoutMs: pollBudget(25_000) },
      );
      const meta = await getJson(`/cases/${caseId}/import-meta`);
      const state = (await getJson(`/cases/${caseId}/state`)) as { forensicTimeline: Event[]; iocs: Event[] };
      const all = (await getJson(`/cases/${caseId}/super-timeline?limit=500`)) as { events: Event[] };
      const tags = (await getJson(`/cases/${caseId}/tags?scope=tagger`)) as { tags: { tag: string }[] };
      const custody = (await getJson(`/cases/${caseId}/custody`)) as { records: Record<string, unknown>[] };
      return {
        forensic: sayings(state.forensicTimeline),
        all: sayings(all.events),
        iocs: state.iocs.map((i) => `${String(i.type)}:${String(i.value)}`).sort(),
        meta: {
          kind: meta.lastImportKind,
          counts: [meta.addedCount, meta.superTimelineAddedCount, meta.iocsAddedCount],
        },
        tags: tags.tags.map((t) => t.tag).sort(),
        // The stored file. A `received` entry is written for web requests only.
        custody: custody.records.filter((r) => r.event === "collected").map((r) => r.sha256),
      };
    }

    async function sameOnEveryWay(s: ImportSample): Promise<Left> {
      const text = s.render(ROWS);
      const names = Object.keys(ways).filter(
        (w) => w !== "dedicated" || routes.has(`/cases/:id/${dedicatedRoute(s)}`),
      );
      const [upload, ...others] = await Promise.all(
        names.map(async (way) => {
          const caseId = `way-${way}-${s.kind}-${s.file.replace(/[^\w-]+/g, "-")}`.slice(0, 64);
          await server.createCase(caseId);
          await ways[way](caseId, s, text);
          return left(caseId);
        }),
      );
      const known = NO_IMPORT_META.includes(sampleId(s));
      others.forEach((other, i) =>
        expect(known ? { ...other, meta: upload.meta } : other, names[i + 1]).toEqual(upload),
      );
      if (known) {
        const differs = others.some((other) => !isDeepStrictEqual(other.meta, upload.meta));
        expect(differs, "no longer differs: remove it from NO_IMPORT_META").toBe(true);
      }
      expect(upload.custody, "the stored file is in the custody record").toHaveLength(1);
      return upload;
    }

    it("runs every sample: one test file for each part", () => expectEveryPart("importPaths", "runPaths"));

    const limit = { timeout: timeBudget(60_000) };
    it.concurrent.each(mine([...IMPORT_SAMPLES, ...VARIANT_SAMPLES]))(
      "$kind $file",
      limit,
      async (s) => void (await sameOnEveryWay(s)),
    );
    it.concurrent.each(mine(TAGGED_SAMPLES))("$kind, with a tag", limit, async (s) =>
      expect((await sameOnEveryWay(s)).tags).not.toHaveLength(0),
    );
  });
}
