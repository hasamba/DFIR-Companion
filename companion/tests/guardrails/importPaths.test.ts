// GUARDRAIL: it does not matter how a file gets in.
//
// There are five ways to bring one file into a case, and each was written at its own time. The largest
// class of bugs in this project is one of them not doing what its sibling does: no grading (4123c4a94,
// #1891), no tags (#2930), no undo, no custody record, no import log line (d8c904a19), no size hold
// (d47019975). This brings the same file in every way and compares the whole case, so a step added to one
// path is missed on the others here.
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { pollBudget, pollFor, timeBudget } from "../helpers/poll.js";
import { startGuardServer, type GuardServer } from "./guardServer.js";
import { IMPORT_SAMPLES, type ImportSample } from "./importSamples.js";
import { caseRoutes } from "./routeInputHarness.js";
import { sayings, type Event } from "./snapshot.js";

/** The dedicated route of a format, where its name is not `import-<kind>`. */
const DEDICATED: Record<string, string> = { cloud: "import-cloud-activity" };
const ROWS = ["203.0.113.7", "203.0.113.70", "198.51.100.7"].map((addr, i) => ({
  host: "ACME-WS01",
  addr,
  minute: 10 + i,
}));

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
      const file = join(files, `${s.kind}-${s.file}`);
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
  async function left(caseId: string): Promise<Record<string, unknown>> {
    const meta = await pollFor(
      `${caseId} to hold its import`,
      async () => {
        const found = await getJson(`/cases/${caseId}/import-meta`);
        return found.lastImportedAt ? found : null;
      },
      { timeoutMs: pollBudget(25_000) },
    );
    const state = (await getJson(`/cases/${caseId}/state`)) as { forensicTimeline: Event[]; iocs: Event[] };
    const all = (await getJson(`/cases/${caseId}/super-timeline?limit=500`)) as { events: Event[] };
    const tags = await getJson(`/cases/${caseId}/tags`);
    const custody = await getJson(`/cases/${caseId}/custody`);
    return {
      forensic: sayings(state.forensicTimeline),
      all: sayings(all.events),
      iocs: state.iocs.map((i) => `${String(i.type)}:${String(i.value)}`).sort(),
      kind: meta.lastImportKind,
      counts: [meta.addedCount, meta.superTimelineAddedCount, meta.iocsAddedCount],
      tags:
        JSON.stringify(tags)
          .match(/"tag":"[^"]*"/g)
          ?.sort() ?? [],
      custody:
        JSON.stringify(custody)
          .match(/"action":"[^"]*"/g)
          ?.sort() ?? [],
    };
  }

  it.concurrent.each(IMPORT_SAMPLES)("$kind", { timeout: timeBudget(60_000) }, async (s) => {
    const text = s.render(ROWS);
    const names = Object.keys(ways).filter(
      (w) => w !== "dedicated" || routes.has(`/cases/:id/${dedicatedRoute(s)}`),
    );
    const results = await Promise.all(
      names.map(async (way) => {
        const caseId = `way-${way}-${s.kind}`;
        await server.createCase(caseId);
        await ways[way](caseId, s, text);
        return left(caseId);
      }),
    );
    const [upload, ...others] = results;
    others.forEach((other, i) => expect(other, names[i + 1]).toEqual(upload));
  });
});
