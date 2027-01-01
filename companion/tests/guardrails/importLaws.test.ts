// GUARDRAIL: what must hold for an import of ANY format, checked through the real server.
//
// Most import bugs were not wrong parsing. They were a rule one format or one entry path did not keep:
// two machines folded into one because a key was cut short (#3311, #3317, 0bad665fb, ddc92daa8,
// f56524346), rows gone without a word (#2064, #2140), an undo that left something behind (#2220, #2221,
// #2619), a path that skipped a step its sibling runs (#1891, #2930, #4179), a second import that doubled
// the case (#3778, #3901). Each law below is one of those rules, asked of every format in importSamples.ts.
import { writeFile, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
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

const SAMPLES = [...IMPORT_SAMPLES, ...VARIANT_SAMPLES];

describe("import laws", () => {
  let server: GuardServer;
  let dropDir = "";
  beforeAll(async () => {
    server = await startGuardServer();
    dropDir = await mkdtemp(join(tmpdir(), "dfir-guard-files-"));
  }, timeBudget(60_000));
  afterAll(async () => {
    await server?.stop();
    await rm(dropDir, { recursive: true, force: true });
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
    expect(WITHOUT_A_SAMPLE.length).toBe(42);
    // A second form belongs to a sampled format, and no two samples share a kind and a file name.
    expect(VARIANT_SAMPLES.filter((v) => !sampled.includes(v.kind))).toEqual([]);
    const names = SAMPLES.map((s) => `${s.kind} ${s.file}`);
    expect(new Set(names).size).toBe(names.length);
  });

  const withHost = SAMPLES.filter((s) => s.hasHost);

  it.concurrent.each(withHost)("$kind $file: machines whose names are alike stay apart", async (s) => {
    const { all } = await imported(`host-${sampleId(s)}`, s, s.render(byHost));
    const named = all.map((e) => `${e.asset ?? ""} ${e.description}`.toUpperCase());
    expect(HOSTS.filter((h) => !named.some((n) => n.includes(h.toUpperCase())))).toEqual([]);
  });

  it.concurrent.each(SAMPLES)("$kind $file: every record is somewhere in the case", async (s) => {
    const { all, iocs } = await imported(`addr-${sampleId(s)}`, s, s.render(byAddr));
    const text = JSON.stringify([all, iocs]);
    expect(
      ADDRS.filter((a) => !new RegExp(`(?<![\\d.])${a.replaceAll(".", "\\.")}(?!\\d)`).test(text)),
    ).toEqual([]);
  });

  it.concurrent.each(SAMPLES)("$kind $file: undo puts back exactly what was there", async (s) => {
    const caseId = `undo-${sampleId(s)}`;
    const before = await imported(caseId, s, s.render(byAddr.slice(0, 1)));
    await server.importText(caseId, s, s.render(byAddr), 2);
    const undone = await server.post(`/cases/${caseId}/import/undo`, {});
    expect(undone.status).toBe(200);
    // The super-timeline keeps its rows by design (mkdocs-docs/reference/importing.md).
    const after = await snapshot(caseId);
    expect([after.forensic, after.iocs]).toEqual([before.forensic, before.iocs]);
  });

  it.concurrent.each(SAMPLES)("$kind $file: importing the same file again adds nothing", async (s) => {
    const caseId = `again-${sampleId(s)}`;
    const once = await imported(caseId, s, s.render(byAddr));
    await server.importText(caseId, s, s.render(byAddr), 2);
    const twice = await snapshot(caseId);
    expect([twice.forensic.length, twice.all.length]).toEqual([once.forensic.length, once.all.length]);
  });

  it.concurrent.each(SAMPLES)(
    "$kind $file: the path, the line ends and the order change nothing",
    async (s) => {
      const text = s.render(byAddr);
      const plain = await imported(`plain-${sampleId(s)}`, s, text);
      expect(plain.all.length).toBeGreaterThan(0);

      const windows = await imported(`crlf-${sampleId(s)}`, s, `\uFEFF${text.replaceAll("\n", "\r\n")}`);
      const reversed = await imported(`order-${sampleId(s)}`, s, s.render([...byAddr].reverse()));

      const file = join(dropDir, `${sampleId(s)}-${s.file}`);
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
