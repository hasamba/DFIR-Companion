import { afterEach, describe, expect, it, vi } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { SUPER_CAP_UNLIMITED } from "../../src/analysis/superTimelineCap.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { preGradedPipeline, withImportPreGrade } from "../../src/analysis/importPreGrade.js";
import { collectOverCap, withOverCapRows } from "../../src/analysis/importOverCapScope.js";
import { writeOverCapRows } from "../../src/analysis/ingest/overCapWrite.js";
import type { ImportContext } from "../../src/analysis/ingest/importContext.js";
import { deltaSchema } from "../../src/analysis/responseSchema.js";
import type { SiemEvent } from "../../src/analysis/siemImport.js";
import { createImportDebugRecorder } from "../../src/analysis/importDebug.js";
import { cutAtLimitFromDebug } from "../../src/analysis/importMeta.js";
import type { ForensicEvent, Severity } from "../../src/analysis/stateTypes.js";

// #4384: with DFIR_SUPERTIMELINE_MAX=0 the rows an import's row limit cuts go to the super-timeline, and
// the forensic timeline — what the AI reads — holds exactly the rows it held before.

interface Opts {
  label: string;
  idPrefix: string;
  importedAt: string;
  minSeverity?: Severity;
  debug: ReturnType<typeof createImportDebugRecorder>;
}
type Run = (p: AnalysisPipeline, o: Opts) => Promise<unknown>;

const at = (n: number): string => new Date(Date.UTC(2026, 2, 1, 8, n)).toISOString();
const word = (n: number): string => ["ash", "birch", "cedar", "elm", "fir", "hazel", "larch", "maple"][n];
const eight = [0, 1, 2, 3, 4, 5, 6, 7];

async function setup(superStore: "store" | "none" = "store") {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-over-cap-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const superTimelineStore = new SuperTimelineStore(cases, SUPER_CAP_UNLIMITED);
  const real = new AnalysisPipeline({
    stateStore,
    ...(superStore === "store" ? { superTimelineStore } : {}),
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  return { stateStore, superTimelineStore, real };
}

async function runWith(env: { superMax: string; maxEvents: string }, run: Run, extra: Partial<Opts> = {}) {
  vi.stubEnv("DFIR_SUPERTIMELINE_MAX", env.superMax);
  vi.stubEnv("DFIR_MAX_EVENTS", env.maxEvents);
  const { stateStore, superTimelineStore, real } = await setup();
  const debug = createImportDebugRecorder();
  const opts: Opts = { label: "f.json", idPrefix: "t1", importedAt: "2026-03-02T00:00:00Z", debug, ...extra };
  await run(preGradedPipeline(real, undefined)!, opts);
  const state = await stateStore.load("c1");
  const superRows = (await superTimelineStore.query("c1", { limit: 500 })).events;
  return { forensic: state.forensicTimeline, superRows, state, debug, real, superTimelineStore, stateStore };
}

const texts = (rows: readonly ForensicEvent[]): string[] => rows.map((e) => e.description).sort();

const eve = (type: string, n: number, body: Record<string, unknown>) => ({
  timestamp: at(n),
  event_type: type,
  src_ip: `192.0.2.${10 + n}`,
  dest_ip: `198.51.100.${20 + n}`,
  src_port: 40000 + n,
  dest_port: 443,
  proto: "TCP",
  flow_id: 1000 + n,
  ...body,
});
const eveMix = () => [
  ...eight.map((n) =>
    eve("alert", n, { alert: { signature: `rule ${word(n)}`, signature_id: n + 1, severity: 1 + (n % 3) } }),
  ),
  ...eight.map((n) =>
    eve("flow", n, { flow: { bytes_toserver: 1000 * n, bytes_toclient: 10, state: "closed" } }),
  ),
  ...eight.map((n) =>
    eve("dns", n, { dns: { type: "query", rrname: `${word(n)}.example.com`, rrtype: "A" } }),
  ),
  ...eight.map((n) =>
    eve("http", n, {
      http: { hostname: `${word(n)}.example.com`, url: `/${word(n)}`, http_method: "GET", status: 200 },
    }),
  ),
  ...eight.map((n) => eve("tls", n, { tls: { sni: `${word(n)}.example.com`, version: "TLS 1.3" } })),
];

const INPUTS: Record<string, Run> = {
  "Suricata, all row families": (p, o) => p.importNetwork("c1", JSON.stringify(eveMix()), o),
  "SO-CRATES": (p, o) =>
    p.importSocrates(
      "c1",
      JSON.stringify([
        ...eveMix(),
        ...eight.map((n) => ({
          timestamp: at(n),
          rule_title: `sigma ${word(n)}`,
          rule_id: `r${n}`,
          level: "high",
        })),
      ]),
      o,
    ),
  TheHive: (p, o) =>
    p.importTheHive(
      "c1",
      JSON.stringify(
        eight.map((n) => ({
          _type: "alert",
          _createdAt: Date.parse(at(n)),
          title: `Alert ${word(n)}`,
          severity: 1 + (n % 3),
        })),
      ),
      o,
    ),
  "Azure DNS": (p, o) =>
    p.importAzureDns(
      "c1",
      eight
        .map((n) =>
          JSON.stringify({
            TimeGenerated: at(n),
            SourceIpAddress: `10.0.4.${n + 1}`,
            QueryName: `${word(n)}.example.com.`,
            QueryType: "A",
            QueryClass: "IN",
            ResponseCode: 0,
            Answer: "[]",
            ResolverPolicyRuleAction: "None",
            Type: "DNSQueryLogs",
          }),
        )
        .join("\n"),
      o,
    ),
  "Zeek, all row families": (p, o) => {
    const zeek = (path: string, n: number, body: Record<string, unknown>) => ({
      _path: path,
      ts: Date.parse(at(n)) / 1000,
      uid: `C${path}${word(n)}`,
      "id.orig_h": `192.0.2.${10 + n}`,
      "id.orig_p": 40000 + n,
      "id.resp_h": `198.51.100.${20 + n}`,
      "id.resp_p": 443,
      ...body,
    });
    const rows = eight.flatMap((n) => [
      zeek("conn", n, { proto: "tcp", orig_bytes: 100 * n, resp_bytes: 5, conn_state: "SF" }),
      zeek("dns", n, { query: `${word(n)}.example.com`, qtype_name: "A", rcode_name: "NOERROR" }),
      zeek("http", n, {
        host: `${word(n)}.example.com`,
        uri: `/${word(n)}`,
        method: "GET",
        status_code: 200,
      }),
      zeek("ssl", n, { server_name: `${word(n)}.example.com`, version: "TLSv12", established: true }),
      zeek("smb_files", n, { action: "SMB::FILE_OPEN", path: "\\\\ACME-DC01\\data", name: `${word(n)}.txt` }),
    ]);
    return p.importNetwork("c1", rows.map((r) => JSON.stringify(r)).join("\n"), o);
  },
  "Sentinel Linux": (p, o) =>
    p.importSiem(
      "c1",
      JSON.stringify(
        eight.map((n) => ({
          Type: "Syslog",
          TimeGenerated: at(n),
          Computer: "ACME-DC01",
          Facility: "authpriv",
          SeverityLevel: "info",
          ProcessName: "sshd",
          SyslogMessage: `Failed password for ${word(n)} from 192.0.2.${n + 1} port 4022 ssh2`,
        })),
      ),
      o,
    ),
  THOR: (p, o) =>
    p.importThor(
      "c1",
      eight
        .map((n) =>
          JSON.stringify({
            time: at(n),
            hostname: "ACME-DC01",
            level: ["Alert", "Warning", "Notice"][n % 3],
            module: "Filescan",
            message: `finding ${word(n)}`,
            file: `C:\\Tools\\${word(n)}.exe`,
          }),
        )
        .join("\n"),
      o,
    ),
  "PowerShell transcript": (p, o) =>
    p.importPsTranscript(
      "c1",
      [
        "**********************",
        "Windows PowerShell transcript start",
        "Start time: 20260301080000",
        "Username: ACME\\alice",
        "Machine: ACME-DC01 (Microsoft Windows NT 10.0.17763.0)",
        "**********************",
        ...eight.flatMap((n) => [`PS C:\\> Get-Item ${word(n)}`, `output of ${word(n)}`]),
      ].join("\n"),
      { ...o, label: "PowerShell_transcript.txt" },
    ),
};

afterEach(() => vi.unstubAllEnvs());

describe("rows over the import row limit, when every super-timeline row is kept", () => {
  it.each(Object.entries(INPUTS))(
    "%s: same forensic rows, the rest in the super-timeline",
    async (_n, run) => {
      const before = await runWith({ superMax: "", maxEvents: "3" }, run);
      const after = await runWith({ superMax: "0", maxEvents: "3" }, run);
      const whole = await runWith({ superMax: "", maxEvents: "5000" }, run);
      expect(before.superRows).toEqual([]);
      expect(after.forensic).toEqual(before.forensic);
      expect(whole.forensic.length).toBeGreaterThan(before.forensic.length);
      expect(texts([...after.forensic, ...after.superRows])).toEqual(texts(whole.forensic));
      expect(cutAtLimitFromDebug(after.debug)).toBeUndefined();
      expect(after.superRows.every((e) => (e.sources?.length ?? 0) > 0 && e.sourceScreenshots[0])).toBe(true);
    },
  );

  const hive = INPUTS.TheHive;

  it("says in the import note where the rows are, by severity, and that the AI does not read them", async () => {
    const { state, superRows } = await runWith({ superMax: "0", maxEvents: "3" }, hive);
    const notes = JSON.stringify(state.timeline);
    expect(notes).toContain(
      `${superRows.length} row(s) over the import row limit are in the super-timeline only`,
    );
    expect(notes).toContain("not read by the AI");
    expect(notes).not.toContain("search the raw file");
  });

  it("applies the analyst's minimum severity to the cut rows too", async () => {
    const { superRows } = await runWith({ superMax: "0", maxEvents: "1" }, hive, { minSeverity: "Medium" });
    expect(superRows.length).toBeGreaterThan(0);
    expect(superRows.every((e) => ["Critical", "High", "Medium"].includes(e.severity))).toBe(true);
  });

  it("keeps a cut row that reads like a kept one but is another record", async () => {
    vi.stubEnv("DFIR_SUPERTIMELINE_MAX", "0");
    const { superTimelineStore, stateStore } = await setup();
    const row = (record: string): SiemEvent => ({
      id: "",
      timestamp: at(0),
      description: "the same text",
      severity: "Low",
      mitreTechniques: [],
      sourceRecordId: record,
    });
    const delta = deltaSchema.parse({
      findings: [],
      iocs: [],
      mitreTechniques: [],
      forensicEvents: [{ ...row("1"), id: "t1e1", relatedFindingIds: [], sourceScreenshots: [] }],
      threadsOpened: [],
      threadsClosed: [],
      timelineNote: "note",
      summary: "",
    });
    const ctx = { opts: { superTimelineStore, stateStore } } as unknown as ImportContext;
    const out = await withOverCapRows(async () => {
      collectOverCap([row("2"), row("3")]);
      return writeOverCapRows(ctx, "c1", delta, { label: "f.json", importedAt: at(1) });
    });
    expect(out.forensicEvents).toEqual(delta.forensicEvents);
    expect((await superTimelineStore.query("c1", { limit: 10 })).events).toHaveLength(2);
  });

  it("states the source file on the cut rows as on the kept ones", async () => {
    const { forensic, superRows } = await runWith({ superMax: "0", maxEvents: "3" }, INPUTS["Azure DNS"]);
    const hashOf = (e: ForensicEvent) => e.canonical?.evidence.sourceArtifactHash;
    expect(hashOf(forensic[0])).toBeTruthy();
    expect(new Set([...forensic, ...superRows].map(hashOf))).toEqual(new Set([hashOf(forensic[0])]));
  });

  it("does not add the rows twice when the file is imported again", async () => {
    const first = await runWith({ superMax: "0", maxEvents: "3" }, hive);
    await hive(preGradedPipeline(first.real, undefined)!, {
      label: "f.json",
      idPrefix: "t2",
      importedAt: "2026-03-03T00:00:00Z",
      debug: createImportDebugRecorder(),
    });
    const again = (await first.superTimelineStore.query("c1", { limit: 500 })).events;
    expect(texts(again)).toEqual(texts(first.superRows));
  });

  it("fails the import, with nothing merged, when the super-timeline cannot be written", async () => {
    vi.stubEnv("DFIR_SUPERTIMELINE_MAX", "0");
    vi.stubEnv("DFIR_MAX_EVENTS", "3");
    const { real, superTimelineStore, stateStore } = await setup();
    vi.spyOn(superTimelineStore, "appendReporting").mockRejectedValue(new Error("disk full"));
    const opts = { label: "f.json", idPrefix: "t1", importedAt: at(0), debug: createImportDebugRecorder() };
    await expect(hive(preGradedPipeline(real, undefined)!, opts)).rejects.toThrow("disk full");
    expect((await stateStore.load("c1")).forensicTimeline).toEqual([]);
  });

  it("still counts the rows as cut when the case has no super-timeline", async () => {
    vi.stubEnv("DFIR_SUPERTIMELINE_MAX", "0");
    vi.stubEnv("DFIR_MAX_EVENTS", "3");
    const { real } = await setup("none");
    const debug = createImportDebugRecorder();
    const opts = { label: "f.json", idPrefix: "t1", importedAt: at(0), debug };
    await withImportPreGrade(undefined, () => hive(real, opts), { debug });
    expect(cutAtLimitFromDebug(debug)).toBe(5);
  });

  it("does not carry the rows of a failed import into the next one", async () => {
    vi.stubEnv("DFIR_SUPERTIMELINE_MAX", "0");
    vi.stubEnv("DFIR_MAX_EVENTS", "3");
    const { real, superTimelineStore } = await setup();
    const p = preGradedPipeline(real, undefined)!;
    const signal = AbortSignal.abort();
    const opts = { label: "a.json", idPrefix: "t1", importedAt: at(0), debug: createImportDebugRecorder() };
    await expect(INPUTS["Azure DNS"](p, { ...opts, signal } as Opts)).rejects.toThrow();
    await hive(p, { ...opts, label: "b.json", idPrefix: "t2" });
    const rows = (await superTimelineStore.query("c1", { limit: 500 })).events;
    expect(rows).toHaveLength(5);
    expect(rows.every((e) => e.description.includes("Alert"))).toBe(true);
  });
});

describe("a hunt whose row budget is spent", () => {
  const rows = JSON.stringify(
    eight.map((n) => ({
      EventTime: at(n),
      Computer: "ACME-DC01",
      Message: `${word(n)} message`,
      Level: n < 2 ? "critical" : "low",
      Title: `rule ${word(n)}`,
    })),
  );
  const collect = (spent: boolean): Run => {
    return (p, o) =>
      withOverCapRows(
        () =>
          p.importVelociraptorArtifact("c1", rows, {
            ...o,
            label: "Windows.Custom.Sample.json",
            velociraptor: { maxEvents: 3000, ...(spent ? { minSeverity: "Medium" as const } : {}) },
          }),
        { belowFloor: spent },
      );
  };

  it("sends the rows under the budget's floor to the super-timeline, and changes no forensic row", async () => {
    const before = await runWith({ superMax: "", maxEvents: "3000" }, collect(true));
    const after = await runWith({ superMax: "0", maxEvents: "3000" }, collect(true));
    const whole = await runWith({ superMax: "", maxEvents: "3000" }, collect(false));
    expect(after.forensic).toEqual(before.forensic);
    expect(whole.forensic.length).toBeGreaterThan(before.forensic.length);
    expect(texts([...after.forensic, ...after.superRows])).toEqual(texts(whole.forensic));
  });
});
