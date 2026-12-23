// #4029, the acceptance rule: label an address, let X happen to the case, remove the label — the case
// reads exactly as if only X had happened. And label → X reads as X → label. Two real cases per step:
// one that had the label, one that never did, over the real routes, merges, tagger, gate and stores.
import type { Logger } from "../../src/logging/logger.js";
import { describe, expect, it } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { loadBundledSigmaRuleSet } from "../../src/analysis/sigmaBundledRules.js";
import { createSigmaImportGrader } from "../../src/analysis/sigmaImportGrade.js";
import { splitSigmaOverlay } from "../../src/analysis/sigmaRegrade.js";
import { parseCloudTrail } from "../../src/analysis/awsImport.js";
import { createApp } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { StateLock } from "../../src/analysis/stateLock.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { ForensicGateControlStore } from "../../src/analysis/forensicGateControl.js";
import { IocAttributionStore } from "../../src/analysis/iocAttributionStore.js";
import { ImportLock } from "../../src/analysis/importLock.js";
import { ImportUndoStore } from "../../src/analysis/importUndo.js";
import { TaggerStore } from "../../src/analysis/taggerStore.js";
import { TagsStore } from "../../src/analysis/tags.js";
import { CloudRecordStore } from "../../src/analysis/cloudRecordStore.js";
import { createAtharSeverityStep } from "../../src/composition/atharSeverity.js";
import { applyAgentDelta } from "../../src/routes/mcpAgentMerge.js";
import { deltaSchema } from "../../src/analysis/responseSchema.js";
import type { AppOptions } from "../../src/composition/appOptions.js";
import type { ForensicEvent, IOC, InvestigationState } from "../../src/analysis/stateTypes.js";
import { pollFor } from "../helpers/poll.js";

const BAD = "203.0.113.66";
const trail = (i: number, eventName: string, eventSource: string, ip = BAD) => ({
  eventVersion: "1.08",
  eventTime: `2026-03-01T10:0${i}:00Z`,
  awsRegion: "us-east-1",
  sourceIPAddress: ip,
  userAgent: "aws-cli/2.15.0",
  userIdentity: {
    type: "IAMUser",
    userName: "alice",
    accountId: "111122223333",
    arn: "arn:aws:iam::111122223333:user/alice",
  },
  recipientAccountId: "111122223333",
  readOnly: false,
  eventID: `id-${i}`,
  eventSource,
  eventName,
});
const FIRST = JSON.stringify({
  Records: [
    trail(1, "CreateAccessKey", "iam.amazonaws.com"),
    trail(2, "AuthorizeSecurityGroupIngress", "ec2.amazonaws.com"),
    trail(3, "CreateUser", "iam.amazonaws.com", "198.51.100.9"),
    trail(4, "BatchUpdateFindings", "securityhub.amazonaws.com"),
  ],
});
const SECOND = JSON.stringify({
  Records: [trail(5, "AttachUserPolicy", "iam.amazonaws.com"), trail(6, "RunInstances", "ec2.amazonaws.com")],
});
const RULES = `keys:
  description: Access key created
  any:
    - { field: message, contains: ['CreateAccessKey'] }
  tags: ['key']
  mitre: ['T1098.001']
  severity: Medium
`;

const { set: SET_ON } = loadBundledSigmaRuleSet();
const graded = parseCloudTrail(FIRST, { sigma: createSigmaImportGrader(SET_ON).snapshot() }).events.find(
  (e) => /BatchUpdateFindings/.test(e.description),
)!;
const [RULE_ID] = splitSigmaOverlay(graded.description, graded.message).ruleIds;
const { set: SET_OFF } = loadBundledSigmaRuleSet({ disabled: new Map([[RULE_ID, "noisy here"]]) });

async function world(incrementalMerge = false) {
  const root = await mkdtemp(join(tmpdir(), "dfir-attacker-eq-"));
  const cases = new CaseStore(root);
  const stateStore = new StateStore(cases);
  const stateLock = new StateLock();
  const superTimelineStore = new SuperTimelineStore(cases);
  const importLock = new ImportLock();
  const labels = new IocAttributionStore(cases);
  const rules = join(root, "rules.yaml");
  await writeFile(
    rules,
    "none:\n  any:\n    - { field: message, contains: ['zz-no-match'] }\n  tags: ['none']\n",
  );
  const sigma = { rules: SET_ON };
  const pipeline = new AnalysisPipeline({
    incrementalMerge,
    sigmaGrader: createSigmaImportGrader(() => sigma.rules, { enabled: () => true }),
    stateStore,
    stateLock,
    superTimelineStore,
    iocAttributionStore: labels,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const options = {
    pipeline,
    stateStore,
    stateLock,
    superTimelineStore,
    importLock,
    importUndoStore: new ImportUndoStore(cases),
    forensicGateControlStore: new ForensicGateControlStore(cases),
    cloudRecordStore: new CloudRecordStore(cases),
    tagsStore: new TagsStore(cases),
    taggerStore: new TaggerStore(join(root, "user.yaml"), [rules]),
  } as unknown as AppOptions;
  const app = createApp(cases, options);
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const load = () => stateStore.load("c1");
  const importFile = async (text: string, filename: string) => {
    const imports = async () =>
      (await load()).timeline.filter((t) => t.description.includes(" import")).length;
    const before = await imports();
    const res = await request(app).post("/cases/c1/import").send({ text, filename });
    expect(res.status).toBe(202);
    await pollFor(`the import of ${filename}`, async () => ((await imports()) > before ? true : null));
    await importLock.runExclusive("c1", async () => undefined);
  };
  const label = async (value: string | null) => {
    const res = await request(app).put("/cases/c1/ioc-attribution").send({ value: BAD, label: value });
    expect(res.status, JSON.stringify(res.body)).toBe(200);
  };
  const edit = async (fn: (s: InvestigationState) => InvestigationState) => stateStore.save(fn(await load()));
  await importFile(FIRST, "first.json");
  return {
    cases,
    sigma,
    app,
    options,
    stateStore,
    stateLock,
    superTimelineStore,
    importLock,
    rules,
    importFile,
    label,
    load,
    edit,
  };
}
type World = Awaited<ReturnType<typeof world>>;

/** What an analyst reads of a row; ids, stored names and wall-clock stamps differ between two cases. */
const view = (e: ForensicEvent) => ({
  timestamp: e.timestamp,
  severity: e.severity,
  description: e.description,
  raise: e.attackerRaise,
  taggerRaisedFrom: e.taggerRaisedFrom,
  mitre: [...e.mitreTechniques].sort(),
  provenance: e.provenance,
  sources: e.sources,
  count: e.count,
  revisions: e.revisions?.map((r) => ({ ...r, at: "" })),
  network: e.canonical?.network,
});
const byText = (
  a: { timestamp: string; description: string },
  b: { timestamp: string; description: string },
) => a.timestamp.localeCompare(b.timestamp) || a.description.localeCompare(b.description);
async function reading(w: World) {
  const superRows: ForensicEvent[] = [];
  for await (const page of w.superTimelineStore.eventBatches("c1")) superRows.push(...page);
  return {
    forensic: (await w.load()).forensicTimeline.map(view).sort(byText),
    raw: superRows
      .map((e) => ({
        timestamp: e.timestamp,
        severity: e.severity,
        description: e.description,
        raise: e.attackerRaise,
      }))
      .sort(byText),
  };
}

const agentDelta = (forensicEvents: unknown[]) =>
  deltaSchema.parse({
    findings: [],
    iocs: [],
    mitreTechniques: [],
    threadsOpened: [],
    threadsClosed: [],
    timelineNote: "",
    summary: "",
    forensicEvents,
  });

const STEPS: [string, (w: World) => Promise<void>][] = [
  ["nothing", async () => {}],
  ["the same file again", (w) => w.importFile(FIRST, "again.json")],
  ["a new file", (w) => w.importFile(SECOND, "second.json")],
  [
    "a new file, then its Undo",
    async (w) => {
      await w.importFile(SECOND, "second.json");
      expect((await request(w.app).post("/cases/c1/import/undo")).status).toBe(200);
    },
  ],
  [
    "a manual tagger run",
    async (w) => {
      await writeFile(w.rules, RULES);
      const res = await request(w.app).post("/cases/c1/tagger/run");
      expect(res.status, JSON.stringify(res.body)).toBe(200);
    },
  ],
  [
    "a Sigma re-grade",
    async (w) => {
      w.sigma.rules = SET_OFF;
      const res = await request(w.app).post("/cases/c1/sigma/regrade").send({});
      expect(res.status, JSON.stringify(res.body)).toBeLessThan(300);
      await pollFor("the re-grade", async () => {
        const row = (await w.load()).forensicTimeline.find((e) => /BatchUpdateFindings/.test(e.description));
        return row?.canonical?.producer.sigmaMatches?.length ? null : true;
      });
      await w.stateLock.runExclusive("c1", async () => undefined);
    },
  ],
  [
    "an Athar match",
    async (w) => {
      await w.edit((s) => ({
        ...s,
        iocs: s.iocs.map((i): IOC =>
          i.value === BAD
            ? {
                ...i,
                extractedFrom: s.forensicTimeline.map((e) => e.id),
                enrichments: [
                  {
                    source: "Athar (via Shodan)",
                    provider: "Shodan",
                    verdict: "suspicious" as const,
                    fetchedAt: "2026-12-01T00:00:00Z",
                    status: "live" as const,
                    fingerprints: [
                      {
                        ruleId: "r",
                        ruleTitle: "C2 - test certificate",
                        author: "Rule Author",
                        rulePath: "c2/t.yml",
                        family: "test",
                        category: "c2",
                        confidence: "high",
                        port: 31337,
                      },
                    ],
                  },
                ],
              }
            : i,
        ),
      }));
      const step = createAtharSeverityStep({
        options: w.options,
        runStateExclusive: (c, fn) => w.stateLock.runExclusive(c, fn),
        markOutOfDate: async () => {},
        now: () => "2026-12-03T00:00:00.000Z",
      });
      expect((await step("c1"))[0]?.raised).toBeGreaterThan(0);
    },
  ],
  [
    "an agent's update of a row it read",
    async (w) => {
      const row = (await w.load()).forensicTimeline.find((e) => /CreateAccessKey/.test(e.description))!;
      const deps = {
        store: w.cases,
        options: w.options,
        importLock: w.importLock,
        runStateExclusive: <T>(c: string, fn: () => Promise<T>) => w.stateLock.runExclusive(c, fn),
        pushImportCheckpoint: async () => {},
        serverLogger: console as unknown as Logger,
      };
      await applyAgentDelta(deps, "c1", "test-agent", agentDelta([{ ...row, mitreTechniques: ["T1098"] }]));
    },
  ],
  [
    "a second reading of a row (a fold)",
    async (w) => {
      const row = (await w.load()).forensicTimeline.find((e) =>
        /AuthorizeSecurityGroup/.test(e.description),
      )!;
      const deps = {
        store: w.cases,
        options: w.options,
        importLock: w.importLock,
        runStateExclusive: <T>(c: string, fn: () => Promise<T>) => w.stateLock.runExclusive(c, fn),
        pushImportCheckpoint: async () => {},
        serverLogger: console as unknown as Logger,
      };
      await applyAgentDelta(
        deps,
        "c1",
        "test-agent",
        agentDelta([{ ...row, id: "copy-1", sources: ["Second tool"] }]),
      );
    },
  ],
];

// protects=removing the label gives back what the case would have been, and the order of label and step
// does not matter; fails_when=any grade, note, technique, revision or raw-record copy differs between the
// two cases; no_claim=paths not in STEPS (bulk Velociraptor and promotion have their own tests), and the
// synthesis of either case
describe.each([
  ["whole-case merge", false],
  ["incremental merge", true],
])("label, X, remove the label = X (#4029), %s", (_merge, incremental) => {
  it.each(STEPS)(
    "%s",
    async (_name, step) => {
      const [labelled, plain] = await Promise.all([world(incremental), world(incremental)]);
      await labelled.label("attacker");
      const raised = (await labelled.load()).forensicTimeline.filter((e) => e.attackerRaise);
      expect(raised.length).toBeGreaterThan(0);
      expect(
        (await labelled.load()).forensicTimeline.find((e) => /CreateUser/.test(e.description))?.attackerRaise,
      ).toBeUndefined();
      await step(labelled);
      await step(plain);
      const labelledFirst = await reading(labelled);
      await labelled.label(null);
      expect(await reading(labelled)).toEqual(await reading(plain));
      await plain.label("attacker");
      expect(await reading(plain)).toEqual(labelledFirst);
      expect(labelledFirst.raw.every((e) => !e.raise)).toBe(true);
    },
    30_000,
  );
});
