import { describe, it, expect, beforeEach, vi } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { MockProvider } from "../../src/providers/provider.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { CloudStateStore } from "../../src/analysis/cloudStateStore.js";
import { parseCloudSnapshot } from "../../src/analysis/cloudSnapshotParse.js";
import { detectImportKind } from "../../src/analysis/importDetect.js";

// #4012 end to end: Microsoft-Extractor-Suite RiskyUsers / RiskyEvents exports through the
// deterministic snapshot import, then a synthesis that names one account and not the other.

const USER_HEADER = [
  "Id",
  "IsDeleted",
  "IsProcessing",
  "RiskDetail",
  "RiskLastUpdatedDateTime",
  "RiskLevel",
  "RiskState",
  "UserDisplayName",
  "UserPrincipalName",
  "AdditionalProperties",
];
const userRow = (upn: string, level: string, state: string, updated: string, detail = "none"): string[] => [
  "00000000-0000-0000-0000-000000000001",
  "False",
  "False",
  detail,
  updated,
  level,
  state,
  "Example",
  upn,
  "",
];
const csv = (header: string[], rows: string[][]): string =>
  [header, ...rows].map((r) => r.map((v) => `"${v}"`).join(",")).join("\n");

const EVENT_HEADER = [
  "Activity",
  "ActivityDateTime",
  "CorrelationId",
  "DetectedDateTime",
  "IPAddress",
  "Id",
  "City",
  "CountryOrRegion",
  "RiskDetail",
  "RiskEventType",
  "RiskLevel",
  "RiskState",
  "UserPrincipalName",
];

const USERS_FILE = "20261021-090000-RiskyUsers.csv";

const users = (rUserState = "atRisk", detail = "none"): string =>
  csv(USER_HEADER, [
    userRow("adm.user@example.test", "medium", "atRisk", "20/10/2026 8:05:00 PM"),
    userRow("r.user@example.test", "medium", rUserState, "20/10/2026 8:40:00 PM", detail),
  ]);

const DELTA = JSON.stringify({
  findings: [
    {
      id: "f1",
      severity: "High",
      title: "adm.user account used by the attacker",
      description: "adm.user signed in from an unfamiliar address and ran the attacker tooling.",
      relatedEventIds: ["seed1"],
      mitreTechniques: [],
      relatedIocs: [],
      status: "open",
      confidence: 70,
    },
  ],
  keyQuestions: [
    {
      id: "q_compromised_users",
      question: "Which user accounts are compromised?",
      status: "answered",
      answer: "adm.user@example.test",
      pointer: "f1",
      relatedFindingIds: ["f1"],
    },
  ],
  iocs: [],
  mitreTechniques: [],
  forensicEvents: [],
  threadsOpened: [],
  threadsClosed: [],
  timelineNote: "",
  summary: "s",
});

let stateStore: StateStore;
let pipeline: AnalysisPipeline;
let provider: MockProvider;

beforeEach(async () => {
  const root = await mkdtemp(join(tmpdir(), "dfir-entrarisk-"));
  const caseStore = new CaseStore(root);
  await caseStore.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: "mock" });
  stateStore = new StateStore(caseStore);
  provider = new MockProvider("mock", DELTA);
  pipeline = new AnalysisPipeline({
    provider,
    stateStore,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
    cloudStateStore: new CloudStateStore(caseStore),
  });
  const state = await stateStore.load("c1");
  await stateStore.save({
    ...state,
    forensicTimeline: [
      {
        id: "seed1",
        timestamp: "2026-10-20T20:00:00Z",
        description: "adm.user signed in from 203.0.113.9 and ran a tool",
        severity: "High",
        mitreTechniques: [],
        relatedFindingIds: [],
        sourceScreenshots: [],
      },
    ],
  });
});

const importFile = (name: string, text: string) =>
  pipeline.importCloudSnapshot("c1", text, {
    label: `0001_${name}`,
    idPrefix: name,
    importedAt: "2026-10-22T00:00:00Z",
  });

describe("Entra ID Protection exports (#4012)", () => {
  it("both MES files are read deterministically, not sent to AI extraction", () => {
    expect(detectImportKind(USERS_FILE, users())).toBe("cloudsnapshot");
    const events = csv(EVENT_HEADER, [
      [
        "signin",
        "20/10/2026 8:30:00 PM",
        "c",
        "20/10/2026 8:41:00 PM",
        "203.0.113.5",
        "d1",
        "Exampleville",
        "ZZ",
        "none",
        "unlikelyTravel",
        "medium",
        "atRisk",
        "r.user@example.test",
      ],
    ]);
    const name = "20261021-090000-RiskyEvents.csv";
    expect(detectImportKind(name, events)).toBe("cloudsnapshot");
    const parsed = parseCloudSnapshot(events, { label: name, importedAt: "2026-10-22T00:00:00Z" });
    expect(parsed.shape).toBe("riskDetections");
    expect(parsed.events[0].timestamp).toBe("2026-10-20T20:30:00Z");
    expect(parsed.events[0].severity).toBe("Low");
    expect(parsed.events[0].description).toContain("unlikelyTravel from 203.0.113.5");
  });

  it("times a risky-user row at Entra's last update, read day-first", async () => {
    const state = await importFile(USERS_FILE, users());
    const row = state.forensicTimeline.find((e) => e.description.includes("r.user@example.test"));
    expect(row?.timestamp).toBe("2026-10-20T20:40:00Z");
    expect(row?.severity).toBe("Low");
  });

  it("shows the risk beside the named account and raises one Medium lead for the unnamed one", async () => {
    await importFile(USERS_FILE, users());
    const state = await pipeline.synthesize("c1", { force: true });

    const f1 = state.findings.find((f) => f.id === "f1");
    expect(f1?.identityRisk?.[0]).toMatch(/^Entra risk: medium, at risk — adm\.user@example\.test/);
    const q = state.keyQuestions.find((k) => k.id === "q_compromised_users");
    expect(q?.identityRisk?.[0]).toContain("Entra risk: medium, at risk");

    const leads = state.findings.filter((f) => f.id.startsWith("f-entrarisk-"));
    expect(leads).toHaveLength(1);
    expect(leads[0].severity).toBe("Medium");
    expect(leads[0].title).toBe(
      "Entra rates r.user@example.test at risk (medium, 2026-10-20 20:40 UTC); no finding covers it",
    );

    // A second run keeps exactly one.
    const again = await pipeline.synthesize("c1", { force: true });
    expect(again.findings.filter((f) => f.id.startsWith("f-entrarisk-"))).toHaveLength(1);
  });

  it("gives the model the at-risk accounts", async () => {
    await importFile(USERS_FILE, users());
    const spy = vi.spyOn(provider, "analyze");
    await pipeline.synthesize("c1", { force: true });
    const sent = JSON.stringify(spy.mock.calls[0]);
    expect(sent).toContain("ACCOUNTS MICROSOFT RATES AT RISK");
    expect(sent).toContain("Entra risk: medium, at risk — r.user@example.test");
  });

  it("a dismissed risk raises no lead", async () => {
    await importFile(USERS_FILE, users("dismissed", "adminDismissedAllRiskForUser"));
    const state = await pipeline.synthesize("c1", { force: true });
    expect(state.findings.filter((f) => f.id.startsWith("f-entrarisk-"))).toHaveLength(0);
  });
});
