// #3323: a temporary artifact's name must identify its definition, so two overlapping launches whose
// descriptions share a prefix can never register over each other and swap queries.
import { describe, it, expect } from "vitest";
import { slugify, tempArtifactLabel, tempArtifactName } from "../../src/analysis/veloTempArtifactName.js";
import { parseVelociraptorJson } from "../../src/analysis/velociraptorImport.js";
import { correlateEvents } from "../../src/analysis/correlate.js";
import { ARTIFACT_RE } from "../../src/integrations/velociraptor/artifactRefs.js";
import {
  VelociraptorClient,
  type VelociraptorApiConfig,
  type VqlRunner,
} from "../../src/integrations/velociraptor/velociraptorApi.js";

const cfg: VelociraptorApiConfig = {
  apiConfigPath: "/tmp/api.config.yaml",
  binary: "velociraptor",
  timeoutMs: 5000,
  maxRows: 3,
  maxOutputBytes: 1024,
};

// Velociraptor refuses a name part that starts with a digit; every segment must start with a letter or _.
function expectValidName(name: string): void {
  expect(ARTIFACT_RE.test(name)).toBe(true);
  for (const part of name.split(".")) expect(part).toMatch(/^[A-Za-z_]/);
}

const render = (q: string) => (name: string) => `name: ${name}\nsources:\n  - query: ${q}\n`;

describe("slugify", () => {
  it("keeps alphanumerics, caps at 48 and falls back to Pivot", () => {
    expect(slugify("services on WIN11")).toBe("services_on_WIN11");
    expect(slugify("x".repeat(60))).toHaveLength(48);
    expect(slugify("--")).toBe("Pivot");
  });
  it("gives a digit-leading slug a letter first", () => {
    expect(slugify("2026 triage")).toBe("P2026_triage");
  });
});

describe("tempArtifactName", () => {
  it("differs for different definitions under one description", () => {
    const a = tempArtifactName("Custom.Collect.Companion.", "same", render("SELECT 1"));
    const b = tempArtifactName("Custom.Collect.Companion.", "same", render("SELECT 2"));
    expect(a).not.toBe(b);
  });
  it("is stable for an identical definition", () => {
    const a = tempArtifactName("Custom.Collect.Companion.", "same", render("SELECT 1"));
    expect(tempArtifactName("Custom.Collect.Companion.", "same", render("SELECT 1"))).toBe(a);
  });
  it("is a valid Velociraptor name with a 128-bit digest segment", () => {
    const n = tempArtifactName("Custom.Collect.Companion.", "2026 triage", render("SELECT 1"));
    expectValidName(n);
    expect(n).toMatch(/^Custom\.Collect\.Companion\.P2026_triage\.D[0-9a-f]{32}$/);
  });
});

// Two requests for the same artifact on the same long host name, differing only in the UTC window.
const DESC_A = "Collect Windows.EventLogs.Evtx on host-a-long-name.example.test (2026-11-02 08:00-09:00 UTC)";
const DESC_B = "Collect Windows.EventLogs.Evtx on host-a-long-name.example.test (2026-11-02 08:00-18:00 UTC)";
const VQL_A =
  "SELECT * FROM Artifact.Windows.EventLogs.Evtx(DateAfter='2026-11-02T08:00:00Z', DateBefore='2026-11-02T09:00:00Z')";
const VQL_B =
  "SELECT * FROM Artifact.Windows.EventLogs.Evtx(DateAfter='2026-11-02T08:00:00Z', DateBefore='2026-11-02T18:00:00Z')";

function capture(reply: unknown) {
  const programs: string[] = [];
  const runner: VqlRunner = async (statements) => {
    programs.push(statements[0]);
    return { rows: [reply], raw: "" };
  };
  return { runner, programs };
}

// The `name:` registered by the program's artifact_set definition.
const registeredName = (program: string) => /\nname: (\S+)\n/.exec("\n" + program.split("'''")[1])?.[1];

describe("collectOnClient temporary artifact name (#3323)", () => {
  it("registers, schedules and returns one name per definition", async () => {
    const { runner, programs } = capture({ Flow: { flow_id: "F.1" } });
    const client = new VelociraptorClient(cfg, runner);
    const a = await client.collectOnClient("C.abc", VQL_A, DESC_A);
    const b = await client.collectOnClient("C.abc", VQL_B, DESC_B);
    const again = await client.collectOnClient("C.abc", VQL_A, DESC_A);
    const sameDesc = await client.collectOnClient("C.abc", VQL_B, DESC_A); // identical description, different query
    expect(sameDesc.artifact).not.toBe(a.artifact);
    expect(a.artifact).not.toBe(b.artifact);
    expect(again.artifact).toBe(a.artifact);
    for (const [res, prog, vql] of [
      [a, programs[0], VQL_A],
      [b, programs[1], VQL_B],
    ] as const) {
      expectValidName(res.artifact);
      expect(registeredName(prog)).toBe(res.artifact);
      expect(prog).toContain(`collect_client(client_id='C.abc', artifacts=['${res.artifact}'])`);
      expect(prog).toContain(vql);
    }
  });
});

describe("launchHunt temporary artifact name (#3323)", () => {
  it("registers, schedules and returns one name per definition", async () => {
    const { runner, programs } = capture({ Hunt: { HuntId: "H.1" } });
    const client = new VelociraptorClient(cfg, runner);
    const a = await client.launchHunt(VQL_A, DESC_A);
    const b = await client.launchHunt(VQL_B, DESC_B);
    const again = await client.launchHunt(VQL_A, DESC_A);
    const sameDesc = await client.launchHunt(VQL_B, DESC_A); // identical description, different query
    expect(sameDesc.artifact).not.toBe(a.artifact);
    expect(a.artifact).not.toBe(b.artifact);
    expect(again.artifact).toBe(a.artifact);
    for (const [res, prog, vql] of [
      [a, programs[0], VQL_A],
      [b, programs[1], VQL_B],
    ] as const) {
      expectValidName(res.artifact);
      expect(registeredName(prog)).toBe(res.artifact);
      expect(prog).toContain(`artifacts='${res.artifact}'`);
      expect(prog).toContain(vql);
    }
  });
});

describe("tempArtifactLabel (#3323 review)", () => {
  const D = "D" + "0123456789abcdef".repeat(2);
  it("drops the generated digest from a Companion temporary artifact, keeping any source", () => {
    expect(tempArtifactLabel(`Custom.Collect.Companion.svc_on_WIN11.${D}`)).toBe(
      "Custom.Collect.Companion.svc_on_WIN11",
    );
    expect(tempArtifactLabel(`Custom.Hunt.Companion.Prefetch_detection.${D}/Pivot0`)).toBe(
      "Custom.Hunt.Companion.Prefetch_detection/Pivot0",
    );
  });
  it("leaves every other artifact name alone", () => {
    for (const n of [
      "Windows.EventLogs.Evtx",
      `Custom.Other.${D}`,
      "Custom.Collect.Companion.legacy_name",
      `Custom.DFIRCompanion.AIAgentForensics.${D}`,
    ])
      expect(tempArtifactLabel(n)).toBe(n);
  });
});

// The importer reads events by a label that must not depend on the launch's digest: the same log
// record collected through two overlapping windows is one event, and a "detection"-named hunt keeps
// its detection grading.
describe("importing results of digest-named launches (#3323 review)", () => {
  const record = {
    System: {
      EventID: 1102,
      Channel: "Security",
      Computer: "WS01",
      TimeCreated: "2026-11-02T08:30:00Z",
      EventRecordID: 173,
    },
    EventData: { SubjectUserName: "alice" },
  };
  const nameA = tempArtifactName("Custom.Collect.Companion.", DESC_A, render(VQL_A));
  const nameB = tempArtifactName("Custom.Collect.Companion.", DESC_B, render(VQL_B));

  it("gives the same record the same description whichever window collected it", () => {
    const a = parseVelociraptorJson(JSON.stringify({ [`${nameA}/Pivot0`]: [record] })).events;
    const b = parseVelociraptorJson(JSON.stringify({ [`${nameB}/Pivot0`]: [record] })).events;
    expect(a.length).toBeGreaterThan(0);
    expect(a.map((e) => e.description)).toEqual(b.map((e) => e.description));
    expect(a[0].description).not.toContain(".D");
    // Both imports together are one row once correlation merges them, not two.
    const merged = correlateEvents(
      [...a, ...b].map((e, i) => ({ ...e, id: `e${i}`, relatedFindingIds: [], sourceScreenshots: [] })),
    );
    expect(merged).toHaveLength(a.length);
  });

  it("keeps a detection-named hunt's High verdict", () => {
    const name = tempArtifactName("Custom.Hunt.Companion.", "Prefetch detection", render("SELECT 1"));
    const row = { _Source: name, RuleName: "Suspicious prefetch", Severity: "High", Executable: "app.exe" };
    const legacy = parseVelociraptorJson(
      JSON.stringify([{ ...row, _Source: "Custom.Hunt.Companion.Prefetch_detection" }]),
    ).events;
    const events = parseVelociraptorJson(JSON.stringify([row])).events;
    expect(events.map((e) => e.severity)).toEqual(legacy.map((e) => e.severity));
    expect(events[0]?.severity).toBe("High");
  });

  it("stamps a partly read launch with the same label its events carry", () => {
    const events = parseVelociraptorJson(JSON.stringify({ [nameA]: [record] }), {
      partlyReadArtifact: nameA,
    }).events;
    expect(events.length).toBeGreaterThan(0);
    for (const e of events) expect(e.partlyReadArtifact).toBe(e.artifactName);
  });
});
