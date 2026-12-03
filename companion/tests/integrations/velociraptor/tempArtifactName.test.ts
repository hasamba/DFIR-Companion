// #3323: a temporary artifact's name must identify its definition, so two overlapping launches whose
// descriptions share a prefix can never register over each other and swap queries.
import { describe, it, expect } from "vitest";
import { slugify, tempArtifactName } from "../../../src/integrations/velociraptor/tempArtifactName.js";
import { ARTIFACT_RE } from "../../../src/integrations/velociraptor/artifactRefs.js";
import {
  VelociraptorClient,
  type VelociraptorApiConfig,
  type VqlRunner,
} from "../../../src/integrations/velociraptor/velociraptorApi.js";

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
