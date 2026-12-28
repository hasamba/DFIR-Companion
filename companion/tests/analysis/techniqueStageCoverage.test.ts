// #4327 — an event whose technique has no stage gets no card on the attack path. Every technique our
// importers, tag rules and bundled rule packs assign must have one, here and in the dashboard's copy.
import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { parseCloudActivity } from "../../src/analysis/cloudActivityImport.js";
import { deriveCockpitStoryYielding } from "../../src/analysis/cockpitStoryYielding.js";
import { TECHNIQUE_TACTIC, tacticForTechniques } from "../../src/analysis/mitreTactics.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";

const ROOT = resolve(__dirname, "../..");
const read = (path: string): string => readFileSync(path, "utf8");

const ADDED: Record<string, string> = {
  T1609: "Execution",
  T1525: "Persistence",
  T1542: "Persistence",
  T1221: "Defense Evasion",
  T1578: "Defense Evasion",
  T1666: "Defense Evasion",
  T1685: "Defense Evasion",
  T1686: "Defense Evasion",
  T1528: "Credential Access",
  T1557: "Credential Access",
  T1217: "Discovery",
  T1580: "Discovery",
  T1615: "Discovery",
  T1619: "Discovery",
  T1654: "Discovery",
  T1530: "Collection",
  T1537: "Exfiltration",
};

// Resource Development happens on the attacker's own side and has no stage card.
const NO_STAGE = ["T1583", "T1584", "T1587", "T1588", "T1608"];

// ATT&CK v19 split Defense Evasion in two; our stage keeps the name DFIR-IRIS looks up.
const shortnames = (stage: string): string[] =>
  stage === "Defense Evasion" ? ["stealth", "defense-impairment"] : [stage.toLowerCase().replace(/ /g, "-")];

function filesUnder(dir: string, ext: RegExp): string[] {
  return readdirSync(dir, { recursive: true, encoding: "utf8" })
    .filter((f) => ext.test(f))
    .map((f) => join(dir, f));
}

// base technique -> one file that assigns it. Reads what is assigned: quoted ids in code (comments
// skipped), `mitre:` in tags.yaml, and the `attack.tNNNN` tags of the rule packs.
function assignedTechniques(): Map<string, string> {
  const found = new Map<string, string>();
  const collect = (path: string, text: string, re: RegExp): void => {
    for (const m of text.matchAll(re)) found.set(m[1].toUpperCase(), path.slice(ROOT.length + 1));
  };
  // The tables of names and stages, and the emulation plan's list of what cannot be emulated, assign nothing.
  const tables = /(?:attackTechniqueNames|mitreTactics|adversaryEmulation)\.ts$/;
  for (const path of filesUnder(join(ROOT, "src"), /\.ts$/)) {
    if (tables.test(path)) continue;
    const code = read(path)
      .replace(/^\s*(?:\/\/|\*|\/\*).*$/gm, "")
      .replace(/\s\/\/ .*$/gm, "");
    collect(path, code, /["'`](T1\d{3})(?:\.\d{3})?["'`]/g);
  }
  const tags = join(ROOT, "data/tags.yaml");
  for (const line of read(tags)
    .split("\n")
    .filter((l) => /^\s*mitre:/.test(l)))
    collect(tags, line, /\b(T1\d{3})/g);
  for (const path of filesUnder(join(ROOT, "data"), /\.ya?ml$/))
    collect(path, read(path), /^\s*-\s*["']?attack\.(t1\d{3})/gim);
  return found;
}

describe("a stage for every technique we assign (#4327)", () => {
  it("gives the added techniques a stage that ATT&CK lists for them", () => {
    const matrix = JSON.parse(read(join(ROOT, "data/attack-matrix.json"))) as {
      techniques: { id: string; tactics: string[] }[];
    };
    for (const [id, stage] of Object.entries(ADDED)) {
      expect(tacticForTechniques([id]), id).toBe(stage);
      const official = matrix.techniques.find((t) => t.id === id)?.tactics ?? [];
      expect(
        official.some((t) => shortnames(stage).includes(t)),
        id,
      ).toBe(true);
    }
    expect(tacticForTechniques(["T1578.005"])).toBe("Defense Evasion");
  });

  it("fails when an importer or a rule assigns a technique with no stage", () => {
    const assigned = assignedTechniques();
    // The scan reads all three sources.
    for (const id of ["T1609", "T1666", "T1685"]) expect(assigned.has(id), id).toBe(true);
    const missing = [...assigned].filter(([id]) => !tacticForTechniques([id]));
    expect(missing.filter(([id]) => !NO_STAGE.includes(id))).toEqual([]);
    // An exception nothing assigns any more must leave the list.
    expect(missing.map(([id]) => id).sort()).toEqual(NO_STAGE);
  });

  it("keeps the dashboard's kill chain table equal to the server's", () => {
    const js = read(resolve(ROOT, "../public/js/dashboard-kill-chain.js"));
    const table = /const KC_TECHNIQUE_TACTIC = \{([\s\S]*?)\n {2}\};/.exec(js)?.[1] ?? "";
    const copy = Object.fromEntries([...table.matchAll(/(T\d{4}): "([^"]+)"/g)].map((m) => [m[1], m[2]]));
    expect(copy).toEqual(TECHNIQUE_TACTIC);
  });
});

const audit = (
  method: string,
  service: string,
  resourceName: string,
  request: Record<string, unknown>,
): Record<string, unknown> => ({
  timestamp: "2026-05-02T10:00:00.000Z",
  logName: "projects/acme/logs/cloudaudit.googleapis.com%2Factivity",
  resource: { type: "audited_resource", labels: { project_id: "acme" } },
  protoPayload: {
    "@type": "type.googleapis.com/google.cloud.audit.AuditLog",
    serviceName: service,
    methodName: method,
    resourceName,
    request,
    authenticationInfo: { principalEmail: "alice@acme.example" },
    status: {},
  },
});

describe("Now screen: imported cloud events get their card (#4327)", () => {
  it.each([
    ["io.k8s.core.v1.pods.exec.get", "k8s.io", "core/v1/namespaces/web/pods/web-1/exec", "Execution", {}],
    [
      "v1.compute.snapshots.insert",
      "compute.googleapis.com",
      "projects/acme/global/snapshots/s1",
      "Exfiltration",
      { sourceDisk: "projects/globex-lab/zones/z1/disks/d9" }, // from another project (#4330)
    ],
  ])("%s", async (method, service, resource, stage, request) => {
    const { events } = parseCloudActivity(JSON.stringify([audit(method, service, resource, request)]));
    const state = {
      ...emptyState("c1"),
      forensicTimeline: events.map((e, i): ForensicEvent => ({
        ...e,
        id: `e${i}`,
        relatedFindingIds: [],
        sourceScreenshots: [],
      })),
    };
    const story = await deriveCockpitStoryYielding(state);
    expect(story.stages.find((s) => s.tactic === stage)?.worstSeverity).toBe("High");
    expect(story.missingStages).not.toContain(stage);
  });
});
