import { describe, it, expect } from "vitest";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { AnonControlStore } from "../../src/analysis/anonControl.js";
import { AssetOverridesStore } from "../../src/analysis/assetOverrides.js";
import { AnonMapStore } from "../../src/analysis/anonMap.js";
import { DiscoveredEntitiesStore } from "../../src/analysis/anonDiscovered.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import type { Finding } from "../../src/analysis/stateTypes.js";
import type { CaseFleetInventory } from "../../src/analysis/velociraptorClientStore.js";
import type { AIProvider, AnalyzeRequest, AnalyzeResult } from "../../src/providers/provider.js";

// #3140: synthesis resolves a short host name through the case's Velociraptor client list and renders
// the FQDN. The request masker must know that FQDN whole, so the internal domain never reaches the
// provider, and the analyst-facing output must get the real name back.

class CapturingProvider implements AIProvider {
  readonly name = "capture";
  readonly model = "capture-model";
  prompts: string[] = [];
  constructor(private readonly title: (prompt: string) => string) {}
  async analyze(req: AnalyzeRequest): Promise<AnalyzeResult> {
    this.prompts.push(req.userPrompt);
    return {
      rawText: JSON.stringify({
        findings: [
          {
            id: "f1",
            severity: "High",
            title: this.title(req.userPrompt),
            description: "activity",
            relatedIocs: [],
            mitreTechniques: [],
            status: "open",
            relatedEventIds: ["e1"],
          },
        ],
        iocs: [],
        mitreTechniques: [],
        attackerPath: "",
        summary: "",
        threadsOpened: [],
        threadsClosed: [],
        keyQuestions: [],
        nextSteps: [],
        forensicEvents: [],
        timelineNote: "",
      }),
    };
  }
}

const fleet = (clients: { clientId: string; hostname: string; fqdn: string }[]): CaseFleetInventory => ({
  load: async () => ({ updatedAt: "2026-01-01T00:00:00Z", clients: clients }),
});

async function setup(
  clients: { clientId: string; hostname: string; fqdn: string }[],
  asset = "host-a",
  categories: Partial<Record<"HOST" | "DOMAIN", boolean>> = {},
  priorFindings: Finding[] = [],
) {
  const root = await mkdtemp(join(tmpdir(), "dfir-fleetmask-"));
  const cases = new CaseStore(root);
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const s = emptyState("c1");
  s.forensicTimeline = [
    {
      id: "e1",
      timestamp: "2026-01-01T00:00:00Z",
      description: "process run, two files recovered",
      severity: "High",
      mitreTechniques: [],
      relatedFindingIds: [],
      sourceScreenshots: [],
      asset,
    },
  ];
  s.findings = priorFindings;
  await stateStore.save(s);
  const anonStore = new AnonControlStore(cases);
  const control = await anonStore.load("c1");
  await anonStore.save("c1", { ...control, categories: { ...control.categories, ...categories } });
  // The model echoes exactly what the event's host tag showed it, so the stored finding proves the
  // tag held one whole token and that the token restores to the full name.
  const provider = new CapturingProvider((p) => `exec on ${p.match(/<host:([^>]*)>/)?.[1] ?? "nothing"}`);
  const pipeline = new AnalysisPipeline({
    provider,
    stateStore,
    anonStore,
    assetOverridesStore: new AssetOverridesStore(cases),
    velociraptorClientStore: fleet(clients),
    imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
  });
  return { pipeline, provider, stateStore, cases, anonStore };
}

const FQDN = "host-a.corp.example.com";

describe("fleet-resolved host names are masked whole (#3140)", () => {
  it("never sends the internal domain of a host the client list resolves", async () => {
    const { pipeline, provider } = await setup([{ clientId: "C.1111", hostname: "host-a", fqdn: FQDN }]);
    await pipeline.synthesize("c1", { force: true });
    const prompt = provider.prompts.join("\n");
    expect(prompt).toMatch(/<host:ANON_HOST_\d+>/);
    expect(prompt.toLowerCase()).not.toContain("corp.example.com");
    expect(prompt.toLowerCase()).not.toContain("host-a");
  });

  it("restores the full real name in the analyst-facing findings", async () => {
    const { pipeline, stateStore } = await setup([{ clientId: "C.1111", hostname: "host-a", fqdn: FQDN }]);
    await pipeline.synthesize("c1", { force: true });
    const out = await stateStore.load("c1");
    expect(out.findings[0]?.title).toBe(`exec on ${FQDN}`);
  });

  it("leaves ordinary words alone when the fleet holds a client of that name", async () => {
    const { pipeline, provider } = await setup([
      { clientId: "C.1111", hostname: "host-a", fqdn: FQDN },
      { clientId: "C.2222", hostname: "files", fqdn: "files.other.example.org" },
    ]);
    await pipeline.synthesize("c1", { force: true });
    expect(provider.prompts.join("\n")).toContain("two files recovered");
  });

  it("masks a long fleet FQDN whole instead of clipping it inside the domain", async () => {
    const long = "host-a.department-of-very-long-names.region-one.corp.example.com";
    const { pipeline, provider, stateStore } = await setup([
      { clientId: "C.1111", hostname: "host-a", fqdn: long },
    ]);
    await pipeline.synthesize("c1", { force: true });
    const prompt = provider.prompts.join("\n").toLowerCase();
    expect(prompt).not.toContain("department-of-very-long-names");
    expect(prompt).not.toContain("corp.example");
    expect((await stateStore.load("c1")).findings[0]?.title).toBe(`exec on ${long}`);
  });

  it("masks a fleet FQDN whose host label has an underscore", async () => {
    const { pipeline, provider } = await setup(
      [{ clientId: "C.1111", hostname: "HOSTNAME_1", fqdn: "HOSTNAME_1.lab.example.net" }],
      "HOSTNAME_1",
    );
    await pipeline.synthesize("c1", { force: true });
    const prompt = provider.prompts.join("\n").toLowerCase();
    expect(prompt).not.toContain("lab.example.net");
    expect(prompt).not.toContain("hostname_1");
  });

  it("masks the domain when the case masks internal domains but not host names", async () => {
    const { pipeline, provider } = await setup(
      [{ clientId: "C.1111", hostname: "host-a", fqdn: FQDN }],
      "host-a",
      { HOST: false },
    );
    await pipeline.synthesize("c1", { force: true });
    expect(provider.prompts.join("\n").toLowerCase()).not.toContain("corp.example.com");
  });

  it("never sends a piece of the domain when a long finding is cut across the name (#3151)", async () => {
    // The echo keeps 257 head characters; the FQDN spans 243..266, so a raw cut kept
    // "host-a.corp.ex": the short name was masked and "corp.ex" went in clear.
    const said =
      "seen ".repeat(48) + "on " + FQDN + " then " + "moved laterally across the estate ".repeat(3);
    const prior: Finding = {
      id: "f0",
      severity: "High",
      title: "lateral movement",
      description: said,
      relatedIocs: [],
      mitreTechniques: [],
      status: "open",
      relatedEventIds: ["e1"],
      sourceScreenshots: [],
      firstSeen: "2026-01-01T00:00:00Z",
      lastUpdated: "2026-01-01T00:00:00Z",
    };
    const { pipeline, provider } = await setup(
      [{ clientId: "C.1111", hostname: "host-a", fqdn: FQDN }],
      "host-a",
      {},
      [prior],
    );
    await pipeline.synthesize("c1", { force: true });
    const prompt = provider.prompts.join("\n").toLowerCase();
    expect(prompt).toContain("said: seen seen");
    expect(prompt).not.toContain("host-a");
    expect(prompt).not.toContain("corp.ex");
  });

  it("never sends the domain of a restored name once the client list no longer holds it (#3150)", async () => {
    // Run 1 restores the FQDN into a saved finding. Run 2 has no client list (a refreshed fleet, or a
    // CLI run): the masker knows only the short name, and the echoed finding must still go out whole.
    const first = await setup([{ clientId: "C.1111", hostname: "host-a", fqdn: FQDN }]);
    const stores = (c: CaseStore) => ({
      anonMapStore: new AnonMapStore(c),
      discoveredStore: new DiscoveredEntitiesStore(c),
    });
    const run1 = new AnalysisPipeline({
      provider: first.provider,
      stateStore: first.stateStore,
      anonStore: first.anonStore,
      velociraptorClientStore: fleet([{ clientId: "C.1111", hostname: "host-a", fqdn: FQDN }]),
      imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
      ...stores(first.cases),
    });
    await run1.synthesize("c1", { force: true });
    expect((await first.stateStore.load("c1")).findings[0]?.title).toBe(`exec on ${FQDN}`);

    const provider = new CapturingProvider(() => "again");
    const run2 = new AnalysisPipeline({
      provider,
      stateStore: first.stateStore,
      anonStore: first.anonStore,
      imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
      ...stores(first.cases),
    });
    await run2.synthesize("c1", { force: true });
    const prompt = provider.prompts.join("\n").toLowerCase();
    expect(prompt).toContain("exec on anon_host_");
    expect(prompt).not.toContain("corp.example.com");
    expect(prompt).not.toContain("host-a");
  });
});
