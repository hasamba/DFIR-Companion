import { describe, it, expect, beforeEach, vi } from "vitest";
import { existsSync } from "node:fs";
import { mkdir, mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildCliPipeline } from "../../src/composition/cliAiRuntime.js";
import { cliCaseFleetInventory, describeCliFleetRead } from "../../src/composition/cliFleetInventory.js";
import { HostMergeDecisionRequired } from "../../src/analysis/hostDuplicateGate.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import type { AIProvider } from "../../src/providers/provider.js";

// #3126: `npm run reanalyze` must read the case's Velociraptor client list like the server does, so
// the duplicate-host gate does not block a synthesis the dashboard would run. The read needs no
// instance secret and creates nothing.

const SET_A = "11111111-aaaa-4aaa-8aaa-111111111111";
const SET_B = "22222222-bbbb-4bbb-8bbb-222222222222";

function ev(id: string, asset: string): ForensicEvent {
  return {
    id,
    timestamp: "2017-03-20T11:41:00Z",
    description: "Sysmon Process create (EID 1)",
    severity: "High",
    mitreTechniques: ["T1078"],
    relatedFindingIds: [],
    sourceScreenshots: [],
    asset,
    sources: ["Sysmon"],
  };
}

let root: string; // parent folder: holds cases/, server-sets/, velociraptor/
let casesRoot: string;
let store: CaseStore;
let stateStore: StateStore;
let analyze: ReturnType<typeof vi.fn>;

const serverSets = () => join(root, "server-sets");
const linksFile = () => join(serverSets(), "links.json");
const inventoryFile = (setId: string) => join(root, "velociraptor", `clients-${setId}.json`);

async function writeLinks(cases: Record<string, string>, defaultId?: string): Promise<void> {
  await mkdir(serverSets(), { recursive: true });
  await writeFile(linksFile(), JSON.stringify({ defaultId, cases }));
}

async function writeInventory(setId: string, clients: object[], truncated = false): Promise<void> {
  await mkdir(join(root, "velociraptor"), { recursive: true });
  await writeFile(
    inventoryFile(setId),
    JSON.stringify({ updatedAt: "2026-11-01T00:00:00Z", clients, ...(truncated ? { truncated } : {}) }),
  );
}

const HOST_A = { clientId: "C.0001", hostname: "host-a", fqdn: "host-a.corp.example.com" };

function cliPipeline(fleet = cliCaseFleetInventory(casesRoot)) {
  const provider = { name: "fake", analyze } as unknown as AIProvider;
  return {
    fleet,
    pipeline: buildCliPipeline({
      store,
      stateStore,
      runtime: { provider, synthesisProvider: provider, ocrRunner: undefined, presidio: undefined },
      fleet,
    }),
  };
}

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "dfir-clifleet-"));
  casesRoot = join(root, "cases");
  store = new CaseStore(casesRoot);
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  stateStore = new StateStore(store);
  analyze = vi.fn(async () => ({ rawText: JSON.stringify({ findings: [], summary: "s" }) }));
  const state = emptyState("c1");
  state.forensicTimeline.push(ev("e0", "host-a.corp.example.com"), ev("e1", "host-a"));
  await stateStore.save(state);
});

describe("reanalyze CLI host resolution reads the case's fleet inventory (#3126)", () => {
  it("synthesizes when only the linked client list joins the short name to its FQDN", async () => {
    await writeLinks({ c1: SET_A });
    await writeInventory(SET_A, [HOST_A]);
    const linksBefore = await readFile(linksFile(), "utf8");
    const invBefore = await readFile(inventoryFile(SET_A), "utf8");

    const { pipeline, fleet } = cliPipeline();
    await pipeline.synthesize("c1");

    expect(analyze).toHaveBeenCalled();
    expect(fleet.lastRead()).toEqual({ kind: "linked", clients: 1, truncated: false });
    // Read-only: no instance secret, no sealed sets file, link and inventory untouched.
    expect(existsSync(join(casesRoot, ".instance-secret"))).toBe(false);
    expect(existsSync(join(serverSets(), "sets.json"))).toBe(false);
    expect(await readFile(linksFile(), "utf8")).toBe(linksBefore);
    expect(await readFile(inventoryFile(SET_A), "utf8")).toBe(invBefore);
  });

  it("builds the fleet from the cases root by default, without being handed one", async () => {
    await writeLinks({ c1: SET_A });
    await writeInventory(SET_A, [HOST_A]);
    const provider = { name: "fake", analyze } as unknown as AIProvider;
    const pipeline = buildCliPipeline({
      store,
      stateStore,
      runtime: { provider, synthesisProvider: provider, ocrRunner: undefined, presidio: undefined },
    });
    await pipeline.synthesize("c1");
    expect(analyze).toHaveBeenCalled();
  });

  it("still stops at the gate when the case is unlinked, even if the default set knows the host", async () => {
    await writeLinks({}, SET_A);
    await writeInventory(SET_A, [HOST_A]);
    const { pipeline, fleet } = cliPipeline();
    const err = await pipeline.synthesize("c1").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(HostMergeDecisionRequired);
    expect(analyze).not.toHaveBeenCalled();
    expect(fleet.lastRead()).toEqual({ kind: "unlinked" });
  });

  it("still stops at the gate when the case's set has a client list without that host", async () => {
    await writeLinks({ c1: SET_B });
    await writeInventory(SET_A, [HOST_A]);
    await writeInventory(SET_B, []);
    const { pipeline, fleet } = cliPipeline();
    const err = await pipeline.synthesize("c1").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(HostMergeDecisionRequired);
    expect(fleet.lastRead()).toEqual({ kind: "linked", clients: 0, truncated: false });
  });

  it("creates no folder or secret when there is no server set store at all", async () => {
    const { fleet } = cliPipeline();
    expect(await fleet.fleet.load("c1")).toEqual({ updatedAt: "", clients: [] });
    expect(fleet.lastRead()).toEqual({ kind: "unlinked" });
    expect(existsSync(serverSets())).toBe(false);
    expect(existsSync(join(root, "velociraptor"))).toBe(false);
    expect(existsSync(join(casesRoot, ".instance-secret"))).toBe(false);
  });

  it("fails open with an empty roster on an unreadable link file, and says so", async () => {
    await mkdir(serverSets(), { recursive: true });
    await writeFile(linksFile(), "{ not json");
    const { fleet } = cliPipeline();
    expect(await fleet.fleet.load("c1")).toEqual({ updatedAt: "", clients: [] });
    const read = fleet.lastRead();
    expect(read?.kind).toBe("unavailable");
    expect(describeCliFleetRead(read!)).toMatch(
      /could not be read.*continued without the Velociraptor client list/,
    );
  });

  it("reports a stopped synthesis, not a fail-open, when the linked set id is malformed", async () => {
    await writeLinks({ c1: "../escape" });
    const { pipeline, fleet } = cliPipeline();
    const err = await pipeline.synthesize("c1").catch((e: unknown) => e);
    expect(err).toBeInstanceOf(Error);
    expect(analyze).not.toHaveBeenCalled();
    const read = fleet.lastRead();
    expect(read?.kind).toBe("failed");
    expect(describeCliFleetRead(read!)).toMatch(/synthesis stopped/);
  });

  it("does not claim the list was never saved when the inventory file cannot be read", async () => {
    await writeLinks({ c1: SET_A });
    await mkdir(inventoryFile(SET_A), { recursive: true }); // a directory: the read fails
    const { fleet } = cliPipeline();
    await fleet.fleet.load("c1");
    expect(describeCliFleetRead(fleet.lastRead()!)).toMatch(/could not be read/);
  });

  it("ignores inherited keys in the link file", async () => {
    await writeLinks({});
    const { fleet } = cliPipeline();
    await fleet.fleet.load("constructor");
    expect(fleet.lastRead()).toEqual({ kind: "unlinked" });
  });
});

describe("describeCliFleetRead", () => {
  it("names the client count and flags an incomplete list", () => {
    expect(describeCliFleetRead({ kind: "linked", clients: 3, truncated: false })).toMatch(
      /3 client\(s\)\), as in/,
    );
    expect(describeCliFleetRead({ kind: "linked", clients: 3, truncated: true })).toMatch(/incomplete/);
  });

  it("says when the linked set has no saved list, or the case has no set", () => {
    expect(describeCliFleetRead({ kind: "linked", clients: 0, truncated: false })).toMatch(
      /no Velociraptor client list could be read/,
    );
    expect(describeCliFleetRead({ kind: "unlinked" })).toMatch(/not linked to a Velociraptor server set/);
  });
});
