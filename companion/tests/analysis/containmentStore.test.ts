import { describe, it, expect } from "vitest";
import { mkdtemp, mkdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import {
  ContainmentStore,
  ContainmentTransitionError,
  type ContainmentChangeInput,
} from "../../src/analysis/containmentStore.js";
import { currentState } from "../../src/analysis/containment.js";

async function harness() {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-containment-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  return { cases, store: new ContainmentStore(cases) };
}

const input = (over: Partial<ContainmentChangeInput> = {}): ContainmentChangeInput => ({
  kind: "host",
  name: "ws-042",
  to: "network-isolated",
  note: "",
  analyst: "alice",
  ...over,
});

const cur = (i: ContainmentChangeInput) => (changes: Parameters<typeof currentState>[0]) =>
  currentState(changes, i.kind, i.name);

describe("ContainmentStore", () => {
  it("returns no changes for a fresh case", async () => {
    const { store } = await harness();
    expect(await store.load("c1")).toEqual([]);
  });

  it("appends attributed, timestamped changes and records the prior state as `from`", async () => {
    const { store } = await harness();
    const a = input();
    await store.append("c1", a, cur(a));
    const b = input({ to: "reimaged", proof: { kind: "velociraptor-flow", ref: "F.ABC123" } });
    const { change, changes } = await store.append("c1", b, cur(b));
    expect(changes).toHaveLength(2);
    expect(changes[0]).toMatchObject({ from: "not-contained", to: "network-isolated", analyst: "alice" });
    expect(change).toMatchObject({ from: "network-isolated", to: "reimaged", proof: { ref: "F.ABC123" } });
    expect(Date.parse(change.at)).not.toBeNaN();
    expect(await store.load("c1")).toEqual(changes);
  });

  it("allows recording the initial state for an untracked subject", async () => {
    const { store } = await harness();
    const a = input({ kind: "account", name: "CORP\\jdoe", to: "at-risk" });
    const { change } = await store.append("c1", a, cur(a));
    expect(change).toMatchObject({ from: "at-risk", to: "at-risk" });
  });

  it("refuses re-recording the same state, except a re-verification as verified clean", async () => {
    const { store } = await harness();
    const a = input();
    await store.append("c1", a, cur(a));
    await expect(store.append("c1", a, cur(a))).rejects.toBeInstanceOf(ContainmentTransitionError);
    const clean = input({ to: "verified-clean", note: "EDR sweep" });
    await store.append("c1", clean, cur(clean));
    const again = await store.append("c1", clean, cur(clean));
    expect(again.change).toMatchObject({ from: "verified-clean", to: "verified-clean" });
  });

  it("refuses a state that belongs to the other subject kind", async () => {
    const { store } = await harness();
    const a = input({ to: "password-reset" });
    await expect(store.append("c1", a, cur(a))).rejects.toThrow(/not a host containment state/);
  });

  it("serialises concurrent appends so no change is lost and each sees the other as `from`", async () => {
    const { store } = await harness();
    const a = input({ to: "network-isolated" });
    const b = input({ to: "persistence-removed" });
    await Promise.all([store.append("c1", a, cur(a)), store.append("c1", b, cur(b))]);
    const changes = await store.load("c1");
    expect(changes.map((c) => c.to)).toEqual(["network-isolated", "persistence-removed"]);
    expect(changes[1].from).toBe("network-isolated");
  });

  it("fails loud on a corrupt file instead of reading it as empty", async () => {
    const { cases, store } = await harness();
    await mkdir(cases.stateDir("c1"), { recursive: true });
    await writeFile(join(cases.stateDir("c1"), "containment.json"), "{not json", "utf8");
    await expect(store.load("c1")).rejects.toThrow(/left untouched/);
    await writeFile(
      join(cases.stateDir("c1"), "containment.json"),
      JSON.stringify({ version: 1, changes: [{}] }),
    );
    await expect(store.load("c1")).rejects.toThrow(/does not match/);
  });
});
