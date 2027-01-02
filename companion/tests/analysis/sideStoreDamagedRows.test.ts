// #3188: a per-case side file holding one row the schema rejects used to load as [] — and the next
// edit wrote [] + the new row back, erasing every valid row. Each store now keeps the valid rows
// and copies the damaged file aside (`<file>.corrupt-<stamp>`) before the first write replaces it.
import { describe, it, expect, beforeEach } from "vitest";
import { mkdtemp, readdir, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { CommentsStore } from "../../src/analysis/comments.js";
import { FindingWorkflowStore } from "../../src/analysis/findingWorkflow.js";
import { NotebookStore } from "../../src/analysis/notebookStore.js";
import { SavedHuntStore } from "../../src/analysis/savedHuntStore.js";
import { PinnedFindingsStore } from "../../src/analysis/pinnedFindings.js";
import { FindingOutcomeStore } from "../../src/analysis/findingOutcome.js";
import { HostDuplicateDismissalStore } from "../../src/analysis/hostDuplicateDismissals.js";
import { FindingSeverityRestoreStore } from "../../src/analysis/findingSeverityRestore.js";
import { HypothesisStore } from "../../src/analysis/hypothesisStore.js";
import { PlaybookStore } from "../../src/analysis/playbookStore.js";
import { CockpitStore } from "../../src/analysis/cockpitStore.js";
import { ReportMetaStore } from "../../src/reports/reportMeta.js";

const C = "c1";
let cases: CaseStore;

beforeEach(async () => {
  cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-3188-stores-")));
  await cases.createCase({ caseId: C, name: "n", investigator: "alice", aiProvider: null });
});

interface StoreCase {
  name: string;
  file: string;
  /** One write that adds a row; `n` makes each call's row distinct. */
  write: (n: number) => Promise<unknown>;
  count: () => Promise<number>;
}

const hunt = (n: number) => ({
  name: `hunt ${n}`,
  query: "user.name=alice",
  dataset: "forensic" as const,
  author: "alice",
  parameters: {},
});

function stores(): StoreCase[] {
  const comments = new CommentsStore(cases);
  const workflow = new FindingWorkflowStore(cases);
  const notebook = new NotebookStore(cases);
  const hunts = new SavedHuntStore(cases);
  const pins = new PinnedFindingsStore(cases);
  const outcomes = new FindingOutcomeStore(cases);
  const dismissals = new HostDuplicateDismissalStore(cases);
  const restores = new FindingSeverityRestoreStore(cases);
  const hypotheses = new HypothesisStore(cases);
  const playbook = new PlaybookStore(cases);
  const len = async (p: Promise<unknown[]>) => (await p).length;
  return [
    {
      name: "comments",
      file: "comments.json",
      write: (n) => comments.add(C, { targetType: "finding", targetId: `f${n}`, author: "alice", text: "t" }),
      count: () => len(comments.load(C)),
    },
    {
      name: "finding workflow",
      file: "finding-workflow.json",
      write: (n) => workflow.patch(C, `F${n}`, { assignee: "alice" }),
      count: () => len(workflow.load(C)),
    },
    {
      name: "notebook",
      file: "notebook.json",
      write: (n) => notebook.add(C, { type: "note", text: `note ${n}` }),
      count: () => len(notebook.load(C)),
    },
    {
      name: "saved hunts",
      file: "saved-hunts.json",
      write: (n) => hunts.create(C, hunt(n)),
      count: () => len(hunts.list(C)),
    },
    {
      name: "pinned findings",
      file: "pinned-findings.json",
      write: (n) => pins.pin(C, { findingId: `f${n}`, pinnedBy: "alice" }),
      count: () => len(pins.load(C)),
    },
    {
      name: "finding outcome",
      file: "finding-outcome.json",
      write: (n) => outcomes.patch(C, `f${n}`, { note: "checked" }),
      count: () => len(outcomes.load(C)),
    },
    {
      name: "host duplicate dismissals",
      file: "host-duplicate-dismissals.json",
      write: (n) =>
        dismissals.append(C, {
          canonical: "WS-A",
          other: `WS-B${n}`,
          dismissedAt: "2026-12-01T00:00:00.000Z",
          dismissedBy: "alice",
        }),
      count: () => len(dismissals.load(C)),
    },
    {
      name: "severity restore",
      file: "finding-severity-restore.json",
      write: (n) => restores.restore(C, `f${n}`, { semanticKey: "", by: "alice" }),
      count: () => len(restores.load(C)),
    },
    {
      name: "hypotheses",
      file: "hypotheses.json",
      write: (n) => hypotheses.add(C, { title: `hypothesis ${n}` }),
      count: () => len(hypotheses.load(C)),
    },
    {
      name: "playbook",
      file: "playbook.json",
      write: (n) => playbook.add(C, { title: `task ${n}` }),
      count: () => len(playbook.load(C)),
    },
  ];
}

const copiesOf = async (file: string): Promise<string[]> =>
  (await readdir(cases.stateDir(C))).filter((f) => f.startsWith(`${file}.corrupt-`));

describe("side stores keep valid rows past one rejected row (#3188)", () => {
  it.each([
    "comments",
    "finding workflow",
    "notebook",
    "saved hunts",
    "pinned findings",
    "finding outcome",
    "host duplicate dismissals",
    "severity restore",
    "hypotheses",
    "playbook",
  ])(
    "%s: load keeps the valid row, the next write keeps it and copies the damaged file aside",
    async (name) => {
      const s = stores().find((x) => x.name === name) as StoreCase;
      await s.write(1);
      const path = join(cases.stateDir(C), s.file);
      const stored = JSON.parse(await readFile(path, "utf8")) as unknown[];
      const damaged = JSON.stringify([...stored, {}], null, 2);
      await writeFile(path, damaged);

      expect(await s.count()).toBe(1);
      await s.write(2);
      expect(await s.count()).toBe(2);
      expect(JSON.parse(await readFile(path, "utf8"))).toHaveLength(2);
      const copies = await copiesOf(s.file);
      expect(copies).toHaveLength(1);
      expect(await readFile(join(cases.stateDir(C), copies[0]), "utf8")).toBe(damaged);

      await s.write(3); // the file is clean now: no second copy
      expect(await copiesOf(s.file)).toHaveLength(1);
    },
  );

  it("a clean file is never copied", async () => {
    for (const s of stores()) {
      await s.write(1);
      await s.write(2);
      expect(await copiesOf(s.file), s.name).toHaveLength(0);
    }
  });

  it("host duplicate dismissals: unparseable JSON reads as none and is copied before the next dismiss", async () => {
    const store = new HostDuplicateDismissalStore(cases);
    const path = join(cases.stateDir(C), "host-duplicate-dismissals.json");
    await writeFile(path, "[{");
    expect(await store.load(C)).toEqual([]);
    await store.append(C, { canonical: "WS-A", other: "WS-B", dismissedAt: "t", dismissedBy: "alice" });
    const copies = await copiesOf("host-duplicate-dismissals.json");
    expect(copies).toHaveLength(1);
    expect(await readFile(join(cases.stateDir(C), copies[0]), "utf8")).toBe("[{");
  });

  it("cockpit: one bad history row keeps the others", async () => {
    const store = new CockpitStore(cases);
    await store.recordAction(
      C,
      "lead:finding:f1",
      { action: "pin", actor: "alice" },
      "2026-12-01T10:00:00.000Z",
    );
    const path = join(cases.stateDir(C), "cockpit.json");
    const stored = JSON.parse(await readFile(path, "utf8")) as { history: unknown[] };
    await writeFile(path, JSON.stringify({ ...stored, history: [...stored.history, { action: "bogus" }] }));
    expect((await store.load(C)).history).toHaveLength(1);
    await store.recordAction(
      C,
      "lead:finding:f2",
      { action: "pin", actor: "alice" },
      "2026-12-01T10:01:00.000Z",
    );
    expect((await store.load(C)).history).toHaveLength(2);
  });

  it("report meta: a non-string investigator keeps the rest through a Watson field write", async () => {
    const store = new ReportMetaStore(cases);
    await store.update(C, (m) => ({ ...m, investigators: ["alice", "bob"], recommendations: ["r1"] }));
    const path = join(cases.stateDir(C), "report-meta.json");
    const stored = JSON.parse(await readFile(path, "utf8")) as Record<string, unknown>;
    await writeFile(
      path,
      JSON.stringify({ ...stored, investigators: ["alice", 5, "bob"], recommendations: ["r1", {}] }),
    );
    await store.update(C, (m) => ({ ...m, conclusions: "contained" }));
    const after = await store.load(C);
    expect(after.investigators).toEqual(["alice", "bob"]);
    expect(after.recommendations).toEqual(["r1"]);
  });
});
