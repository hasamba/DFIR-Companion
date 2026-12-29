import { mkdir, mkdtemp, readFile, rm, stat, symlink, utimes, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { DropStatusStore } from "../../src/analysis/dropStatus.js";
import { dropReviewStoreFor, DROP_REVIEW_FILE, reviewWithholds } from "../../src/analysis/dropReviewStore.js";
import { huntHeldStoreFor } from "../../src/analysis/huntHeldStore.js";
import { createDropFolder, dropDirOf } from "../../src/composition/dropFolder.js";
import { COPY_WAIT_MS, dropReviewLimitBytes } from "../../src/composition/dropReview.js";
import { sampleDropFile } from "../../src/composition/dropReviewRead.js";
import { withoutHeldRows } from "../../src/routes/dropHeldRows.js";
import { createConsoleLogger } from "../../src/logging/logger.js";
import { getServerLogger, setServerLogger } from "../../src/logging/serverLogger.js";
import { CaseStore } from "../../src/storage/caseStore.js";

// #4334: a large drop waits for the analyst's choice, by log type. The real sweep on invented files.
const line = (log: string, n = 0): string =>
  JSON.stringify({
    ...{ logName: `projects/acme-lab/logs/${log}`, timestamp: "2026-03-01T08:00:00Z", insertId: `i${n}` },
    ...{ resource: { type: "x", labels: {} }, textPayload: "t".repeat(200) },
  }) + "\n";
const CONTAINER = line("stdout").repeat(30);
const AUDIT = line("cloudaudit.googleapis.com%2Factivity").repeat(30);

let root: string;
let store: CaseStore;
let dir: string;
let imported: string[];
let notified: string[];
let onImport: (name: string) => Promise<void> | void;

function world(more: Partial<Parameters<typeof createDropFolder>[0]> = {}) {
  const refuse = (): never => {
    throw new Error("not expected to be called");
  };
  return createDropFolder({
    store,
    options: { dropStatusStore: new DropStatusStore(store) },
    hasAiProvider: () => false,
    getControl: refuse,
    recordImportFailure: () => {},
    dispatchNotify: (e) => void notified.push(e.title),
    resolveImportKind: () => "siem",
    ingestStreamed: vi.fn(async (_c: string, _k: string, _t: string, name: string) => {
      imported.push(name);
      await onImport(name);
      return { storedName: "s", addedEvents: 1, addedIocs: 0, analyzed: true };
    }),
    ingestMacLoginItemBinary: refuse,
    ingestDiskFile: refuse,
    liveToolConfigs: () => new Map(),
    resolveToolForExt: () => null,
    rawExtClaimed: () => false,
    runDropToolAndIngest: refuse,
    indexCaptureText: () => {},
    captureBuffers: new Map() as never,
    flush: async () => {},
    ...more,
  });
}
type World = ReturnType<typeof world>;
const sweep = async (w: World, times = 3): Promise<void> => {
  for (let i = 0; i < times; i++) await w.scanCaseDrops("c1");
};
const put = async (rel: string, text: string | Buffer): Promise<void> => {
  await mkdir(join(dir, rel, ".."), { recursive: true });
  await writeFile(join(dir, rel), text);
};
const reviews = () => dropReviewStoreFor(store);
const review = async () => (await reviews().load("c1")).review;
const start = async (choices: Parameters<ReturnType<typeof reviews>["start"]>[2]) =>
  reviews().start("c1", (await review())!.id, choices);

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "dfir-drop-review-"));
  store = new CaseStore(root);
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  dir = dropDirOf(store, "c1");
  await mkdir(dir, { recursive: true });
  imported = [];
  notified = [];
  onImport = () => {};
  process.env.DFIR_DROP_REVIEW_MB = "0.01"; // about 10 KB
});
afterEach(async () => {
  vi.useRealTimers();
  delete process.env.DFIR_DROP_REVIEW_MB;
  await rm(root, { recursive: true, force: true });
});

describe("the limit", () => {
  it("is 2 GB by default, 0 is off, and a wrong value is the default", () => {
    const mb = (v?: string) => dropReviewLimitBytes({ DFIR_DROP_REVIEW_MB: v }) / 1048576;
    expect([mb(), mb(""), mb("0"), mb("5"), mb("-1"), mb("x")]).toEqual([2048, 2048, 0, 5, 2048, 2048]);
  });
  it("lets a small drop, and any drop when off, import as before", async () => {
    await put("a.json", line("stdout"));
    await sweep(world(), 2);
    expect(imported).toEqual(["a.json"]);
    process.env.DFIR_DROP_REVIEW_MB = "0";
    await put("b.json", CONTAINER.repeat(3));
    await sweep(world(), 2);
    expect(imported).toEqual(["a.json", "b.json"]);
    expect(await review()).toBeNull();
  });
});

describe("a large drop", () => {
  const drop = async () => {
    await put("audit.json", AUDIT);
    await put("day1/out.json", CONTAINER);
    await put("day2/out.json", CONTAINER);
    await put("net.pcap", Buffer.alloc(50, 1));
  };

  it("is listed by type and imports nothing, however long it waits", async () => {
    await drop();
    const w = world();
    await sweep(w, 8);
    expect(imported).toEqual([]);
    const types = Object.fromEntries((await review())!.files.map((f) => [f.relpath, f.type]));
    expect(types).toEqual({
      ...{ "audit.json": "cloud-audit", "day1/out.json": "container" },
      ...{ "day2/out.json": "container", "net.pcap": "pcap" },
    });
    expect((await review())!.files[0].from).toBe("2026-03-01T08:00:00Z");
    expect(notified).toHaveLength(1);
    expect(await readFile(join(dir, "drop-log.txt"), "utf8")).toContain("wait for a review");
  });

  it("opens the review and says so when it cannot write it down (#4346)", async () => {
    const was = getServerLogger();
    const warnings: string[] = [];
    setServerLogger(
      Object.assign(createConsoleLogger("error"), { warn: (m: string) => void warnings.push(m) }),
    );
    try {
      await drop();
      await mkdir(join(dir, "drop-log.txt"));
      await mkdir(join(store.metadataDir("c1"), "activity.jsonl"), { recursive: true });
      await sweep(world({ options: { activityLogStore: new ActivityLogStore(store) } }));
    } finally {
      setServerLogger(was);
    }
    expect((await review())!.files).toHaveLength(4);
    const said = (prefix: string) => warnings.filter((m) => m.startsWith(prefix)).length;
    expect(said("[drop] c1: drop-log.txt could not be written — ")).toBe(1);
    expect(said("[drop] c1: activity log append failed for case c1: ")).toBe(1);
  });

  it("imports only the chosen files; Later stays in place, over a restart, and imports the same way", async () => {
    await drop();
    await sweep(world());
    await start({ container: { choice: "choose", picked: ["day2/out.json"] } });
    await sweep(world(), 4); // a new process: nothing in memory
    expect(imported.sort()).toEqual(["audit.json", "out.json"]);
    expect(existsSync(join(dir, "day1/out.json"))).toBe(true);
    expect(existsSync(join(dir, "net.pcap"))).toBe(true);
    expect(existsSync(join(dir, "_processed/day2/out.json"))).toBe(true);
    await reviews().importLater("c1", (d) => d.type === "container");
    await sweep(world(), 2);
    expect(imported).toHaveLength(3);
    expect(existsSync(join(dir, "_processed/day1/out.json"))).toBe(true);
  });

  it("follows the advice for a type with no choice; part first with nothing picked waits", async () => {
    await drop();
    await sweep(world());
    await start({ container: { choice: "choose", picked: [] } });
    await sweep(world(), 2);
    expect(imported).toEqual(["audit.json"]);
    const later = (await reviews().load("c1")).decisions.filter((d) => d.state === "later");
    expect(later.map((d) => d.relpath).sort()).toEqual(["day1/out.json", "day2/out.json", "net.pcap"]);
  });

  it("keeps the choices, and refuses a review that is no longer open", async () => {
    await drop();
    await sweep(world());
    const { id } = (await review())!;
    expect(await reviews().setChoices("c1", id, { pcap: { choice: "import", picked: [] } })).toBe(true);
    await sweep(world(), 2);
    expect((await review())!.choices.pcap.choice).toBe("import");
    await reviews().start("c1", id, {});
    expect(await reviews().start("c1", id, {})).toBeNull();
    expect(await reviews().setChoices("c1", id, {})).toBe(false);
  });

  it("does not add later files to the list; they get their own check after it", async () => {
    await drop();
    const w = world();
    await sweep(w);
    await put("extra.json", line("stdout"));
    await sweep(w);
    expect((await review())!.files.map((f) => f.relpath)).not.toContain("extra.json");
    expect(reviews().progress("c1").late).toBe(1);
    expect(imported).toEqual([]);
    await start({ container: { choice: "later", picked: [] } });
    await sweep(w, 2);
    expect(imported.sort()).toEqual(["audit.json", "extra.json"]);
  });

  it("asks again for a file that changed after the choice, even a small one", async () => {
    await drop();
    const w = world();
    await sweep(w);
    await start({});
    await put("audit.json", line("stdout"));
    await sweep(w, 4);
    expect(imported.sort()).toEqual(["out.json", "out.json"]);
    expect((await review())!.files.map((f) => f.relpath)).toEqual(["audit.json"]);
  });

  it("asks again for a file that changes while the sweep imports the others", async () => {
    for (let i = 10; i < 30; i++) await put(`f${i}.json`, line("stdout").repeat(5)); // more than run at once
    const w = world();
    await sweep(w);
    await start({});
    onImport = async (name) => {
      if (name === "f10.json") await put("f29.json", CONTAINER);
    };
    await sweep(w, 4);
    expect(imported).toHaveLength(19);
    expect((await review())!.files.map((f) => f.relpath)).toEqual(["f29.json"]);
  });

  it("drops a file the analyst removed, and ends a review with no file left", async () => {
    await put("a.json", CONTAINER);
    await put("b.json", CONTAINER);
    const w = world();
    await sweep(w);
    await rm(join(dir, "a.json"));
    await sweep(w, 1);
    expect((await review())!.files.map((f) => f.relpath)).toEqual(["b.json"]);
    await rm(join(dir, "b.json"));
    await sweep(w, 1);
    expect(await review()).toBeNull();
  });

  it("forgets the pick of a file that is gone, and still starts", async () => {
    await drop();
    const w = world();
    await sweep(w);
    const { id } = (await review())!;
    const picked = ["day1/out.json", "day2/out.json"];
    await reviews().setChoices("c1", id, { container: { choice: "choose", picked } });
    await rm(join(dir, "day1/out.json"));
    await sweep(w, 1);
    expect((await review())!.choices.container.picked).toEqual(["day2/out.json"]);
    await start((await review())!.choices);
    await sweep(w, 2);
    expect(imported.sort()).toEqual(["audit.json", "out.json"]);
  });

  it("does not let another action run a file that was replaced after it was let in", async () => {
    await put("a.pcap", Buffer.alloc(50, 1));
    await sweep(world(), 2);
    const { size, mtimeMs } = await stat(join(dir, "a.pcap"));
    const withheld = await reviewWithholds(store, "c1");
    expect(withheld("a.pcap", { size, mtimeMs })).toBe(false);
    expect(withheld("a.pcap", { size: size + 1, mtimeMs })).toBe(true);
  });

  it("imports nothing when its record cannot be read", async () => {
    await put("a.json", line("stdout"));
    await mkdir(store.stateDir("c1"), { recursive: true });
    await writeFile(join(store.stateDir("c1"), DROP_REVIEW_FILE), "{ broken");
    await sweep(world(), 4);
    expect(imported).toEqual([]);
  });

  it("does not write its record again on each sweep while a file waits for a tool", async () => {
    await put("a.pcap", Buffer.alloc(50, 1));
    const w = world();
    await sweep(w, 2);
    const at = async () => (await stat(join(store.stateDir("c1"), DROP_REVIEW_FILE))).mtimeMs;
    const first = await at();
    await sweep(w, 3);
    expect(await at()).toBe(first);
  });

  it.skipIf(process.platform === "win32")("reads a name with a backslash as one file", async () => {
    await put("dir\\audit.json", AUDIT);
    await put("C:x.json", CONTAINER);
    await sweep(world(), 5);
    expect((await review())!.files.map((f) => f.relpath)).toEqual(["dir\\audit.json"]);
    await start({});
    await sweep(world(), 2);
    expect(new Set(imported)).toEqual(new Set(["C:x.json", "dir\\audit.json"]));
  });

  it("keeps a hunt folder's Later files when the review is turned off", async () => {
    await put("Hunt1/hunt_info.json", CONTAINER);
    await put("Hunt1/results/All Windows.System.Pslist.json", CONTAINER);
    await sweep(world());
    await start({ "velo-hunt": { choice: "later", picked: [] } });
    process.env.DFIR_DROP_REVIEW_MB = "0";
    await put("Hunt1/results/All Windows.System.Users.json", CONTAINER);
    await sweep(world(), 3);
    const later = (await reviews().load("c1")).decisions.filter((d) => d.state === "later");
    expect(later).toHaveLength(2);
    expect(existsSync(join(dir, "Hunt1/results/All Windows.System.Pslist.json"))).toBe(true);
  });
});

// #4358: the stored row stays; only what the banner reads changes.
describe("a waiting raw file that the review takes back", () => {
  const status = () => new DropStatusStore(store).load("c1");
  // Sorted: a sweep runs files side by side and lists each as it finishes, so the order is not fixed (#4370).
  const names = (s: { pendingRawInputs: { relpath: string }[] }) =>
    s.pendingRawInputs.map((p) => p.relpath).sort();
  const shown = async () =>
    names(await withoutHeldRows(store, "c1", await status(), (rel) => stat(join(dir, rel))));
  it("is not offered while held, and is listed again when let in, also after a restart", async () => {
    const w = world();
    await put("net.pcap", Buffer.alloc(50, 1));
    await sweep(w, 2);
    expect(await shown()).toEqual(["net.pcap"]);
    await put("net.pcap", Buffer.alloc(20_000, 1)); // over the limit: it goes to the review
    await sweep(w);
    expect((await review())!.files.map((f) => f.relpath)).toEqual(["net.pcap"]);
    expect(await shown()).toEqual([]);
    await start({ pcap: { choice: "later", picked: [] } });
    await sweep(w);
    await sweep(world());
    expect(await shown()).toEqual([]);
    expect(names(await status())).toEqual(["net.pcap"]); // the stored row is not removed
    await reviews().importLater("c1", () => true);
    expect(await shown()).toEqual(["net.pcap"]);
    await sweep(world(), 2);
    expect(await shown()).toEqual(["net.pcap"]);
  });

  it("comes back when let in after another file's sweep dropped its row", async () => {
    const w = world();
    await put("net.pcap", Buffer.alloc(20_000, 1));
    await put("other.pcap", Buffer.alloc(50, 1));
    await sweep(w);
    await start({ pcap: { choice: "choose", picked: ["other.pcap"] } });
    await sweep(w, 2);
    await reviews().importLater("c1", () => true);
    await sweep(w, 2);
    expect(await shown()).toEqual(["net.pcap", "other.pcap"]);
    await put("net.pcap", Buffer.alloc(21_000, 1));
    await sweep(w);
    await start({ pcap: { choice: "later", picked: [] } });
    await put("a.json", line("stdout"));
    await sweep(w);
    expect(imported).toEqual(["a.json"]);
    expect(names(await status())).toEqual(["other.pcap"]); // that sweep wrote the list without net.pcap
    await reviews().importLater("c1", () => true);
    await sweep(w, 2);
    expect(await shown()).toEqual(["net.pcap", "other.pcap"]);
  });
});

describe("while the copy runs", () => {
  it("holds the finished files until the last one has settled", async () => {
    await put("a.json", line("stdout"));
    const w = world();
    await sweep(w, 1);
    await put("b.json", line("stdout").repeat(15));
    await sweep(w, 1);
    expect(imported).toEqual([]);
    expect(reviews().progress("c1").copying).toBeUndefined();
    await put("c.json", CONTAINER); // over the limit only with this one
    await sweep(w, 1);
    expect(reviews().progress("c1").copying).toMatchObject({ files: 3 });
    await sweep(w, 2);
    expect(imported).toEqual([]);
    expect((await review())!.files).toHaveLength(3);
  });

  it("goes on after ten minutes without a file that never stops growing", async () => {
    vi.useFakeTimers({ toFake: ["Date"] });
    const w = world();
    await put("a.json", line("stdout"));
    const grow = async (n: number): Promise<void> => {
      await put("grows.log", "x".repeat(n));
      await utimes(join(dir, "grows.log"), n, n);
    };
    for (let i = 1; i <= 3; i++) {
      await grow(i);
      await sweep(w, 1);
    }
    expect(imported).toEqual([]);
    vi.setSystemTime(Date.now() + COPY_WAIT_MS);
    await grow(4);
    await sweep(w, 1);
    expect(imported).toEqual(["a.json"]);
    await put("b.json", line("stdout")); // the wait does not start again for the next file
    for (let i = 5; i <= 6; i++) {
      await grow(i);
      await sweep(w, 1);
    }
    expect(imported).toEqual(["a.json", "b.json"]);
  });
});

describe("what needs no second question", () => {
  it("a gzip's own content: the choice for the gzip covers it", async () => {
    await put("out.log.gz", gzipSync("Mar  1 08:00:00 web01 kernel: up\n".repeat(20_000)));
    process.env.DFIR_DROP_REVIEW_MB = "0.001";
    const w = world({ ingestDiskFile: (async () => null) as never });
    await sweep(w);
    expect((await review())!.files).toMatchObject([{ relpath: "out.log.gz", type: "syslog" }]);
    await start({});
    await sweep(w, 3);
    expect(imported).toEqual(["out.log"]);
    expect(await review()).toBeNull();
  });

  it("a held hunt result that the analyst released", async () => {
    await put("held.json", CONTAINER.repeat(2));
    const { size: bytes, mtimeMs } = await stat(join(dir, "held.json"));
    const approval = { relpath: "held.json", size: bytes, mtimeMs };
    await huntHeldStoreFor(store).approve("c1", approval, "_held/held.json");
    await sweep(world(), 2);
    expect(imported).toEqual(["held.json"]);
  });

  it("an import that a restart interrupted", async () => {
    await put("big.json", CONTAINER.repeat(2));
    const st = await stat(join(dir, "big.json"));
    await mkdir(store.stateDir("c1"), { recursive: true });
    await writeFile(
      join(store.stateDir("c1"), "drop-inflight.json"),
      JSON.stringify({ entries: [{ relpath: "big.json", size: st.size, mtimeMs: st.mtimeMs, starts: 1 }] }),
    );
    await sweep(world(), 2);
    expect(imported).toEqual(["big.json"]);
  });

  it("a small file that already waits for a tool, when a large drop comes later", async () => {
    await put("a.pcap", Buffer.alloc(50, 1));
    const w = world();
    await sweep(w, 2);
    await put("b.json", CONTAINER.repeat(2));
    await sweep(world(), 3);
    expect((await review())!.files.map((f) => f.relpath)).toEqual(["b.json"]);
  });
});

describe("an unzipped Velociraptor hunt", () => {
  const HUNT = "Hunt1";
  const members = ["hunt_info.json", "results/All Windows.System.Pslist.json"];
  it("is decided as one", async () => {
    for (const m of members) await put(`${HUNT}/${m}`, CONTAINER);
    await put(`${HUNT}/WS-ALPHA-C.0000000000000001/results/Windows.System.Pslist.json`, CONTAINER);
    const w = world();
    await sweep(w);
    const types = new Set((await review())!.files.map((f) => f.type));
    expect([...types]).toEqual(["velo-hunt"]);
    await start({ "velo-hunt": { choice: "later", picked: [] } });
    await put(`${HUNT}/results/All Windows.System.Pslist.json`, `${CONTAINER}\n`); // one part changes
    await sweep(w, 4);
    expect(imported).toEqual([]);
    expect((await review())!.files).toHaveLength(3);
  });
});

// #4348: a folder can be swapped for a link after the listing. The sample must not read through it.
describe("what a sample reads", () => {
  const sample = (relpath: string, from = dir) =>
    sampleDropFile(from, { relpath, size: Buffer.byteLength(AUDIT), mtimeMs: 1 }, () => "siem");

  it("a file in a real folder, by its content", async () => {
    await put(join("day1", "sub", "out.json"), AUDIT);
    const got = await sample(join("day1", "sub", "out.json"));
    expect(got).toMatchObject({ type: "cloud-audit", from: "2026-03-01T08:00:00Z" });
  });

  it.each([
    ["directly under drop/", "sub"],
    ["nested below drop/", join("day1", "sub")],
  ])("nothing through a folder link that leaves drop/, %s", async (_where, folder) => {
    const outside = join(root, "outside");
    await mkdir(outside);
    await writeFile(join(outside, "out.json"), AUDIT);
    await mkdir(join(dir, folder, ".."), { recursive: true });
    await symlink(outside, join(dir, folder), "junction");
    const relpath = join(folder, "out.json");
    expect(await readFile(join(dir, relpath), "utf8")).toBe(AUDIT); // the link itself works
    expect(await sample(relpath)).toMatchObject({ type: "mixed", from: "", to: "" });
  });

  it("the same when drop/ itself is reached through a link", async () => {
    const linked = join(root, "linked-drop");
    await symlink(dir, linked, "junction");
    await put(join("day1", "out.json"), AUDIT);
    expect(await sample(join("day1", "out.json"), linked)).toMatchObject({ type: "cloud-audit" });
    const outside = join(root, "outside");
    await mkdir(outside);
    await writeFile(join(outside, "out.json"), AUDIT);
    await symlink(outside, join(dir, "sub"), "junction");
    expect(await sample(join("sub", "out.json"), linked)).toMatchObject({ type: "mixed" });
  });

  it("nothing at all for a type that the name alone decides", async () => {
    const got = await sample(join("sub", "net.pcap"), join(root, "no-such-folder"));
    expect(got.type).toBe("pcap");
  });
});
