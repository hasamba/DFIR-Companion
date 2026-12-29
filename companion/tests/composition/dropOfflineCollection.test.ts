/**
 * #3336 — a Velociraptor offline collection zip dropped into a case: plain and password-encrypted,
 * the build-password ladder, parking for the analyst's password, the collector link, the host.
 * Synthetic zips built at runtime (tests/helpers/offlineCollectionZip.ts).
 */
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { mkdir, mkdtemp, open, readdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { CaseStore } from "../../src/storage/caseStore.js";
import { DropStatusStore } from "../../src/analysis/dropStatus.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { createDropFolder, dropDirOf, type DropFolder } from "../../src/composition/dropFolder.js";
import { unlockParkedCollection } from "../../src/composition/dropOfflineCollection.js";
import type { CollectorBuildSecret } from "../../src/analysis/ingest/collectorBuildMatch.js";
import type { IngestArtifactFile, IngestArtifactMap } from "../../src/composition/offlineCollectionRows.js";
import { WRONG_PASSWORD } from "../../src/composition/offlineCollectionOpen.js";
import {
  prepareOfflineCollection,
  runOfflineCollection,
} from "../../src/composition/offlineCollectionImport.js";
import {
  aesMember,
  buildZip,
  encryptedCollection,
  HOST,
  plainCollection,
  plainMember,
} from "../helpers/offlineCollectionZip.js";

interface MapCall {
  map: Record<string, unknown[]>;
  label: string;
  idBase: string;
  superOnly?: boolean;
  hostFallback?: string;
}

let root = "";
let store: CaseStore;
let dropDir = "";
let calls: MapCall[];
let builds: CollectorBuildSecret[];
let failArtifacts: Set<string>;
let statusStore: DropStatusStore;
let activity: ActivityLogStore;
let activityPings: string[];
const importEntries = () => activity.load("c1", { category: "import" });

const ingest: IngestArtifactMap = async (_caseId, mapJson, opts) => {
  const map = JSON.parse(mapJson) as Record<string, unknown[]>;
  if (Object.keys(map).some((a) => failArtifacts.has(a))) throw new Error("synthetic ingest failure");
  calls.push({
    map,
    label: opts.label,
    idBase: opts.idBase,
    superOnly: opts.superOnly,
    hostFallback: opts.hostFallback,
  });
  const added = Object.values(map)[0].length;
  return { addedEvents: added, addedIocs: 0, storedName: opts.label, counts: { added, highCritical: 0 } };
};

interface FileCall {
  path: string;
  rows: unknown[];
  label: string;
  idBase: string;
  artifact: string;
  superOnly?: boolean;
  hostFallback?: string;
}
let fileCalls: FileCall[];
let fileOutcome: "ok" | "refuse" | "throw";

// A JSON line that is a row object, else null — the real streamed reader drops such a line silently.
const lenientRow = (line: string): unknown => {
  try {
    const v: unknown = JSON.parse(line);
    return v && typeof v === "object" && !Array.isArray(v) ? v : null;
  } catch {
    return null;
  }
};

// The streamed twin (#3356): reads the staged file the way the real one streams it, line by line,
// and as leniently: a malformed or non-object line is dropped, never thrown (velociraptorFileRowStream).
const ingestFile: IngestArtifactFile = async (_caseId, path, opts) => {
  const text = await readFile(path, "utf8");
  if (fileOutcome === "throw") throw new Error("synthetic streamed failure");
  if (fileOutcome === "refuse") return { refused: "not JSON Lines" };
  const rows = text
    .split("\n")
    .filter(Boolean)
    .map(lenientRow)
    .filter((r) => r !== null);
  fileCalls.push({ path, rows, ...opts });
  return { addedEvents: rows.length, addedIocs: 0, counts: { added: rows.length, highCritical: 0 } };
};

function drops(withOffline = true, stream?: { cap: number; file?: boolean }): DropFolder {
  const refuse = (): never => {
    throw new Error("not expected");
  };
  return createDropFolder({
    store,
    options: {
      dropStatusStore: statusStore,
      collectorBuildSecrets: async () => builds,
      activityLogStore: activity,
      onActivity: (caseId) => activityPings.push(caseId),
    },
    hasAiProvider: () => false,
    getControl: refuse,
    recordImportFailure: () => {},
    dispatchNotify: () => {},
    resolveImportKind: () => "unknown",
    ingestStreamed: refuse,
    ingestMacLoginItemBinary: refuse,
    ingestDiskFile: refuse,
    liveToolConfigs: () => new Map(),
    resolveToolForExt: () => null,
    rawExtClaimed: () => false,
    runDropToolAndIngest: refuse,
    indexCaptureText: refuse,
    captureBuffers: new Map(),
    flush: refuse,
    ...(withOffline ? { ingestVeloArtifactMap: ingest } : {}),
    ...(stream ? { dropWholeReadSafeBytes: stream.cap } : {}),
    ...(stream?.file ? { ingestVeloArtifactFile: ingestFile } : {}),
  });
}

/** Two sweeps: a file must be seen unchanged twice before it is read. */
async function sweep(d: DropFolder): Promise<void> {
  await d.scanCaseDrops("c1");
  await d.scanCaseDrops("c1");
}

const exists = (p: string): Promise<boolean> =>
  stat(p).then(
    () => true,
    () => false,
  );
const dropLog = (): Promise<string> => readFile(join(dropDir, "drop-log.txt"), "utf8").catch(() => "");

beforeEach(async () => {
  root = await mkdtemp(join(tmpdir(), "dfir-offline-"));
  store = new CaseStore(root);
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  dropDir = dropDirOf(store, "c1");
  await mkdir(dropDir, { recursive: true });
  statusStore = new DropStatusStore(store);
  activity = new ActivityLogStore(store);
  activityPings = [];
  calls = [];
  builds = [];
  failArtifacts = new Set();
  fileCalls = [];
  fileOutcome = "ok";
  delete process.env.DFIR_DROP_MAX_BYTES;
});
afterEach(async () => {
  await rm(root, { recursive: true, force: true });
});

describe("before #3336 (the characterization)", () => {
  it("a plain offline collection zip was not imported: it sat pending as a raw tool input", async () => {
    await writeFile(join(dropDir, "Collection-HOST-A.zip"), plainCollection());
    await sweep(drops(false));
    expect(calls).toEqual([]);
    const status = await statusStore.load("c1");
    expect(status.pendingRawInputs.map((p) => p.relpath)).toEqual(["Collection-HOST-A.zip"]);
    expect(await exists(join(dropDir, "Collection-HOST-A.zip"))).toBe(true);
  });
});

describe("plain offline collection", () => {
  it("imports each artifact through the Velociraptor row map, host from client_info.json", async () => {
    await writeFile(
      join(dropDir, "renamed-by-analyst.zip"),
      plainCollection({ uploads: ["uploads/auto/x.bin"] }),
    );
    await sweep(drops());
    expect(calls.map((c) => Object.keys(c.map)[0]).sort()).toEqual([
      "Windows.EventLogs.Evtx/Security",
      "Windows.System.Pslist",
    ]);
    expect(calls.every((c) => c.hostFallback === HOST && c.superOnly === false)).toBe(true);
    expect(await exists(join(dropDir, "_processed", "renamed-by-analyst.zip"))).toBe(true);
    const status = await statusStore.load("c1");
    const warning = status.warnings[0]?.reason ?? "";
    expect(warning).toContain("2 of 2 artifact result file(s) imported");
    expect(warning).toContain("1 uploaded file(s) skipped");
    expect(warning).toContain("Could not confirm which collector made this zip");
    // #3357: one "import" activity entry; an unconfirmed link names no collector build
    const entries = await importEntries();
    expect(entries.length).toBe(1);
    expect(entries[0]).toMatchObject({ action: "import", outcome: "success" });
    expect(entries[0].detail).toContain("2 of 2 artifact result file(s) imported");
    expect(entries[0].targetType).toBeUndefined();
    expect(entries[0].targetId).toBeUndefined();
    expect(activityPings).toEqual(["c1"]);
  });

  it("a result file that does not parse is skipped and named; the rest import", async () => {
    const zip = plainCollection({
      results: { "Windows.System.Pslist": '{"Pid":1}\n', "Broken.Artifact": "not json at all\n" },
    });
    await writeFile(join(dropDir, "c.zip"), zip);
    await sweep(drops());
    expect(calls.map((c) => Object.keys(c.map)[0])).toEqual(["Windows.System.Pslist"]);
    const warning = (await statusStore.load("c1")).warnings[0]?.reason ?? "";
    expect(warning).toContain(
      "results/Broken.Artifact.json (could not be parsed (line 1 is not JSON) — skipped)",
    );
  });

  it("no host in the metadata: the asset=<HOST>/ folder declares it, never the file name", async () => {
    await mkdir(join(dropDir, "asset=HOST-B"), { recursive: true });
    await writeFile(join(dropDir, "asset=HOST-B", "Collection-HOST-Z.zip"), plainCollection({ host: null }));
    await sweep(drops());
    expect(calls.length).toBe(2);
    expect(calls.every((c) => c.hostFallback === "HOST-B")).toBe(true);
  });

  it("a retry skips result files already committed and re-tries the one that failed", async () => {
    failArtifacts.add("Windows.System.Pslist");
    await writeFile(join(dropDir, "r.zip"), plainCollection());
    const d = drops();
    await sweep(d);
    expect(calls.map((c) => Object.keys(c.map)[0])).toEqual(["Windows.EventLogs.Evtx/Security"]);
    // The analyst drops the same zip again (the first went to _processed/ with one result in).
    failArtifacts.clear();
    await writeFile(join(dropDir, "r.zip"), plainCollection());
    calls = [];
    await sweep(d);
    expect(calls.map((c) => Object.keys(c.map)[0])).toEqual(["Windows.System.Pslist"]);
  });
});

describe("a result file over the in-memory cap (#3356)", () => {
  const CAP = 400;
  const bigRows = Array.from({ length: 12 }, (_, i) => ({
    Pid: 1000 + i,
    Name: "svchost.exe",
    CommandLine: `C:\\Windows\\System32\\svchost.exe -k netsvcs -p -s Schedule${i}`,
  }));
  const big = bigRows.map((r) => JSON.stringify(r)).join("\n") + "\n";
  const small = '{"EventID":4624,"Computer":"HOST-A"}\n';
  const zip = (): Buffer =>
    plainCollection({
      results: { "Windows.System.Pslist": big, "Windows.EventLogs.Evtx%2FSecurity": small },
    });
  const stagingLeft = async (): Promise<string[]> =>
    (await readdir(join(root, ".export-staging")).catch(() => [])).filter((n) => n !== ".sweep");

  it("before: it was named and skipped, its rows lost", async () => {
    expect(big.length).toBeGreaterThan(CAP);
    await writeFile(join(dropDir, "Collection-HOST-A.zip"), zip());
    await sweep(drops(true, { cap: CAP }));
    expect(calls.map((c) => Object.keys(c.map)[0])).toEqual(["Windows.EventLogs.Evtx/Security"]);
    const warning = (await statusStore.load("c1")).warnings[0]?.reason ?? "";
    expect(warning).toContain("results/Windows.System.Pslist.json (over the 0 MB in-memory cap");
  });

  it("streams it from a staged copy: every row imports, with the host and the collection's name", async () => {
    await writeFile(join(dropDir, "Collection-HOST-A.zip"), zip());
    await sweep(drops(true, { cap: CAP, file: true }));
    expect(calls.map((c) => Object.keys(c.map)[0])).toEqual(["Windows.EventLogs.Evtx/Security"]);
    expect(fileCalls.length).toBe(1);
    const f = fileCalls[0];
    expect(f.rows).toEqual(bigRows);
    expect(f).toMatchObject({
      artifact: "Windows.System.Pslist",
      hostFallback: HOST,
      superOnly: false,
      label: "Collection-HOST-A.zip:results/Windows.System.Pslist.json",
    });
    expect(f.idBase).toMatch(/^offline-[0-9a-f]{16}-Windows\.System\.Pslist$/);
    expect(f.path.startsWith(join(root, ".export-staging"))).toBe(true); // outside the case
    expect(await exists(f.path)).toBe(false);
    expect(await stagingLeft()).toEqual([]);
    const warning = (await statusStore.load("c1")).warnings[0]?.reason ?? "";
    expect(warning).toContain("2 of 2 artifact result file(s) imported");
    expect(await exists(join(dropDir, "_processed", "Collection-HOST-A.zip"))).toBe(true);
    // #3357: a collection with a streamed result still leaves its one "import" activity entry
    const entries = await importEntries();
    expect(entries.length).toBe(1);
    expect(entries[0].detail).toContain("2 of 2 artifact result file(s) imported");
  });

  it("a re-drop of the same zip skips the streamed file the ledger recorded", async () => {
    const d = drops(true, { cap: CAP, file: true });
    await writeFile(join(dropDir, "r.zip"), zip());
    await sweep(d);
    expect(fileCalls.length).toBe(1);
    await writeFile(join(dropDir, "r.zip"), zip());
    await sweep(d);
    expect(fileCalls.length).toBe(1);
  });

  it("a refusal or a failure is named, and the staged copy is removed either way", async () => {
    fileOutcome = "refuse";
    await writeFile(join(dropDir, "a.zip"), zip());
    const d = drops(true, { cap: CAP, file: true });
    await sweep(d);
    let warning = (await statusStore.load("c1")).warnings[0]?.reason ?? "";
    expect(warning).toContain("in-memory cap (DFIR_DROP_MAX_BYTES): not JSON Lines — not imported");
    expect(await stagingLeft()).toEqual([]);
    fileOutcome = "throw";
    await writeFile(join(dropDir, "b.zip"), zip());
    await sweep(d);
    warning = (await statusStore.load("c1")).warnings.map((w) => w.reason).join(" | ");
    expect(warning).toContain("results/Windows.System.Pslist.json (synthetic streamed failure)");
    expect(await stagingLeft()).toEqual([]);
  });

  // The streamed reader drops a bad line silently; the in-memory path fails the file on it. A streamed
  // file with a bad line after valid rows must fail the same way: nothing imported, never ledgered.
  const withBadLine = (bad: string): string => {
    const lines = big.trimEnd().split("\n");
    return [...lines.slice(0, 5), bad, ...lines.slice(5)].join("\n") + "\n";
  };
  const badZip = (bad: string): Buffer =>
    plainCollection({
      results: { "Windows.System.Pslist": withBadLine(bad), "Windows.EventLogs.Evtx%2FSecurity": small },
    });

  it("a malformed line after valid rows fails the file, names the line, and is not ledgered", async () => {
    const d = drops(true, { cap: CAP, file: true });
    await writeFile(join(dropDir, "m.zip"), badZip('{"Pid":2000,"Name":"trunc'));
    await sweep(d);
    expect(fileCalls).toEqual([]);
    const warning = (await statusStore.load("c1")).warnings[0]?.reason ?? "";
    expect(warning).toContain("1 of 2 artifact result file(s) imported");
    expect(warning).toContain(
      "results/Windows.System.Pslist.json (could not be parsed (line 6 is not JSON) — skipped)",
    );
    expect(await stagingLeft()).toEqual([]);
    // Not recorded as imported: the same archive with the file intact imports it on a re-drop.
    await writeFile(join(dropDir, "m.zip"), zip());
    await sweep(d);
    expect(fileCalls.length).toBe(1);
    expect(fileCalls[0].rows).toEqual(bigRows);
  });

  it("super-timeline only: a non-object line fails the file the same way", async () => {
    const BUILD = "abcdef0123456789";
    builds = [
      {
        buildId: BUILD,
        password: "pw",
        artifacts: [],
        superTimelineOnly: true,
        bundleId: "super-timeline-triage",
      },
    ];
    const name = `Collection-HOST-A-20261101-c${BUILD.slice(0, 8)}.zip`;
    await writeFile(join(dropDir, name), encryptedCollection(badZip("[1,2,3]"), "pw"));
    await sweep(drops(true, { cap: CAP, file: true }));
    expect(fileCalls).toEqual([]);
    expect(calls.map((c) => c.superOnly)).toEqual([true]);
    const warning = (await statusStore.load("c1")).warnings[0]?.reason ?? "";
    expect(warning).toContain(
      "results/Windows.System.Pslist.json (could not be parsed (line 6 is not a row object) — skipped)",
    );
    expect(await stagingLeft()).toEqual([]);
  });
});

describe("encrypted offline collection", () => {
  const BUILD = "abcdef0123456789";
  const NAME = `Collection-HOST-A-20261101-c${BUILD.slice(0, 8)}.zip`;

  it("opens with the password of the build its name carries; superTimelineOnly applies when confirmed", async () => {
    builds = [
      {
        buildId: "1111111122222222",
        password: "other-pw",
        artifacts: [],
        superTimelineOnly: false,
        bundleId: "b0",
      },
      {
        buildId: BUILD,
        password: "pw-auto",
        artifacts: ["Windows.EventLogs.Evtx/Security", "Windows.System.Pslist"],
        superTimelineOnly: true,
        bundleId: "super-timeline-triage",
      },
    ];
    await writeFile(join(dropDir, NAME), encryptedCollection(plainCollection(), "pw-auto"));
    await sweep(drops());
    expect(calls.length).toBe(2);
    expect(calls.every((c) => c.superOnly === true && c.hostFallback === HOST)).toBe(true);
    expect(await exists(join(dropDir, "_processed", NAME))).toBe(true);
    const warning = (await statusStore.load("c1")).warnings[0]?.reason ?? "";
    expect(warning).toContain(
      "made by collector build abcdef01 (bundle super-timeline-triage), super-timeline only",
    );
    expect(warning).not.toContain("auto-pw");
    // #3357: the import's activity entry names the build it came from, by its full id
    const entries = await importEntries();
    expect(entries.length).toBe(1);
    expect(entries[0]).toMatchObject({ action: "import", targetType: "collector-build", targetId: BUILD });
    expect(entries[0].detail).toContain(`collector build ${BUILD}`);
    expect(JSON.stringify(entries)).not.toContain("pw-auto");
    // the decrypted data.zip was staged outside the case, and nothing of it is left (#3336 finding B)
    expect(await exists(join(dropDir, ".hunt-zip-staging"))).toBe(false);
    expect(await readdir(join(root, ".export-staging")).catch(() => [])).toEqual([]);
  });

  it("a renamed zip (no suffix) opened by a build's password is that build's: its superTimelineOnly applies", async () => {
    builds = [
      {
        buildId: BUILD,
        password: "pw-1",
        artifacts: ["Windows.System.Pslist"],
        superTimelineOnly: true,
        bundleId: "b",
      },
    ];
    await writeFile(join(dropDir, "Collection-HOST-A.zip"), encryptedCollection(plainCollection(), "pw-1"));
    await sweep(drops());
    expect(calls.length).toBe(2);
    expect(calls.every((c) => c.superOnly === true)).toBe(true); // the password is the proof (#3336 E)
  });

  it("no known password: parked in _encrypted/, nothing imported; a wrong typed password leaves it parked", async () => {
    await writeFile(
      join(dropDir, "Collection-HOST-A.zip"),
      encryptedCollection(plainCollection(), "pw-typed"),
    );
    await sweep(drops());
    expect(calls).toEqual([]);
    const parked = join(dropDir, "_encrypted", "Collection-HOST-A.zip");
    expect(await exists(parked)).toBe(true);
    expect(await dropLog()).toContain("PENDING");
    const deps = {
      stateDir: (id: string) => store.stateDir(id),
      maxMemberBytes: 1 << 26,
      ingestVeloArtifactMap: ingest,
      secrets: async () => builds,
      stagingRoot: join(root, ".export-staging"),
    };
    const rel = "_encrypted/Collection-HOST-A.zip";
    const wrong = await unlockParkedCollection(deps, { caseId: "c1", dropDir, rel, password: "nope" });
    expect(wrong).toEqual({ status: "wrong-password", reason: WRONG_PASSWORD });
    expect(calls).toEqual([]);
    expect(await exists(parked)).toBe(true);
    const ok = await unlockParkedCollection(deps, { caseId: "c1", dropDir, rel, password: "pw-typed" });
    expect(ok.status).toBe("done");
    expect(calls.length).toBe(2);
    expect(await exists(join(dropDir, "_processed", "Collection-HOST-A.zip"))).toBe(true);
    expect(await dropLog()).not.toContain("pw-typed");
  });

  it("unlocked and imported but not movable: logged and answered as imported, still parked (#4365)", async () => {
    const rel = "_encrypted/Collection-HOST-A.zip";
    await mkdir(join(dropDir, "_encrypted"), { recursive: true });
    await writeFile(join(dropDir, rel), encryptedCollection(plainCollection(), "pw-typed"));
    await writeFile(join(dropDir, "_processed"), ""); // a file where the folder must be
    const deps = {
      stateDir: (id: string) => store.stateDir(id),
      maxMemberBytes: 1 << 26,
      ingestVeloArtifactMap: ingest,
      secrets: async () => builds,
      stagingRoot: join(root, ".export-staging"),
    };
    const done = await unlockParkedCollection(deps, { caseId: "c1", dropDir, rel, password: "pw-typed" });
    expect(calls.length).toBe(2);
    expect(done).toMatchObject({
      status: "done",
      movedTo: rel,
      outcome: {
        ok: true,
        warning: expect.stringMatching(/could not be moved to _processed\/.*do not unlock/),
      },
    });
    expect(JSON.stringify(done)).not.toContain(root);
    expect(await exists(join(dropDir, rel))).toBe(true);
    expect(await dropLog()).toMatch(/IMPORTED\s+Collection-HOST-A\.zip.*could not be moved to _processed\//);
  });

  it("works without metadata.json and with an AE-1 entry", async () => {
    builds = [{ buildId: BUILD, password: "pw", artifacts: [], superTimelineOnly: false, bundleId: "b" }];
    await writeFile(
      join(dropDir, NAME),
      encryptedCollection(plainCollection(), "pw", { metadata: null, ae: 1 }),
    );
    await sweep(drops());
    expect(calls.length).toBe(2);
  });

  it("an altered data.zip fails the integrity check and imports nothing", async () => {
    builds = [{ buildId: BUILD, password: "pw", artifacts: [], superTimelineOnly: false, bundleId: "b" }];
    const zip = encryptedCollection(plainCollection(), "pw", { metadata: null });
    zip[30 + "data.zip".length + 11 + 18 + 100] ^= 0x40; // inside the ciphertext
    await writeFile(join(dropDir, NAME), zip);
    await sweep(drops());
    expect(calls).toEqual([]);
    expect(await exists(join(dropDir, "_failed", NAME))).toBe(true);
    const failed = (await statusStore.load("c1")).failed[0]?.reason ?? "";
    expect(failed).toContain("failed the integrity check");
  });

  it("an X.509 collection is refused as unsupported, never parked for a password", async () => {
    await writeFile(
      join(dropDir, NAME),
      encryptedCollection(plainCollection(), "pw", { metadata: { Scheme: "X509" } }),
    );
    await sweep(drops());
    expect(await exists(join(dropDir, "_failed", NAME))).toBe(true);
    expect((await statusStore.load("c1")).failed[0]?.reason).toContain('"x509" scheme');
  });

  it("a data.zip inside data.zip is refused as an unrecognised layout", async () => {
    builds = [{ buildId: BUILD, password: "pw", artifacts: [], superTimelineOnly: false, bundleId: "b" }];
    const nested = encryptedCollection(plainCollection(), "pw");
    await writeFile(
      join(dropDir, NAME),
      buildZip([aesMember("data.zip", nested, "pw"), plainMember("metadata.json", "{}")]),
    );
    await sweep(drops());
    expect(calls).toEqual([]);
    expect((await statusStore.load("c1")).failed[0]?.reason).toContain(
      "Unrecognised Velociraptor collection layout",
    );
  });
});

describe("re-importing a collection already in the case (#3367)", () => {
  /** Open the zip and run it against one ledger state dir, the way the upload's re-import does. */
  async function runOnce(zipPath: string, stateDir: string): Promise<void> {
    const deps = {
      ingestVeloArtifactMap: ingest,
      maxMemberBytes: 1024 * 1024,
      stagingRoot: join(root, "staging"),
      activityLogStore: activity,
      onActivity: (caseId: string) => activityPings.push(caseId),
    };
    const handle = await open(zipPath, "r");
    try {
      const ready = await prepareOfflineCollection(deps, { caseId: "c1", handle, fileName: "c.zip" });
      if (ready.kind !== "ready") throw new Error(`not ready: ${ready.kind}`);
      try {
        const { size } = await handle.stat();
        await runOfflineCollection(deps, ready, {
          caseId: "c1",
          ledger: { stateDir, relpath: "c.zip", size, handle },
        });
      } finally {
        await ready.collection.close();
      }
    } finally {
      await handle.close();
    }
  }

  it("the second run's entry says nothing new, not 'N of N imported'", async () => {
    const zipPath = join(root, "c.zip");
    await writeFile(zipPath, plainCollection());
    const stateDir = join(root, "ledger");
    await runOnce(zipPath, stateDir);
    await runOnce(zipPath, stateDir);
    expect(calls.length).toBe(2); // two result files, both imported by the first run only
    const entries = await importEntries();
    expect(entries.length).toBe(2);
    const details = entries.map((e) => e.detail);
    const first = details.find((d) => d.includes("2 of 2 artifact result file(s) imported"));
    const second = details.find((d) => d.includes("already imported — nothing new"));
    expect(first).toBeDefined();
    expect(first).not.toContain("already imported");
    const added = calls.reduce((n, c) => n + Object.values(c.map)[0].length, 0);
    expect(first).toContain(`+${added} new event(s)`);
    expect(second).toContain("(2 result file(s) already in the case)");
    expect(second).toContain(`host ${HOST}`);
    expect(second).not.toMatch(/\d+ of \d+ artifact result file\(s\) imported/);
    expect(entries.every((e) => e.outcome === "success")).toBe(true);
  });
});
