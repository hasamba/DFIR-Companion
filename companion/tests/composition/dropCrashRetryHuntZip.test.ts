import { describe, expect, it, vi } from "vitest";
import { mkdir, mkdtemp, readFile, readdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildZip, CLIENTS, huntTree } from "../helpers/huntExportFixture.js";
import type { IngestDiskFile } from "../../src/composition/importIngestDisk.js";
import type { DropIngestStreamed } from "../../src/composition/dropRetryCopy.js";
import { HUNT_ZIP_LEDGER_DIR, openHuntZipLedger } from "../../src/composition/dropHuntZipLedger.js";
import { DIE_HERE, dropCrashWorld, dropIncarnation, type DropCrashWorld } from "../helpers/dropCrashWorld.js";

// #3901: a hunt-export zip in drop/ whose member import stored its copy and merged, then the server
// stopped before that member's outcome reached the zip's ledger. The resume must reuse the member's
// copy: as many copies, custody records and imports-index lines as a run that never stopped.

const stored = (w: DropCrashWorld) =>
  readdir(w.store.importsDir("c1")).then((n) => n.filter((f) => /^\d{4}_/.test(f)));

const indexLineCount = async (w: DropCrashWorld) =>
  (await readFile(w.store.importsLogPath("c1"), "utf8")).split("\n").filter((l) => l.trim()).length;

async function sweepToEnd(w: DropCrashWorld): Promise<void> {
  const drops = dropIncarnation(w);
  await drops.scanCaseDrops("c1");
  await drops.scanCaseDrops("c1");
}

describe("a hunt zip the server stopped mid-member (#3901)", () => {
  it("reuses the member's stored copy on the resume", async () => {
    const zip = await buildZip(huntTree("perClientJson"));
    const clean = await dropCrashWorld();
    await writeFile(join(clean.dropDir, "hunt.zip"), zip);
    await sweepToEnd(clean);
    const expected = (await stored(clean)).length;
    expect(expected).toBeGreaterThan(1);

    const w = await dropCrashWorld();
    await writeFile(join(w.dropDir, "hunt.zip"), zip);
    let merged = 0;
    const dying: DropIngestStreamed = async (...args) => {
      const r = await w.ingest.ingestStreamed(...args);
      if (++merged === 2) return DIE_HERE(); // the second member merged; its outcome is never recorded
      return r;
    };
    const first = dropIncarnation(w, { ingestStreamed: dying });
    await first.scanCaseDrops("c1");
    void first.scanCaseDrops("c1");
    await vi.waitFor(() => expect(merged).toBe(2), { timeout: 15_000 });
    const events = (await w.stateStore.queryForensicTimeline("c1", { limit: 1 })).total;

    await sweepToEnd(w);

    expect(await stored(w)).toHaveLength(expected); // the stopped member was not stored twice
    expect(w.announced).toHaveLength(clean.announced.length); // one custody record per copy
    expect(await indexLineCount(w)).toBe(await indexLineCount(clean));
    expect(await readdir(join(w.dropDir, "_processed"))).toContain("hunt.zip");
    const total = (await w.stateStore.queryForensicTimeline("c1", { limit: 1 })).total;
    expect(total).toBeGreaterThanOrEqual(events);
    expect(total).toBe((await clean.stateStore.queryForensicTimeline("c1", { limit: 1 })).total);
  }, 60_000);
});

// A member over the in-memory cap is staged and streamed from disk (a CloudTrail export here).
const STREAM_CAP = 1024;
const TRAIL = "Custom.AWS.CloudTrail.json";
const cloudTrail = (n: number): string =>
  JSON.stringify({
    Records: Array.from({ length: n }, (_, i) => ({
      eventVersion: "1.09",
      userIdentity: { type: "IAMUser", userName: `ops${i}` },
      eventTime: new Date(Date.UTC(2026, 9, 1, 10, 0, i)).toISOString(),
      eventSource: "iam.amazonaws.com",
      eventName: "ListUsers",
      awsRegion: "us-east-1",
      sourceIPAddress: "198.51.100.7",
      eventID: `00000000-0000-4000-b000-${String(i).padStart(12, "0")}`,
      eventType: "AwsApiCall",
    })),
  });

function stagedTree(): Record<string, string> {
  const c = CLIENTS[0];
  const dir = `${c.host}-${c.id}`;
  return {
    "hunt_info.json": JSON.stringify({ hunt_id: "H.TEST0001" }),
    [`${dir}/client_info.json`]: JSON.stringify({ client_id: c.id, hostname: c.host }),
    [`${dir}/collection_context.json`]: "{}",
    [`${dir}/log.json`]: "{}\n",
    [`${dir}/uploads.json`]: "",
    [`${dir}/results/${TRAIL}`]: cloudTrail(40),
  };
}

describe("a hunt zip the server stopped while a staged member streamed (#3901)", () => {
  it("reuses the staged member's stored copy on the resume", async () => {
    const w = await dropCrashWorld();
    await writeFile(join(w.dropDir, "hunt.zip"), await buildZip(stagedTree()));
    let streamed = 0;
    const dying: IngestDiskFile = async (...args) => {
      await w.ingest.ingestDiskFile(...args);
      streamed++;
      return DIE_HERE();
    };
    const over = { dropWholeReadSafeBytes: STREAM_CAP };
    const first = dropIncarnation(w, { ...over, ingestDiskFile: dying });
    await first.scanCaseDrops("c1");
    void first.scanCaseDrops("c1");
    await vi.waitFor(() => expect(streamed).toBe(1), { timeout: 15_000 });
    expect(await stored(w)).toHaveLength(1);

    const second = dropIncarnation(w, { ...over, ingestDiskFile: w.ingest.ingestDiskFile });
    await second.scanCaseDrops("c1");
    await second.scanCaseDrops("c1");

    expect(await stored(w)).toHaveLength(1);
    expect(w.announced).toHaveLength(1);
    const index = (await readFile(w.store.importsLogPath("c1"), "utf8")).split("\n");
    expect(index.filter((l) => l.includes(TRAIL))).toHaveLength(1);
    expect(await readdir(join(w.dropDir, "_processed"))).toContain("hunt.zip");
  }, 60_000);
});

describe("the hunt zip ledger's started lines (#3901)", () => {
  const copy = { name: "0004_Generic.Client.Info.json", seq: 4, importedAt: "2026-12-19T00:00:00.000Z" };
  const good = { ...copy, sha256: "b".repeat(64) };

  it("keeps a well-formed stored copy apart from outcomes and ignores a bad or torn one", async () => {
    const dir = await mkdtemp(join(tmpdir(), "dfir-hunt-ledger-"));
    await mkdir(join(dir, HUNT_ZIP_LEDGER_DIR), { recursive: true });
    const lines = [
      { zip: "hunt.zip", size: 10 },
      { member: "a.json", stored: good },
      { member: "b.json", stored: { ...good, name: "../0004_x.json" } },
      { member: "c.json", stored: { ...good, sha256: "zz" } },
      { member: "d.json", stored: { ...good, seq: 5 } },
      { member: "e.json", ok: true },
    ];
    const text = lines.map((l) => JSON.stringify(l)).join("\n") + '\n{"member":"f.json","stored":{"na';
    await writeFile(join(dir, HUNT_ZIP_LEDGER_DIR, "id1.jsonl"), text);

    const ledger = await openHuntZipLedger(dir, "id1", { relpath: "hunt.zip", size: 10 });

    expect([...ledger.started]).toEqual([["a.json", good]]);
    expect([...ledger.done.keys()]).toEqual(["e.json"]);
    await ledger.recordStarted("g.json", { ...good, name: "0007_g.json", seq: 7 });
    const reopened = await openHuntZipLedger(dir, "id1", { relpath: "hunt.zip", size: 10 });
    expect(reopened.started.get("g.json")?.seq).toBe(7);
    expect(reopened.done.has("g.json")).toBe(false);
  });
});
