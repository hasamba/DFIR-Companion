import { describe, expect, it, vi } from "vitest";
import { mkdtemp, open, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { createApp, buildRuntimePipeline } from "../../src/server.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ImportMetaStore } from "../../src/analysis/importMeta.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { ForensicGateControlStore } from "../../src/analysis/forensicGateControl.js";
import { pollFor, POLL_TIMEOUT_MS } from "../helpers/poll.js";
import {
  decideWindowsLogDiskStream,
  isWindowsLogStreamKind,
} from "../../src/routes/importWindowsLogStream.js";
import { cancellableByParse } from "../../src/routes/importKinds.js";
import { createDropStreamer } from "../../src/composition/dropStreamed.js";
import { createImportDebugRecorder } from "../../src/analysis/importDebug.js";

// #3691: Azure DNS query logs import end to end — detected as their own kind (not the SIEM catch-all),
// aggregated, graded, domain IOCs linked; a large JSON Lines file reads from disk. Synthetic data only.

const qlog = (i: number, over: Record<string, unknown> = {}) => ({
  TimeGenerated: `2026-01-02T03:04:${String(i % 60).padStart(2, "0")}.000Z`,
  OperationName: "RESPONSE_SUCCESS",
  VirtualNetworkId: "11111111-2222-3333-4444-555555555555",
  QueryName: `svc${i % 3}.example.com.`,
  QueryType: "A",
  ResponseCode: 0,
  Answer: JSON.stringify([{ Type: "A", RData: "192.0.2.10" }]),
  SourceIpAddress: "10.0.4.4",
  ResolverPolicyRuleAction: "None",
  Type: "DNSQueryLogs",
  ...over,
});

function exportText(n = 30): string {
  const lines = Array.from({ length: n }, (_, i) => JSON.stringify(qlog(i)));
  lines.push(JSON.stringify(qlog(1, { QueryName: "bad.example.org.", ResolverPolicyRuleAction: "Block" })));
  return lines.join("\n") + "\n";
}

async function tmpFile(name: string, content: string): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), "dfir-azdns-"));
  const full = join(dir, name);
  await writeFile(full, content);
  return full;
}

async function appWith() {
  const root = await mkdtemp(join(tmpdir(), "dfir-azdns-e2e-"));
  const store = new CaseStore(join(root, "cases"));
  const stateStore = new StateStore(store);
  const superTimelineStore = new SuperTimelineStore(store);
  const importMetaStore = new ImportMetaStore(store);
  const pipeline = buildRuntimePipeline({
    provider: undefined, // no AI at all
    synthesisProvider: undefined,
    stateStore,
    store,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const app = createApp(store, {
    pipeline,
    stateStore,
    importMetaStore,
    superTimelineStore,
    forensicGateControlStore: new ForensicGateControlStore(store), // the demote that moves Info rows out
  });
  await request(app).post("/cases").send({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  return { root, stateStore, superTimelineStore, importMetaStore, pipeline, app };
}

async function importPath(ctx: Awaited<ReturnType<typeof appWith>>, path: string): Promise<void> {
  const res = await request(ctx.app).post("/cases/c1/import-file").send({ path });
  expect(res.status, JSON.stringify(res.body)).toBe(202);
  expect(res.body.kind).toBe("azuredns");
  const stored = res.body.file as string;
  await pollFor(
    () => `import-meta to record '${stored}'`,
    async () => ((await ctx.importMetaStore.load("c1")).lastImportFile === stored ? true : undefined),
  );
  await new Promise((r) => setTimeout(r, 300));
}

describe("POST /cases/:id/import-file — Azure DNS query logs (#3691)", () => {
  it(
    "imports as azuredns: ordinary lookups to the super-timeline, a blocked one High in the forensic timeline, cited domain IOCs; a re-import adds nothing",
    async () => {
      const ctx = await appWith();
      const path = join(ctx.root, "DNSQueryLogs.jsonl");
      await writeFile(path, exportText());
      await importPath(ctx, path);
      const state = await ctx.stateStore.load("c1");
      expect(JSON.stringify(state)).toContain("4 aggregated lookup rows from 31 records");
      const blocked = state.forensicTimeline.find((e) => e.description.includes("bad.example.org"));
      expect(blocked?.severity).toBe("High");
      expect(state.forensicTimeline.some((e) => e.description.includes("svc0.example.com"))).toBe(false);
      const sup = await ctx.superTimelineStore.query("c1", { limit: 1000 });
      const svc0 = sup.events.find((e) => e.description.includes("svc0.example.com"));
      expect(svc0?.count).toBe(10);
      const ioc = state.iocs.find((i) => i.value === "bad.example.org");
      expect(ioc?.type).toBe("domain");
      expect(ioc?.extractedFrom).toEqual([blocked!.id]);
      expect(state.iocs.some((i) => i.value === "svc1.example.com")).toBe(true);

      const before = { forensic: state.forensicTimeline.length, super: sup.total, iocs: state.iocs.length };
      await importPath(ctx, path);
      const again = await ctx.stateStore.load("c1");
      expect({
        forensic: again.forensicTimeline.length,
        super: (await ctx.superTimelineStore.query("c1", { limit: 1000 })).total,
        iocs: again.iocs.length,
      }).toEqual(before);
    },
    POLL_TIMEOUT_MS * 3,
  );

  it("reads the stored file from disk through the file twin when it streams", async () => {
    const { root, pipeline } = await appWith();
    const path = join(root, "DNSQueryLogs.jsonl");
    await writeFile(path, exportText());
    const state = await pipeline.importWindowsLogFile("c1", "azuredns", path, {
      label: "DNSQueryLogs.jsonl",
      idPrefix: "x-",
      importedAt: "2026-01-03T00:00:00.000Z",
    });
    expect(state.forensicTimeline.some((e) => e.description.includes("bad.example.org"))).toBe(true);
  }, 90_000);
});

describe("Azure DNS from-disk routing (#3691)", () => {
  it("streams a JSON Lines export past the threshold and is cancellable", async () => {
    const fh = await open(await tmpFile("DNSQueryLogs.jsonl", exportText()), "r");
    try {
      const size = (await fh.stat()).size;
      expect(await decideWindowsLogDiskStream({ kind: "azuredns", handle: fh, size, gzip: false }, 10)).toBe(
        true,
      );
      expect(await decideWindowsLogDiskStream({ kind: "azuredns", handle: fh, size, gzip: true }, 10)).toBe(
        false,
      );
      expect(
        await decideWindowsLogDiskStream({ kind: "azuredns", handle: fh, size, gzip: false }, size + 1),
      ).toBe(false);
    } finally {
      await fh.close();
    }
    expect(isWindowsLogStreamKind("azuredns")).toBe(true);
    expect(cancellableByParse("azuredns", true)).toBe(true);
    expect(cancellableByParse("azuredns", false)).toBe(false);
  });

  it("the drop folder streams an export over its cap instead of refusing it", async () => {
    const ingestDiskFile = vi.fn(async () => ({
      storedName: "0001_x",
      addedEvents: 1,
      addedIocs: 0,
      disclosure: [],
    }));
    const streamer = createDropStreamer({
      resolveImportKind: () => "azuredns",
      ingestDiskFile,
      dropMaxBytes: 64,
    });
    const full = await tmpFile("DNSQueryLogs.jsonl", exportText());
    const r = await streamer("c1", full, "DNSQueryLogs.jsonl", createImportDebugRecorder());
    expect(r).toEqual({ ok: true });
    expect(ingestDiskFile).toHaveBeenCalledWith(
      "c1",
      "azuredns",
      expect.anything(),
      "DNSQueryLogs.jsonl",
      undefined,
      expect.anything(),
    );
  });
});
