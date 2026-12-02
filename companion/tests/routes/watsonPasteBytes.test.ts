import { createHash } from "node:crypto";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import request from "supertest";
import { afterEach, describe, expect, it } from "vitest";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { AiControlStore } from "../../src/analysis/aiControl.js";
import { AiCostStore } from "../../src/analysis/aiCost.js";
import { AnonControlStore } from "../../src/analysis/anonControl.js";
import { WatsonChatStore } from "../../src/analysis/ai/watson/chatStore.js";
import { WATSON_PASTE_MAX_BYTES } from "../../src/analysis/ai/watson/pasteSearch.js";
import { ForensicGateControlStore } from "../../src/analysis/forensicGateControl.js";
import { ImportLock } from "../../src/analysis/importLock.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { StateLock } from "../../src/analysis/stateLock.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { emptyState } from "../../src/analysis/stateTypes.js";
import { SuperTimelineStore } from "../../src/analysis/superTimelineStore.js";
import { SynthMetaStore } from "../../src/analysis/synthMeta.js";
import { TaggerStore } from "../../src/analysis/taggerStore.js";
import { TagsStore } from "../../src/analysis/tags.js";
import type { AIProvider, AnalyzeRequest, AnalyzeResult } from "../../src/providers/provider.js";
import { createApp } from "../../src/server.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { CustodyStore } from "../../src/analysis/custody.js";
import { ENCODED_ORIGINALS, HAYABUSA_CSV, sha256 } from "../helpers/encodedTextFixtures.js";

// #3243 — a file attached in Watson travels as its bytes (base64 in the paste body). The stored
// copy and the custody hash must equal the original, a BOM or UTF-16 file included, while the
// parse, the line count and Watson's prompt use the BOM-aware decoded text.

const CASE = "c1";

class Fake implements AIProvider {
  readonly name = "fake";
  readonly model = "fake-model";
  readonly sent: AnalyzeRequest[] = [];
  async analyze(req: AnalyzeRequest): Promise<AnalyzeResult> {
    this.sent.push(req);
    return {
      rawText: JSON.stringify({
        message: "I read the file.",
        workingOn: "",
        learned: "",
        questionUpdates: [],
        newQuestions: [],
        request: null,
        search: null,
        memory: "",
      }),
      usage: { costUSD: 0.01 },
    };
  }
}

let root: string | undefined;
afterEach(async () => {
  if (root) await rm(root, { recursive: true, force: true });
  root = undefined;
});

async function harness() {
  root = await mkdtemp(join(tmpdir(), "dfir-watson-bytes-"));
  const store = new CaseStore(root);
  await store.createCase({ caseId: CASE, name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(store);
  await stateStore.save(emptyState(CASE));
  await new AiControlStore(store).save(CASE, { enabled: true, lastAnalyzedSeq: 0 });
  const stateLock = new StateLock();
  const fake = new Fake();
  const aiCostStore = new AiCostStore(store);
  const pipeline = new AnalysisPipeline({
    provider: fake,
    synthesisProvider: fake,
    stateStore,
    stateLock,
    aiCostStore,
    anonStore: new AnonControlStore(store),
    retries: 0,
    imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
  });
  const chatStore = new WatsonChatStore(store);
  const custodyStore = new CustodyStore(store);
  const app = createApp(store, {
    importLock: new ImportLock(),
    stateStore,
    stateLock,
    pipeline,
    aiCostStore,
    synthMetaStore: new SynthMetaStore(store),
    superTimelineStore: new SuperTimelineStore(store),
    tagsStore: new TagsStore(store),
    taggerStore: new TaggerStore(join(root, "user-tags.yaml")),
    forensicGateControlStore: new ForensicGateControlStore(store),
    activityLogStore: new ActivityLogStore(store),
    watsonChatStore: chatStore,
    watsonProvider: () => fake,
    custodyStore,
  });
  // The chain of custody as the app records it, and the entry for one stored paste.
  const chain = () => custodyStore.load(CASE);
  const entryFor = async (storedName: string) =>
    (await chain()).find((e) => e.event === "collected" && e.artifactPath.endsWith(storedName));
  return { app, store, chatStore, fake, chain, entryFor };
}

const attach = (app: Parameters<typeof request>[0], body: Record<string, unknown>) =>
  request(app).post(`/cases/${CASE}/watson/paste`).send(body);

describe("Watson attach stores the original bytes (#3243)", () => {
  for (const { label, bytes } of ENCODED_ORIGINALS) {
    it(`stores a ${label} attachment byte-for-byte and hashes the original`, async () => {
      const { app, store, chatStore, fake, entryFor } = await harness();
      const res = await attach(app, { fileBase64: bytes.toString("base64"), filename: "hayabusa.csv" });
      expect(res.status, JSON.stringify(res.body)).toBe(200);
      const paste = res.body.pastes[0];
      expect(paste.bytes).toBe(bytes.length);
      expect(paste.lines).toBe(3);

      const stored = await readFile(join(store.importsDir(CASE), paste.storedName));
      expect(stored.equals(bytes)).toBe(true);
      const mine = await entryFor(paste.storedName);
      expect(mine?.sha256).toBe(sha256(bytes));
      if (mine?.bytes !== undefined) expect(mine.bytes).toBe(bytes.length);
      expect(mine?.sha1).toBe(createHash("sha1").update(bytes).digest("hex"));

      // The decoded text reached the importer and Watson's prompt — no NULs, no mojibake.
      const parsed = (await chatStore.load(CASE)).pastes[0].parsed;
      expect(parsed?.kind).toBe("hayabusa");
      const prompt = fake.sent.map((r) => r.userPrompt).join("\n");
      expect(prompt).toContain("Cmd: whoami");
      expect(prompt).not.toContain("\u0000");
      expect(prompt).not.toContain("�");
    });
  }

  it("keeps the typed-text path unchanged", async () => {
    const { app, store, entryFor } = await harness();
    const res = await attach(app, { text: HAYABUSA_CSV, filename: "pasted.txt" });
    expect(res.status).toBe(200);
    const paste = res.body.pastes[0];
    expect(paste.bytes).toBe(Buffer.byteLength(HAYABUSA_CSV));
    expect(await readFile(join(store.importsDir(CASE), paste.storedName), "utf8")).toBe(HAYABUSA_CSV);
    expect((await entryFor(paste.storedName))?.sha256).toBe(sha256(Buffer.from(HAYABUSA_CSV, "utf8")));
  });

  it("refuses an attachment that is not valid base64, before storing anything", async () => {
    const { app, chain } = await harness();
    for (const fileBase64 of ["not base64!", "abc"]) {
      const res = await attach(app, { fileBase64, filename: "x.txt" });
      expect(res.status).toBe(400);
      expect(res.body.error).toBe("The attached file could not be read.");
    }
    expect(await chain()).toHaveLength(0);
  });

  it("stores two different attachments in a row as two pastes", async () => {
    const { app, store, entryFor } = await harness();
    const [, bom, utf16] = ENCODED_ORIGINALS;
    const first = await attach(app, { fileBase64: bom.bytes.toString("base64"), filename: "a.csv" });
    const second = await attach(app, { fileBase64: utf16.bytes.toString("base64"), filename: "b.csv" });
    expect(first.status).toBe(200);
    expect(second.status).toBe(200);
    const pastes = second.body.pastes as { storedName: string }[];
    expect(pastes).toHaveLength(2);
    const stored = await Promise.all(pastes.map((p) => readFile(join(store.importsDir(CASE), p.storedName))));
    expect(stored[0].equals(bom.bytes)).toBe(true);
    expect(stored[1].equals(utf16.bytes)).toBe(true);
    expect((await entryFor(pastes[1].storedName))?.sha256).toBe(sha256(utf16.bytes));
  });

  it("refuses an attachment with no text in it", async () => {
    const { app } = await harness();
    const res = await attach(app, {
      fileBase64: Buffer.from("  \r\n").toString("base64"),
      filename: "x.txt",
    });
    expect(res.status).toBe(400);
  });

  it("refuses an attachment whose decoded size is over the cap with Watson's own sentence", async () => {
    const { app, chain } = await harness();
    const big = Buffer.alloc(WATSON_PASTE_MAX_BYTES + 1, 0x61).toString("base64");
    const res = await attach(app, { fileBase64: big, filename: "big.txt" });
    expect(res.status).toBe(413);
    expect(res.body.error).toContain(String(WATSON_PASTE_MAX_BYTES));
    expect(await chain()).toHaveLength(0);
  });
});
