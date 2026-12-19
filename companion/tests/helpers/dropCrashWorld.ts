/**
 * A drop folder that "restarts" (#3884, #3901): one case store, and a fresh drop folder per server
 * incarnation over it, so a test can stop an import part-way through and sweep again. Synthetic data.
 */
import { mkdir, mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createImportIngest, type ImportIngestDeps } from "../../src/composition/importIngest.js";
import { createDropFolder, dropDirOf, type DropFolderDeps } from "../../src/composition/dropFolder.js";
import type { DropIngestStreamed } from "../../src/composition/dropRetryCopy.js";
import { ImportLock } from "../../src/analysis/importLock.js";
import { ActivityLogStore } from "../../src/analysis/activityLog.js";
import { DropStatusStore } from "../../src/analysis/dropStatus.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { ImportMetaStore } from "../../src/analysis/importMeta.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { buildRuntimePipeline } from "../../src/server.js";

export const DIE_HERE = (): Promise<never> => new Promise<never>(() => {}); // the process died here

export async function dropCrashWorld() {
  const root = await mkdtemp(join(tmpdir(), "dfir-drop-crash-retry-"));
  const store = new CaseStore(join(root, "cases"));
  await store.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const announced: string[] = []; // one per custody "collected" record
  store.onArtifactStored(async (a) => void announced.push(a.sha256));
  const stateStore = new StateStore(store);
  const pipeline = buildRuntimePipeline({
    stateStore,
    store,
    imageLoader: async () => ({ base64: "AAAA", mimeType: "image/webp" }),
  });
  const ingest = createImportIngest({
    store,
    options: { pipeline, stateStore, importMetaStore: new ImportMetaStore(store) },
    runStateExclusive: async (_caseId: string, fn: () => Promise<unknown>) => fn(),
    importLock: new ImportLock(),
    recordImporterRun: () => {},
    redactErr: (err: unknown) => String((err as Error).message ?? err),
    autoTagImported: async () => {},
    getControl: async () => ({ enabled: true }),
    applyWhitelistToCase: async () => ({ matched: 0, added: 0 }),
    applyNsrlToCase: async () => ({ matchedIocs: 0, matchedEvents: 0, added: 0 }),
    applyDeobfuscationToCase: async () => ({ deobfuscated: 0, newIocs: 0, reanalyzed: 0 }),
    resynthesizeInBackground: () => {},
    pushImportCheckpoint: async () => {},
  } as unknown as ImportIngestDeps);
  const activity = new ActivityLogStore(store);
  const dropDir = dropDirOf(store, "c1");
  await mkdir(dropDir, { recursive: true });
  return { root, store, stateStore, ingest, activity, announced, dropDir };
}

export type DropCrashWorld = Awaited<ReturnType<typeof dropCrashWorld>>;

const refuse = (): never => {
  throw new Error("not expected to be reached");
};

/** A server incarnation: its own drop folder over the same case store, as a restart builds one. */
export function dropIncarnation(
  w: DropCrashWorld,
  over: Partial<DropFolderDeps> & { ingestStreamed?: DropIngestStreamed } = {},
  extraOptions: Partial<DropFolderDeps["options"]> = {},
) {
  return createDropFolder({
    store: w.store,
    options: {
      dropStatusStore: new DropStatusStore(w.store),
      stateStore: w.stateStore,
      activityLogStore: w.activity,
      ...extraOptions,
    },
    hasAiProvider: () => false,
    getControl: refuse,
    recordImportFailure: () => {},
    dispatchNotify: () => {},
    resolveImportKind: (n: string, t: string) => w.ingest.resolveImportKind(n, t),
    ingestStreamed: w.ingest.ingestStreamed,
    ingestDiskFile: refuse,
    ingestMacLoginItemBinary: refuse,
    liveToolConfigs: () => new Map(),
    resolveToolForExt: () => null,
    rawExtClaimed: () => false,
    runDropToolAndIngest: refuse,
    indexCaptureText: refuse,
    captureBuffers: new Map(),
    flush: refuse,
    ...over,
  });
}

/** A synthetic macOS Background Task Management file (the parser test's own fixture). */
export const LEGACY_BTM_HEX =
  "62706c6973743030d4010203040506282b5924617263686976657258246f626a656374735424746f70582476657273696f6e5f100f4e534b657965644172636869766572aa07080d101215171a1d2255246e756c6cd2090a0b0c5f100f6261636b67726f756e644974656d735776657273696f6e80021002d10e0f5d616c6c436f6e7461696e6572738003a1118004d113145d696e7465726e616c4974656d738005a1168006d1181958626f6f6b6d61726b8007d11b1c54646174618008d21e1f20215624636c617373574e532e6461746180094f110184626f6f6b84010000000004103000000000000000000000000000000000000000000000000000000000000000000000000401000010000000010600001c0000002c000000380000004c000000050000000101000055736572730000000300000001010000626f62000c000000010100004170706c69636174696f6e730d000000010100004c65676163794170702e61707000000010000000010600007c0000008800000094000000a000000004000000030300000200000004000000030300003200000004000000030300003c0000000400000003030000460000000c000000010100004d6163696e746f7368204844240000000101000041414141414141412d313131312d323232322d333333332d3434343434343434343434340d000000010100004c65676163794170702e61707000000034000000feffffff01000000000000000500000004100000040000000000000005100000640000000000000010200000ac0000000000000011200000c00000000000000017f00000ec00000000000000d2232425265824636c61737365735a24636c6173736e616d65a22627564e5344617461584e534f626a656374d1292a54726f6f74800112000186a000080011001b0024002900320044004f0055005a006c007400760078007b0089008b008d008f009200a000a200a400a600a900b200b400b700bc00be00c300ca00d200d4025c0261026a02750278027f0288028b029002920000000000000201000000000000002c00000000000000000000000000000297";
