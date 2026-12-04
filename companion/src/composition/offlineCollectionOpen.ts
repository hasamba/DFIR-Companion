/**
 * Open a Velociraptor offline collection zip for import (#3336): classify it, and for a
 * password-protected one find the password and decrypt its `data.zip` to a staging file — all
 * BEFORE a single row is committed.
 *
 * Passwords are tried in the order of analysis/ingest/collectorBuildMatch.ts (the builds the file
 * name names, the case's other builds, then one the analyst typed). Each candidate first takes the
 * cheap check; one that passes is decrypted in full and must pass the MAC / CRC / size checks — a
 * candidate that fails them may be a wrong password that slipped past the cheap check, so the next
 * one is tried. Only when no candidate opens the zip is the answer "corrupt" (one passed the cheap
 * check) or "the password did not open it".
 *
 * LIMITS ACROSS BOTH LAYERS. One entry-count limit and one expansion budget cover the outer zip,
 * the decrypted `data.zip` and the results read from it; a `data.zip` inside `data.zip` is refused.
 */
import { open, rm, type FileHandle } from "node:fs/promises";
import { join } from "node:path";
import { isSafeZipEntryPath } from "../analysis/caseRestore.js";
import { passwordCandidates, type CollectorBuildSecret } from "../analysis/ingest/collectorBuildMatch.js";
import {
  collectionHost,
  metadataScheme,
  planOfflineCollection,
  requestedArtifacts,
  UNRECOGNISED_LAYOUT,
  type PlainCollectionPlan,
} from "../analysis/ingest/offlineCollectionLayout.js";
import { ZipPasswordError } from "../analysis/zipCrypto.js";
import { createStagingDir } from "../storage/exportStaging.js";
import {
  listZipMembers,
  openZip,
  readZipMember,
  ZipEntryLimitError,
  type ZipFile,
  type ZipMember,
} from "../storage/zipMembers.js";
import { HUNT_ZIP_MAX_RATIO, HUNT_ZIP_MAX_TOTAL_BYTES, HUNT_ZIP_RATIO_MIN_BYTES } from "./dropHuntZip.js";
import {
  decryptEntryToFile,
  encryptionOf,
  passwordPassesCheck,
  ZipEntryCorruptError,
} from "./zipEncryptedEntry.js";

/** Entries across the outer zip and the decrypted `data.zip` together. */
export const COLLECTION_MAX_ENTRIES = 200_000;
/** The most a metadata file (`client_info.json`, …) may be. */
const METADATA_MAX_BYTES = 16 * 1024 * 1024;

export const WRONG_PASSWORD = "This collection is encrypted and the password did not open it";
export const NO_PASSWORD_KNOWN =
  "This collection is encrypted and no password from this case's collectors opens it — enter its password";
export const EMPTY_COLLECTION = "This collection contains no results";
export const CORRUPT_COLLECTION =
  "This collection is encrypted; a password matched, but its contents failed the integrity check (altered or corrupt) — nothing was imported";

export interface OpenCollection {
  zip: ZipFile;
  /** Safe file members of the layer that holds the results, by name. */
  byName: Map<string, ZipMember>;
  plan: PlainCollectionPlan;
  refused: { name: string; reason: string }[];
  encrypted: boolean;
  /** Where the password came from, when there was one. Never the password itself. */
  opener?: { source: "build" | "analyst"; buildId?: string };
  host: string;
  requested: string[] | null;
  /** Take `bytes` from what the results may still inflate to; false (nothing taken) when over. */
  spend(bytes: number): boolean;
  close(): Promise<void>;
}

export type CollectionOpen =
  | { kind: "not-collection" }
  | { kind: "refused"; reason: string }
  | { kind: "needs-password"; reason: string }
  | { kind: "open"; collection: OpenCollection };

export interface OpenCollectionInput {
  /** The zip, opened by the caller, who closes it after `close()`. */
  handle: FileHandle;
  fileName: string;
  builds: readonly CollectorBuildSecret[];
  /** A password the analyst typed for this one attempt; never stored. */
  typedPassword?: string;
  /**
   * A root OUTSIDE every case folder (the cases root's export staging) for the decrypted `data.zip`:
   * each decryption attempt gets its own private folder under it, removed by `close()` or on failure,
   * and swept after a day if a kill ever leaves one. Decrypted content never lands in a case tree,
   * where a case archive could pick it up.
   */
  stagingRoot: string;
  /** Entries allowed across both layers; COLLECTION_MAX_ENTRIES unless a test lowers it. */
  maxEntries?: number;
}

const tooManyEntries = (limit: number): CollectionOpen => ({
  kind: "refused",
  reason: `the collection has over ${limit} entries — refused (security)`,
});

const files = (members: readonly ZipMember[]): ZipMember[] => members.filter((m) => !m.dir);

function bombReason(m: ZipMember): string | undefined {
  const { uncompressedSize: size, compressedSize: packed } = m.entry;
  if (size < HUNT_ZIP_RATIO_MIN_BYTES) return undefined;
  return size / Math.max(1, packed) > HUNT_ZIP_MAX_RATIO ? "compression ratio of a zip bomb" : undefined;
}

/** Split members into the safe ones (by name) and the refused ones; encrypted members are named. */
function sortMembers(members: readonly ZipMember[]): {
  byName: Map<string, ZipMember>;
  refused: { name: string; reason: string }[];
  encrypted: Set<string>;
} {
  const counts = new Map<string, number>();
  for (const m of files(members)) counts.set(m.name, (counts.get(m.name) ?? 0) + 1);
  const byName = new Map<string, ZipMember>();
  const refused: { name: string; reason: string }[] = [];
  const encrypted = new Set<string>();
  for (const m of files(members)) {
    if (m.entry.isEncrypted()) encrypted.add(m.name);
    const reason =
      (m.entry.isEncrypted() ? undefined : m.refusal) ??
      (counts.get(m.name)! > 1 ? "duplicate member name" : undefined) ??
      (isSafeZipEntryPath(m.name) ? undefined : "unsafe member name") ??
      bombReason(m);
    if (reason) refused.push({ name: m.name, reason: `${reason} — refused (security)` });
    else byName.set(m.name, m);
  }
  return { byName, refused, encrypted };
}

async function readJson(zip: ZipFile, m: ZipMember | undefined): Promise<unknown> {
  if (!m) return undefined;
  try {
    return JSON.parse((await readZipMember(zip, m.entry, METADATA_MAX_BYTES)).toString("utf8"));
  } catch {
    return undefined; // unreadable metadata is treated as absent
  }
}

async function describePlain(
  zip: ZipFile,
  members: readonly ZipMember[],
  base: { encrypted: boolean; opener?: OpenCollection["opener"]; budget: number; close: () => Promise<void> },
): Promise<CollectionOpen> {
  const { byName, refused, encrypted } = sortMembers(members);
  const plan = planOfflineCollection([...byName.keys()], encrypted);
  if (!plan || plan.kind !== "plain") {
    await base.close();
    return { kind: "refused", reason: UNRECOGNISED_LAYOUT };
  }
  if (!plan.results.length && !plan.uploads.length && !plan.skipped.length) {
    await base.close(); // a collection whose artifacts returned nothing: say so, import nothing
    return { kind: "refused", reason: EMPTY_COLLECTION };
  }
  const context = await readJson(zip, byName.get("collection_context.json"));
  const clientInfo = await readJson(zip, byName.get("client_info.json"));
  const { budget, ...rest } = base;
  let left = budget;
  const spend = (bytes: number): boolean => {
    if (bytes > left) return false;
    left -= bytes;
    return true;
  };
  const collection: OpenCollection = {
    ...rest,
    spend,
    zip,
    byName,
    plan,
    refused,
    host: collectionHost(clientInfo, context),
    requested: requestedArtifacts(context),
  };
  return { kind: "open", collection };
}

/** Classify and open; see the file header. Never throws for a malformed or foreign zip. */
export async function openOfflineCollection(input: OpenCollectionInput): Promise<CollectionOpen> {
  const limit = input.maxEntries ?? COLLECTION_MAX_ENTRIES;
  let zip: ZipFile;
  let members: ZipMember[];
  try {
    zip = await openZip(input.handle);
    members = await listZipMembers(zip, limit); // the declared count is checked before reading any
  } catch (err) {
    return err instanceof ZipEntryLimitError ? tooManyEntries(limit) : { kind: "not-collection" };
  }
  const names = files(members).map((m) => m.name);
  const encryptedNames = new Set(
    files(members)
      .filter((m) => m.entry.isEncrypted())
      .map((m) => m.name),
  );
  const plan = planOfflineCollection(names, encryptedNames);
  if (!plan) return { kind: "not-collection" };
  if (plan.kind === "plain")
    return describePlain(zip, members, {
      encrypted: false,
      budget: HUNT_ZIP_MAX_TOTAL_BYTES,
      close: async () => undefined,
    });
  return openEncrypted({ ...input, maxEntries: limit - members.length }, zip, members, plan);
}

/** A private folder (mkdtemp, 0700) for one decryption attempt, and its 0600 staging file. */
async function createStaging(root: string): Promise<{ dir: string; handle: FileHandle }> {
  const dir = await createStagingDir(root, "collection-");
  try {
    return { dir, handle: await open(join(dir, "data.zip.part"), "wx+", 0o600) };
  } catch (err) {
    await rm(dir, { recursive: true, force: true }).catch(() => undefined);
    throw err;
  }
}

/** `input.maxEntries` here is what the outer layer left for the inner `data.zip`. */
async function openEncrypted(
  input: OpenCollectionInput & { maxEntries: number },
  zip: ZipFile,
  members: readonly ZipMember[],
  plan: { dataZip: string; metadata?: string },
): Promise<CollectionOpen> {
  const data = files(members).find((m) => m.name === plan.dataZip)!;
  const meta = plan.metadata;
  const metaMember = meta ? files(members).find((m) => m.name === meta) : undefined;
  const scheme = metadataScheme(await readJson(zip, metaMember));
  if (scheme && scheme !== "password")
    return {
      kind: "refused",
      reason: `This collection is encrypted with Velociraptor's "${scheme}" scheme (a server key the companion does not hold) — decrypt it on the Velociraptor server and import the result`,
    };
  const enc = encryptionOf(data.entry);
  if (!enc || enc.scheme === "unsupported")
    return {
      kind: "refused",
      reason: `This collection uses encryption the companion cannot open (${enc?.scheme === "unsupported" ? enc.why : "not encrypted"}) — nothing was imported`,
    };
  if (bombReason(data))
    return {
      kind: "refused",
      reason: "data.zip has the compression ratio of a zip bomb — refused (security)",
    };
  const candidates = passwordCandidates(input.fileName, input.builds, input.typedPassword);
  let corrupt = false;
  for (const c of candidates) {
    if (!(await passwordPassesCheck(zip, data.entry, enc, c.password))) continue;
    const staged = await createStaging(input.stagingRoot);
    const close = async (): Promise<void> => {
      await staged.handle.close().catch(() => undefined);
      await rm(staged.dir, { recursive: true, force: true }).catch(() => undefined);
    };
    let inner: ZipFile;
    let innerMembers: ZipMember[];
    let written: number;
    try {
      written = await decryptEntryToFile(
        zip,
        data.entry,
        enc,
        c.password,
        staged.handle,
        HUNT_ZIP_MAX_TOTAL_BYTES,
      );
      inner = await openZip(staged.handle);
      innerMembers = await listZipMembers(inner, input.maxEntries);
    } catch (err) {
      await close();
      // The password opened it and the layers hold too many entries: final, no other password is tried.
      if (err instanceof ZipEntryLimitError) return tooManyEntries(members.length + input.maxEntries);
      if (err instanceof ZipEntryCorruptError) {
        corrupt = true;
        continue;
      }
      if (err instanceof ZipPasswordError && err.reason === "wrong-password") continue;
      corrupt = true; // the decrypted bytes are not a zip: a slipped-through password, or damage
      continue;
    }
    const opener = c.source === "build" ? { source: c.source, buildId: c.buildId } : { source: c.source };
    return describePlain(inner, innerMembers, {
      encrypted: true,
      opener,
      budget: HUNT_ZIP_MAX_TOTAL_BYTES - written,
      close,
    });
  }
  if (corrupt) return { kind: "refused", reason: CORRUPT_COLLECTION };
  return { kind: "needs-password", reason: input.typedPassword ? WRONG_PASSWORD : NO_PASSWORD_KNOWN };
}
