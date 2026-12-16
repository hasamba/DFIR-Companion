import { currentMergeSession } from "./mergeSession.js";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { z } from "zod";
import type { CaseStore } from "../storage/caseStore.js";
import { atomicWrite } from "../storage/atomicWrite.js";
import { StateLock } from "./stateLock.js";
import { cloudStreamDisclosureSchema } from "./cloudStreamDisclosure.js";
import { CloudWeaknessStore } from "./cloudWeaknessStore.js";

// Per-upload cloud coverage (#931 item 14, coverage half, part B — #1063): what one CloudTrail /
// GCP / Azure / M365 / Google Workspace upload states about itself — record count, first → last,
// the categories present — kept OUTSIDE the forensic timeline (a side file, read-time only, never
// part of InvestigationState) so this never floods the timeline or the AI context the way one Low
// row per scope per upload would. Absence is never silence: a category the export never carries
// is said as a stated limitation (`cloudCoverageForCase`, read-time, comparing every upload of one
// provider in the case against that provider's documented category list), never inferred as
// "nothing happened" or "not configured".
//
// What one record never says: a caveat of its own (caveats are computed at read time, across every
// upload of a provider in the case — a single upload cannot know what another upload established);
// an effective configuration (a documented category's absence is stated, never explained); a
// record any importer did not itself decode (this store is filled by the SAME parse functions that
// already emit the per-event rows, never a second read of the raw upload).

export const cloudCoverageProviders = ["aws-cloudtrail", "gcp", "azure", "m365", "google-workspace"] as const;
export type CloudCoverageProvider = (typeof cloudCoverageProviders)[number];

export const SCOPES_PER_UPLOAD_MAX = 256;
export const IMPORT_DISCLOSURE_MAX = 24;
export const IMPORT_DISCLOSURE_TEXT_MAX = 400;
export const UPLOADS_TRACKED_PER_CASE_MAX = 200;
export const ACCESS_UNKNOWN_MAX = 4;

/** #3231: a permission check that could not run, for one cloud scope (a GCP project id). */
export interface CoverageAccessUnknown {
  scope: string;
  note: string;
}
const SCOPE_VALUE_MAX = 200;
const CATEGORY_NAME_MAX = 120;
const CATEGORIES_PER_SCOPE_MAX = 64;
const RECORD_TYPE_IDS_MAX = 64;

export const cloudCoverageCategorySchema = z.object({
  name: z.string().max(CATEGORY_NAME_MAX),
  count: z.number().int().nonnegative(),
  /** AWS CloudTrail only: Management/Data categories carry a read-only tri-state count. */
  readOnly: z
    .object({
      true: z.number().int().nonnegative(),
      false: z.number().int().nonnegative(),
      unknown: z.number().int().nonnegative(),
    })
    .optional(),
  /** M365 only: the numeric RecordType values folded into this Workload/Operation category, kept as a fact, never used as the category label. */
  recordTypeIds: z.array(z.number().int()).max(RECORD_TYPE_IDS_MAX).optional(),
});
export type CloudCoverageCategory = z.infer<typeof cloudCoverageCategorySchema>;

export const cloudCoverageRecordSchema = z.object({
  provider: z.enum(cloudCoverageProviders),
  scope: z.object({ kind: z.string().max(40), value: z.string().max(SCOPE_VALUE_MAX) }),
  uploadId: z.string().min(1),
  /** Set once, when this upload id is first recorded; never refreshed by a later re-import of the same upload. Drives eviction age. */
  uploadFirstSeenAt: z.string().min(1),
  recordCount: z.number().int().nonnegative(),
  first: z.string(),
  last: z.string(),
  categories: z.array(cloudCoverageCategorySchema).max(CATEGORIES_PER_SCOPE_MAX),
  importedAt: z.string().min(1),
  /**
   * A streamed upload's own account of itself (#2303): every cap reached, row skipped or aggregated,
   * parse error and repair, as sentences (cloudStreamDisclosure.ts). Shown in the Cloud Coverage
   * panel; not part of the AI's coverage block, which states coverage, not import mechanics.
   */
  importDisclosure: z.array(z.string().max(IMPORT_DISCLOSURE_TEXT_MAX)).max(IMPORT_DISCLOSURE_MAX).optional(),
  /** A live collection's row (#2538): how many collected pages have been folded into it. */
  pages: z.number().int().positive().optional(),
  /** A live collection's row only (#2546): the pages' disclosures summed as numbers; `importDisclosure` is its wording. */
  streamDisclosure: cloudStreamDisclosureSchema.optional(),
  /**
   * A live collection's row only (#3231): a read-permission check that could not run (GCP: the Private
   * Logs Viewer check for Data Access). The row reads "permission unknown" — never plain complete — and
   * a negative data-access answer resting on it is qualified (cloudAccessQualification.ts).
   */
  accessUnknown: z.array(z.string().max(IMPORT_DISCLOSURE_TEXT_MAX)).max(ACCESS_UNKNOWN_MAX).optional(),
});
export type CloudCoverageRecord = z.infer<typeof cloudCoverageRecordSchema>;
const fileSchema = z.array(cloudCoverageRecordSchema);

/** A record before the store assigns `uploadFirstSeenAt` and `importedAt`. */
export type CloudCoverageDraft = Omit<CloudCoverageRecord, "uploadFirstSeenAt" | "importedAt">;

const SEEN_CATEGORIES_PER_PROVIDER_MAX = 64;
// Category names ever recorded for a provider, in a case — kept in a SEPARATE file that eviction
// never touches, so a documented-category absence caveat stays true even after the one upload
// that carried that category ages out of UPLOADS_TRACKED_PER_CASE_MAX. Bounded per provider: the
// caveat check only cares about a small, closed, documented set (or M365's workload prefix), so
// this registry never grows with case size.
const everSeenSchema = z.record(z.string(), z.array(z.string().max(CATEGORY_NAME_MAX)));
export type CloudCoverageEverSeen = Record<string, string[]>;

const lock = new StateLock();

export class CloudCoverageStore {
  constructor(private readonly cases: CaseStore) {}

  private path(caseId: string): string {
    return join(this.cases.stateDir(caseId), "cloud-coverage.json");
  }

  /** The case's AWS account-weakness file beside this one (#2560), so the pipeline options need no new store. */
  weaknesses(): CloudWeaknessStore {
    return new CloudWeaknessStore(this.cases);
  }

  private everSeenPath(caseId: string): string {
    return join(this.cases.stateDir(caseId), "cloud-coverage-seen.json");
  }

  async load(caseId: string): Promise<CloudCoverageRecord[]> {
    try {
      return fileSchema.parse(JSON.parse(await readFile(this.path(caseId), "utf8")));
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return [];
      throw err;
    }
  }

  /** Category names ever recorded per provider in this case — never shrinks, immune to eviction. */
  async loadEverSeen(caseId: string): Promise<CloudCoverageEverSeen> {
    try {
      return everSeenSchema.parse(JSON.parse(await readFile(this.everSeenPath(caseId), "utf8")));
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code === "ENOENT") return {};
      throw err;
    }
  }

  /**
   * Record coverage drafts, grouped internally by `uploadId` alone — a single call may span more
   * than one group (a mixed GCP+Azure upload from one `cloudActivityImport.ts` call produces two
   * providers' rows under the SAME upload id). Grouping by upload id alone, never `(provider,
   * uploadId)`, is what keeps that one physical upload a single slot: a two-provider upload can
   * never have only one provider's half evicted. Each group replaces any existing records of the
   * SAME upload id in place, preserving that upload's original `uploadFirstSeenAt` rather than
   * resetting its eviction age. A brand-new group, once the case is past the tracked-uploads
   * bound, evicts the single oldest group's ENTIRE record set atomically — never a partial upload
   * left behind, and never triggered by re-importing an upload already tracked.
   */
  async record(
    caseId: string,
    drafts: readonly CloudCoverageDraft[],
    at: string = new Date().toISOString(),
  ): Promise<CloudCoverageRecord[]> {
    return lock.runExclusive(caseId, async () =>
      this.commit(caseId, applyUpload(await this.load(caseId), drafts, at), drafts),
    );
  }

  /**
   * Several uploads at once (#2540: a drop-folder batch), each with its own `at`, applied in order
   * with the eviction after each — exactly what one `record()` per upload leaves, in one lock and
   * one write instead of one per upload.
   */
  async recordMany(
    caseId: string,
    uploads: readonly { drafts: readonly CloudCoverageDraft[]; at: string }[],
  ): Promise<CloudCoverageRecord[]> {
    return lock.runExclusive(caseId, async () => {
      let next = await this.load(caseId);
      for (const u of uploads) next = evictOldestUploads(applyUpload(next, u.drafts, u.at));
      return this.commit(
        caseId,
        next,
        uploads.flatMap((u) => u.drafts),
      );
    });
  }

  /**
   * Replace one group's records with what `build` makes of its current ones (#2538: a live
   * collection folds each page into its `collection:<id>` group). Same lock, eviction and ever-seen
   * update as `record()`; `seen` is what feeds the ever-seen registry.
   */
  async replaceGroup(
    caseId: string,
    groupId: string,
    build: (existing: readonly CloudCoverageRecord[]) => CloudCoverageRecord[],
    seen: readonly CloudCoverageDraft[],
  ): Promise<CloudCoverageRecord[]> {
    return lock.runExclusive(caseId, async () => {
      const current = await this.load(caseId);
      const fresh = build(current.filter((r) => r.uploadId === groupId)).map((r) => ({
        ...r,
        uploadId: groupId,
      }));
      return this.commit(caseId, [...current.filter((r) => r.uploadId !== groupId), ...fresh], seen);
    });
  }

  /** Evict past the bound, write, and add `seen`'s categories to the ever-seen registry. Lock held. */
  private async commit(
    caseId: string,
    records: readonly CloudCoverageRecord[],
    seen: readonly CloudCoverageDraft[],
  ): Promise<CloudCoverageRecord[]> {
    const next = evictOldestUploads(records);

    await atomicWrite(this.path(caseId), JSON.stringify(next, null, 2));

    const everSeen = await this.loadEverSeen(caseId);
    let everSeenChanged = false;
    for (const d of seen) {
      const existing = everSeen[d.provider] ?? [];
      const names = new Set(existing);
      for (const c of d.categories) names.add(c.name);
      if (names.size > existing.length) {
        everSeen[d.provider] = [...names].slice(0, SEEN_CATEGORIES_PER_PROVIDER_MAX);
        everSeenChanged = true;
      }
    }
    if (everSeenChanged) {
      await atomicWrite(this.everSeenPath(caseId), JSON.stringify(everSeen, null, 2));
    }

    return next;
  }
}

/**
 * One upload's drafts applied to the records, grouped by `uploadId` alone (see `record()`): each
 * group replaces its own records, keeping that upload's first-seen time. Pure.
 */
function applyUpload(
  records: readonly CloudCoverageRecord[],
  drafts: readonly CloudCoverageDraft[],
  at: string,
): CloudCoverageRecord[] {
  let next = [...records];
  const byUpload = new Map<string, CloudCoverageDraft[]>();
  for (const d of drafts) {
    (byUpload.get(d.uploadId) ?? byUpload.set(d.uploadId, []).get(d.uploadId)!).push(d);
  }
  for (const [uploadId, uploadDrafts] of byUpload) {
    const existingOfThisUpload = next.filter((r) => r.uploadId === uploadId);
    const firstSeenAt = existingOfThisUpload.length
      ? existingOfThisUpload.reduce(
          (min, r) => (r.uploadFirstSeenAt < min ? r.uploadFirstSeenAt : min),
          existingOfThisUpload[0].uploadFirstSeenAt,
        )
      : at;
    const capped = uploadDrafts.slice(0, SCOPES_PER_UPLOAD_MAX);
    const fresh: CloudCoverageRecord[] = capped.map((d) => ({
      ...d,
      uploadFirstSeenAt: firstSeenAt,
      importedAt: at,
    }));
    // Replace this upload's own records; every other upload's records are untouched.
    next = [...next.filter((r) => r.uploadId !== uploadId), ...fresh];
  }
  return next;
}

/**
 * Evict the oldest tracked upload(s), atomically, only as far as needed — re-recording an
 * already-tracked upload never adds one, so this only fires for a genuinely NEW upload. Pure.
 */
function evictOldestUploads(records: readonly CloudCoverageRecord[]): CloudCoverageRecord[] {
  let next = [...records];
  while (true) {
    const uploads = new Map<string, string>(); // uploadId -> firstSeenAt
    for (const r of next) if (!uploads.has(r.uploadId)) uploads.set(r.uploadId, r.uploadFirstSeenAt);
    if (uploads.size <= UPLOADS_TRACKED_PER_CASE_MAX) return next;
    const oldestId = [...uploads.entries()].sort(
      (a, b) => a[1].localeCompare(b[1]) || a[0].localeCompare(b[0]),
    )[0][0];
    next = next.filter((r) => r.uploadId !== oldestId);
  }
}

/**
 * Best-effort: coverage is a derived convenience, never load-bearing for the import itself. Takes
 * the store rather than being a method on it so `AnalysisPipeline`'s 4 cloud-importer delegations
 * (`pipeline.ts`) can call it directly after unwrapping `{state, coverage}`, with no per-caller
 * stash to remember (Codex code review, #1063: a stash missed the dedicated `/import-*` routes and
 * could leak a stale entry into a later unrelated import).
 */
export async function persistCloudCoverage(
  store: CloudCoverageStore | undefined,
  caseId: string,
  coverage: readonly CloudCoverageDraft[],
): Promise<void> {
  if (!coverage.length || !store) return;
  const write = (): Promise<void> =>
    store.record(caseId, coverage).then(
      () => undefined,
      () => undefined, // best-effort
    );
  // In a drop batch's merge hold the upload's rows are not saved yet: its coverage waits too (#3676).
  const session = currentMergeSession(caseId);
  await (session ? session.afterSave("cloud coverage", write) : write());
}

// ───────────────────────────── read-time summary and caveats ─────────────────────────────

// Documented category universes, for the read-time absence caveat only (never used to grade or
// gate anything at import time). GCP/AWS/Azure lists are the providers' own documented, closed
// sets; M365's Workload values are numerous and not fully enumerable here, so a representative,
// commonly-audited subset is used — the caveat is stated as resting on that subset, never as
// exhaustive. Google Workspace carries no per-application caveat at all (see `renderCoverageCaveats`).
const AWS_DOCUMENTED_CATEGORIES = ["Management", "Data", "Insight", "NetworkActivity"];
const GCP_DOCUMENTED_CATEGORIES = ["activity", "data_access", "system_event", "policy"];
const AZURE_DOCUMENTED_CATEGORIES = [
  "Administrative",
  "Security",
  "ServiceHealth",
  "Alert",
  "Autoscale",
  "Recommendation",
  "Policy",
  "ResourceHealth",
];
/** Not exhaustive — Microsoft documents many more Workload values; this is the commonly-audited subset the caveat checks. */
const M365_DOCUMENTED_WORKLOADS = [
  "Exchange",
  "SharePoint",
  "OneDrive",
  "AzureActiveDirectory",
  "MicrosoftTeams",
  "SecurityComplianceCenter",
];

export interface CloudCoverageItem {
  provider: CloudCoverageProvider;
  scope: { kind: string; value: string };
  uploadId: string;
  recordCount: number;
  first: string;
  last: string;
  categories: CloudCoverageCategory[];
  importDisclosure?: string[];
  /** A live collection's row (#2538): the collected pages folded into it. */
  pages?: number;
  /** #3231: "permission unknown" — the sentences saying which read-permission check could not run. */
  accessUnknown?: string[];
}

export interface CloudCoverageSummary {
  items: CloudCoverageItem[];
  /** One sentence per absent documented category, grouped by provider, in provider order. */
  caveats: string[];
}

/** The case's summary, best-effort: a missing store or a read failure is "no cloud coverage" (#3231). */
export async function loadCloudCoverageSummary(
  store: Pick<CloudCoverageStore, "load" | "loadEverSeen"> | undefined,
  caseId: string,
): Promise<CloudCoverageSummary> {
  if (!store) return { items: [], caveats: [] };
  try {
    const [records, everSeen] = await Promise.all([store.load(caseId), store.loadEverSeen(caseId)]);
    return summarizeCloudCoverage(records, everSeen);
  } catch {
    return { items: [], caveats: [] };
  }
}

/** Deterministic across providers too: provider name asc, then the per-provider scope order. */
function sortItems(items: readonly CloudCoverageItem[]): CloudCoverageItem[] {
  return [...items].sort(
    (a, b) =>
      a.provider.localeCompare(b.provider) ||
      b.recordCount - a.recordCount ||
      a.scope.value.localeCompare(b.scope.value),
  );
}

/**
 * Pure — read-time only. `records` drives the displayed items (currently-retained uploads only);
 * `everSeen` is the non-evicting per-provider category registry (`CloudCoverageStore.loadEverSeen`)
 * and is what the absence caveats are actually checked against, so a caveat stays true even after
 * the one upload that carried that category ages out of `UPLOADS_TRACKED_PER_CASE_MAX`. Passing no
 * `everSeen` (e.g. a unit test working with an in-memory record list) falls back to deriving
 * presence from `records` alone.
 */
export function summarizeCloudCoverage(
  records: readonly CloudCoverageRecord[],
  everSeen: CloudCoverageEverSeen = {},
): CloudCoverageSummary {
  const items: CloudCoverageItem[] = records.map((r) => ({
    provider: r.provider,
    scope: r.scope,
    uploadId: r.uploadId,
    recordCount: r.recordCount,
    first: r.first,
    last: r.last,
    categories: r.categories,
    ...(r.importDisclosure?.length ? { importDisclosure: r.importDisclosure } : {}),
    ...(r.pages ? { pages: r.pages } : {}),
    ...(r.accessUnknown?.length ? { accessUnknown: r.accessUnknown } : {}),
  }));
  const byProvider = new Map<CloudCoverageProvider, CloudCoverageRecord[]>();
  for (const r of records)
    (byProvider.get(r.provider) ?? byProvider.set(r.provider, []).get(r.provider)!).push(r);

  const caveats: string[] = [];
  const present = (provider: CloudCoverageProvider): Set<string> =>
    new Set([
      ...(byProvider.get(provider) ?? []).flatMap((r) => r.categories.map((c) => c.name)),
      ...(everSeen[provider] ?? []),
    ]);
  const everHad = (provider: CloudCoverageProvider): boolean =>
    byProvider.has(provider) || (everSeen[provider]?.length ?? 0) > 0;

  if (everHad("aws-cloudtrail")) {
    const seen = present("aws-cloudtrail");
    for (const cat of AWS_DOCUMENTED_CATEGORIES)
      if (!seen.has(cat))
        caveats.push(
          `no ${cat}-category records occur in this case's CloudTrail uploads; this does not establish selector configuration or absence of${cat === "Data" ? " data-plane" : ""} activity`,
        );
  }
  if (everHad("gcp")) {
    const seen = present("gcp");
    for (const cat of GCP_DOCUMENTED_CATEGORIES)
      if (!seen.has(cat))
        caveats.push(
          cat === "data_access"
            ? "no data_access-category records occur in this case's GCP uploads; Data Access audit logging may be enabled but simply unused, or not enabled at all — this record set does not distinguish the two"
            : `no ${cat}-category records occur in this case's GCP uploads`,
        );
  }
  if (everHad("azure")) {
    const seen = present("azure");
    for (const cat of AZURE_DOCUMENTED_CATEGORIES)
      if (!seen.has(cat))
        caveats.push(
          `no ${cat}-category records occur in this case's Azure uploads; this does not establish that no ${cat.toLowerCase()}-relevant activity occurred — Azure's own category assignment, not a completeness signal`,
        );
  }
  if (everHad("m365")) {
    const seenWorkloads = new Set(
      [
        ...(byProvider.get("m365") ?? []).flatMap((r) => r.categories.map((c) => c.name)),
        ...(everSeen.m365 ?? []),
      ].map((name) => name.split("/")[0]),
    );
    for (const wl of M365_DOCUMENTED_WORKLOADS)
      if (!seenWorkloads.has(wl))
        caveats.push(
          `no ${wl}-workload records occur in this case's M365 uploads (of the commonly-audited workloads checked); this does not establish the workload was not audited — only that no such record reached this export`,
        );
  }
  if (everHad("google-workspace"))
    caveats.push("anonymous views are not logged; anonymous edits and downloads are");

  return { items: sortItems(items), caveats };
}

const PROVIDER_LABEL: Record<CloudCoverageProvider, string> = {
  "aws-cloudtrail": "AWS CloudTrail",
  gcp: "GCP",
  azure: "Azure",
  m365: "M365",
  "google-workspace": "Google Workspace",
};

function categoryWords(c: CloudCoverageCategory): string {
  const ro = c.readOnly
    ? ` (read-only ${c.readOnly.true} / mutating ${c.readOnly.false} / unknown ${c.readOnly.unknown})`
    : "";
  return `${c.name} ${c.count.toLocaleString()}${ro}`;
}

function itemWords(item: CloudCoverageItem): string {
  const scope = item.scope.value ? `${item.scope.kind} ${item.scope.value}` : "scope not recorded";
  const range = item.first && item.last ? ` (${item.first.slice(0, 10)} → ${item.last.slice(0, 10)})` : "";
  const cats = item.categories.map(categoryWords).join(", ");
  const pages = item.pages
    ? ` across ${item.pages.toLocaleString()} collected page${item.pages === 1 ? "" : "s"}`
    : "";
  const unknown = item.accessUnknown?.length ? ` Permission unknown: ${item.accessUnknown.join(" ")}` : "";
  return `${PROVIDER_LABEL[item.provider]} — ${scope}: ${item.recordCount.toLocaleString()} records${pages}${range}. ${cats}.${unknown}`;
}

/** Bounded rendering for the AI block — a count cap, never token-level trimming (the file convention every other bounded block in promptBlocks.ts already follows). */
export function renderCloudCoverage(summary: CloudCoverageSummary, max: number): string {
  if (max <= 0 || summary.items.length === 0) return "";
  const shown = summary.items.slice(0, max);
  const beyond = summary.items.length - shown.length;
  const lines = shown.map(itemWords);
  if (beyond > 0) lines.push(`+${beyond} further upload${beyond === 1 ? "" : "s"} not shown`);
  return [...lines, ...summary.caveats].join("\n");
}
