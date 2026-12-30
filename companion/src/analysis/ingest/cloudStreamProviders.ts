// The cloud importers as the streaming import sees them (#2303; GuardDuty findings #2361): how to prepare a batch of
// raw records, identify each one for dedup, map the batch with the importer's own parse function
// (`rowsOnly`, so nothing is aggregated or capped there), read each record's rule / actor / address
// for the output budget, and build the whole-export summaries over the bounded summary window.
//
// Each importer's mapping, severity, Sigma grading and coverage code is the one the whole-file path
// runs — nothing is re-implemented here, only adapted to batches. The two whole-file lookups the
// M365 importer needs (the object-id → app-id resolver that lets a consent record name its API, and
// the mailbox-audit date order) are learned by a preliminary pass over the whole file first.

import type { MappedEvent, SiemEvent, SiemIoc } from "../siemImport.js";
import { awsPersonSignIns, m365PersonSignIns } from "../personSignInRead.js";
import type { PersonSignInReader } from "./personSignInRows.js";
import { getCI, getPath, isObject, str } from "../siemFieldPick.js";
import type { CloudCoverageDraft } from "../cloudCoverage.js";
import type { WeaknessFile } from "../awsAccountWeakness.js";
import type { CloudRecordIdentity } from "../cloudRecordIdentity.js";
import { cloudActivityRecordProvider, cloudRecordIdentity } from "../cloudRecordIdentity.js";
import type { RecordGate } from "../cloudRecordGate.js";
import type { SigmaGradingSnapshot } from "../sigmaImportGrade.js";
import type { PrincipalNameRecord } from "../principalNames.js";
import type { NamedLocationRecord } from "../namedLocations.js";
import type { ImportDebugRecorder } from "../importDebug.js";
import { lowInfoGroupKey, type RouteDecision, type RowFacts } from "../cloudOutputBudget.js";
import type { StoredAuthObservation } from "../authObservationStore.js";
import { m365RecordIdentities, normalizeRecord, parseM365Audit } from "../m365Import.js";
import {
  adaptM365ExportRow,
  createMailboxDateOrderLearner,
  type UndatedRows,
} from "../m365ExportAdapters.js";
import { createApiResolverLearner, type Resolver } from "../entraAuditImport.js";
import { createCountedChanges, type CountedChanges } from "../entraChangeIdentity.js";
import { COUNTED_CHANGES_MAX } from "../cloudStreamLimits.js";
import { cloudTrailSummaries, parseCloudTrail } from "../awsImport.js";
import { cloudTrailConsoleRow } from "../cloudRecords.js";
import { gcpLogHost, gcpLogType } from "../gcpLogEntry.js";
import { isGcpAuditRecord, isGcpLogEntry } from "../gcpLogShape.js";
import { createSqlLogins, sqlLoginEvents, type SqlLogins } from "../gcpSqlLogins.js";
import { gateRecords } from "../cloudRecordGate.js";
import { addAzureHistory, parseCloudActivity } from "../cloudActivityImport.js";
import { createSpSignInHistory, type SpSignInHistory } from "../entraSpSignInNovelty.js";
import {
  AZURE_OP_KEYS,
  AZURE_RESOURCE_KEYS,
  createAzureUploadHistory,
  type AzureUploadHistory,
} from "../azureUploadHistory.js";
import { keyVaultFacts } from "../azureKeyVaultRead.js";
import { adaptAzureDiagnosticActivity } from "../azureDiagnosticRecord.js";
import { gcpCaller } from "../gcpIdentity.js";
import { boundedAggKey } from "../aggKey.js";
import {
  guardDutyRemoteIp,
  guardDutyResource,
  parseGuardDuty,
  GUARDDUTY_SOURCE,
} from "../guardDutyImport.js";
import { unwrapGuardDutyRecords } from "../guardDutyRecord.js";
import {
  agwJoinOverflowRows,
  agwRowFacts,
  parseAppGateway,
  AGW_ACCESS_SOURCE,
  AGW_TRANSFERS,
  noteAgwTransfers,
} from "../appGatewayImport.js";
import { createSecretRows, type SecretRows } from "../secretRowVariants.js";
import { createAttackRows, type AttackRows } from "../webAttackVariants.js";
import { createWebFileTransfers, transferEvents, type WebFileTransfers } from "../webFileTransfers.js";
import { createAgwJoinLearner, type AgwJoin } from "../appGatewayJoin.js";
import { createAgwFold, type AgwFold } from "../appGatewayFold.js";
import {
  agwSeedNote,
  seedAgwJoin,
  unlistedAgwClause,
  type AgwSeed,
  type AgwSeedDeps,
} from "./agwJoinSeed.js";
import { TXN_MAX } from "../appGatewayJoin.js";
import { graphFacts, parseGraphActivity, GRAPH_ACTIVITY_SOURCE } from "../graphActivityImport.js";
import { createGraphBulkReadCounter, type GraphBulkReadCounter } from "../graphBulkRead.js";
import { isDuplicateRecord } from "../cloudRecordGate.js";
import type { SummaryScope } from "../summaryScope.js";
import {
  AZURE_STORAGE_LOG_SOURCE,
  mapAzureStorageBatch,
  storageRecordIdentifier,
} from "../azureStorageLogImport.js";
import { normalizeStorageRecord, stripPort } from "../azureStorageLogRecord.js";
import { createStorageReadGroups, type StorageReadGroups } from "../azureStorageReadGroups.js";

type Row = Record<string, unknown>;

export type StreamKind =
  "m365" | "aws" | "cloud" | "guardduty" | "azureappgateway" | "graph" | "azurestoragelog"; // the import kinds (importIngest.ts dispatch)

export interface BatchMapping {
  mapped: MappedEvent[];
  rowRecords: number[];
  iocs: SiemIoc[];
  coverage: CloudCoverageDraft[];
  /** CloudTrail only (#2560): the batch's account-weakness draft. */
  weaknesses?: WeaknessFile;
  format: string;
  sigmaRows: number;
  /** Records kept with an unreadable time, left undated (#3806); counted into the import note. */
  undatedTimes?: number;
  signInObservations: Array<Omit<StoredAuthObservation, "importBatch">>;
  // M365 only (#4063): the sign-ins of records the case already holds.
  sharedSignIns?: Array<Omit<StoredAuthObservation, "importBatch">>;
  /** Id → name pairs the batch's records state (#2490); M365 only. */
  principalNames?: PrincipalNameRecord[];
  namedLocations?: NamedLocationRecord[]; // #4011
}

export interface BatchContext {
  gate?: RecordGate;
  base: number;
  sigma?: SigmaGradingSnapshot;
  debug?: ImportDebugRecorder;
}

/** What the preliminary pass learned over the whole file (M365 only; the others need none). */
export interface Preliminary {
  resolver?: Resolver;
  /** App Gateway (#3692): every WAF verdict of the upload, by gateway + transaction. */
  appGateway?: AgwJoin;
  /** App Gateway (#3718): the WAF verdicts the case already holds, read before the preliminary pass. */
  agwSeed?: AgwSeed;
  /** App Gateway (#3718): the transaction ids of the rows each forensic group folds. */
  agwFold?: AgwFold;
  /** App Gateway (#3718): the WAF attack transactions this import's fresh records name, bounded. */
  agwAttackKeys?: Set<string>;
  /** App Gateway (#3718): where the import's note reads the case's request listing from. */
  agwCase?: { store: AgwSeedDeps; caseId: string };
  /** App Gateway: files named in requests to one page, fed batch by batch. */
  webTransfers?: WebFileTransfers;
  agwSecretRows?: SecretRows; // one count of different keys for all batches (#4146)
  agwAttackRows?: AttackRows; // and one of different attack payloads (#4159)
  dateOrder?: ReturnType<ReturnType<typeof createMailboxDateOrderLearner>["finish"]>;
  /** Azure Storage (#3709): the import's caller + container read summaries, fed batch by batch. */
  storageReads?: StorageReadGroups;
  /** Graph bulk mailbox / drive reads (#3689): a per-import counter each batch feeds its admitted records. */
  graphBulk?: GraphBulkReadCounter;
  /** Entra app sign-ins (#4008): where each application signed in from, over the whole file. */
  spHistory?: SpSignInHistory;
  /** Entra changes counted on one row (#4180), to match the other log's counted row. */
  countedChanges?: CountedChanges;
  /** Azure Activity / Key Vault (#3827): where each identity called from, over the whole file. */
  azureHistory?: AzureUploadHistory;
  /** Cloud SQL (#4305): the failed logins of every batch, for the repeated-login rows. */
  sqlLogins?: SqlLogins;
}

export interface StreamProvider {
  kind: StreamKind;
  /** The note's and the events' source name. */
  source: string;
  /** CSV row adapter for the reader (the CloudTrail console CSV). */
  csvAdapt?: (row: Row) => Row;
  /** What the import reads of the case before the preliminary pass (App Gateway's join seed, #3718). */
  seed?(store: AgwSeedDeps, caseId: string): Promise<Preliminary>;
  /** A preliminary pass, when the importer has whole-file lookups; `seed` is what `seed()` read. */
  preliminary?: (seed: Preliminary) => { add?(raw: Row[]): void; finish(): Preliminary }; // no `add`: per-import state, no pass
  /** Every row's routing decision, as the output budget made it (App Gateway's fold, #3718). */
  routed?(row: MappedEvent, decision: RouteDecision, pre: Preliminary): void;
  /** The forensic-bound events once the budget finished, and the note's extra clauses. */
  finishEvents?(events: SiemEvent[], pre: Preliminary): Promise<{ events: SiemEvent[]; clauses: string[] }>;
  prepare(raw: Row[], pre: Preliminary): Row[];
  identities(records: Row[]): CloudRecordIdentity[];
  map(records: Row[], ctx: BatchContext, pre: Preliminary): BatchMapping;
  facts(rec: Row): RowFacts;
  /** The successful person sign-ins one prepared record states (#4386); absent for other sources. */
  personSignIns?: PersonSignInReader;
  /** The whole-export summary rows over the summary window (fresh records, duplicates blanked). */
  summaries(window: Row[], pre: Preliminary): SiemEvent[];
  /**
   * The whole-export summaries over a live collection's window — every page of one run, in page
   * order (#2482, cloudCollectionSummary.ts). A provider that has it summarizes once per collection:
   * its collection pages skip `summaries` (and M365 pages their spray rows, #2493).
   */
  collectionSummaries?(window: Row[], scope: SummaryScope, pre: Preliminary): SiemEvent[];
  undated?(pre: Preliminary): UndatedRows | undefined;
}

const pick = (rec: Row, keys: string[]): string => {
  for (const k of keys) {
    const v = k.includes(".") ? getPath(rec, k) : getCI(rec, k);
    const s = str(Array.isArray(v) ? v[0] : v).trim();
    if (s) return s;
  }
  return "";
};
/** CloudTrail's readOnly flag: a JSON boolean, or "true" in a console CSV / stringified export. */
const isReadOnly = (v: unknown): boolean => v === true || /^true$/i.test(str(v).trim());
const firstIp = (raw: string): string =>
  /(\d{1,3}(?:\.\d{1,3}){3})/.exec(raw)?.[1] ?? raw.replace(/^\[|\]:\d+$/g, "");

const asMapping = (r: {
  mapped?: MappedEvent[];
  rowRecords?: number[];
  iocs: SiemIoc[];
  coverage: CloudCoverageDraft[];
  weaknesses?: WeaknessFile;
  format: string;
  sigmaRowsMatched?: number;
  undatedTimes?: number;
}): Omit<BatchMapping, "signInObservations"> => ({
  mapped: r.mapped ?? [],
  rowRecords: r.rowRecords ?? [],
  iocs: r.iocs,
  coverage: r.coverage,
  ...(r.weaknesses ? { weaknesses: r.weaknesses } : {}),
  format: r.format,
  sigmaRows: r.sigmaRowsMatched ?? 0,
  undatedTimes: r.undatedTimes ?? 0,
});

const m365: StreamProvider = {
  kind: "m365",
  source: "Microsoft 365",
  preliminary() {
    const resolver = createApiResolverLearner();
    const order = createMailboxDateOrderLearner();
    const spHistory = createSpSignInHistory();
    return {
      add(raw) {
        order.add(raw);
        const records = raw.map((r) => normalizeRecord(adaptM365ExportRow(r, null)));
        resolver.add(records);
        spHistory.add(records);
      },
      finish: () => ({
        resolver: resolver.finish(),
        dateOrder: order.finish(),
        spHistory,
        countedChanges: createCountedChanges(COUNTED_CHANGES_MAX),
      }),
    };
  },
  routed(row, decision, pre) {
    // The groups that hold repeats of one row: Medium in detail, and Low under its own key. A Medium
    // row past its budget folds with different changes and is not noted.
    if (decision === "forensic" && row.severity === "Medium")
      pre.countedChanges?.note(row.aggKey, row.sourceRecordId);
    else if ((decision === "aggregate" || decision === "super+aggregate") && row.severity === "Low")
      pre.countedChanges?.note(lowInfoGroupKey("Low", row.aggKey), row.sourceRecordId);
  },
  finishEvents: async (events, pre) => ({
    events: pre.countedChanges?.stamp(events) ?? events,
    clauses: [],
  }),
  prepare: (raw, pre) => raw.map((r) => normalizeRecord(adaptM365ExportRow(r, pre.dateOrder?.order ?? null))),
  identities: (records) => m365RecordIdentities(records),
  personSignIns: m365PersonSignIns,
  map(records, ctx, pre) {
    const r = parseM365Audit("", {
      prepared: { normalized: records, undated: { rows: 0, mixedOrders: false } },
      recordGate: ctx.gate,
      recordIndexBase: ctx.base,
      resolver: pre.resolver,
      spHistory: pre.spHistory,
      sigma: ctx.sigma,
      debug: ctx.debug,
      rowsOnly: true,
    });
    return {
      ...asMapping(r),
      signInObservations: r.signInObservations,
      sharedSignIns: r.sharedSignIns,
      principalNames: r.principalNames,
      namedLocations: r.namedLocations,
    };
  },
  facts: (rec) => ({
    rule:
      pick(rec, ["Operation", "Operations", "activityDisplayName"]) ||
      (getCI(rec, "userPrincipalName") ? "sign-in" : "record"),
    actor: pick(rec, [
      "UserId",
      "UserKey",
      "UserIds",
      "userPrincipalName",
      "initiatedBy.user.userPrincipalName",
    ]),
    ip: firstIp(pick(rec, ["ClientIP", "ClientIPAddress", "ActorIpAddress", "ipAddress"])),
  }),
  summaries(window, pre) {
    const r = parseM365Audit("", {
      prepared: { normalized: window, undated: { rows: 0, mixedOrders: false } },
      resolver: pre.resolver,
      spraySummary: false, // the streaming import reads spray from the sign-in store instead
    });
    return r.events.slice(r.kept);
  },
  // A collection's privilege paths and mailbox chains: one per collection run, not one per page (#2493);
  // its spray is read from the sign-in store over all of the run's pages (cloudStreamSpray.ts).
  collectionSummaries(window, scope, pre) {
    const r = parseM365Audit("", {
      prepared: { normalized: window, undated: { rows: 0, mixedOrders: false } },
      resolver: pre.resolver,
      spraySummary: false,
      scope,
    });
    return r.events.slice(r.kept);
  },
  undated: (pre) => pre.dateOrder?.undated,
};

const aws: StreamProvider = {
  kind: "aws",
  source: "AWS CloudTrail",
  csvAdapt: cloudTrailConsoleRow,
  personSignIns: awsPersonSignIns,
  prepare: (raw) => raw,
  identities: (records) => records.map((rec) => cloudRecordIdentity("cloudtrail", rec)),
  map(records, ctx) {
    const r = parseCloudTrail("", {
      records,
      recordGate: ctx.gate,
      recordIndexBase: ctx.base,
      sigma: ctx.sigma,
      debug: ctx.debug,
      rowsOnly: true,
    });
    return { ...asMapping(r), signInObservations: [] };
  },
  facts: (rec) => ({
    rule: `${pick(rec, ["eventSource"])}:${pick(rec, ["eventName"])}`,
    actor: pick(rec, [
      "userIdentity.arn",
      "userIdentity.principalId",
      "userIdentity.userName",
      "userIdentity.accessKeyId",
    ]),
    ip: pick(rec, ["sourceIPAddress"]),
    // A failed read (#2481): the console CSV adapter maps "Read-only" / "Error code" to these fields.
    failedRead: isReadOnly(getCI(rec, "readOnly")) && pick(rec, ["errorCode"]) !== "",
  }),
  // The lineage and compute summaries read the raw window only (#2362): no re-mapping.
  summaries: (window) => cloudTrailSummaries(window),
  // A collection's lineage and compute lifecycles: one per collection run, not one per page (#2482).
  collectionSummaries: (window, scope) => cloudTrailSummaries(window, scope),
};

const cloudActivity: StreamProvider = {
  kind: "cloud",
  source: "Cloud Audit",
  prepare: (raw) => raw,
  identities: (records) => records.map((rec) => cloudRecordIdentity(cloudActivityRecordProvider(rec), rec)),
  // The extension-write and Key Vault checks read the whole file's history, not one batch's (#3827).
  preliminary() {
    const azureHistory = createAzureUploadHistory();
    const sqlLogins = createSqlLogins();
    return { add: (raw) => addAzureHistory(azureHistory, raw), finish: () => ({ azureHistory, sqlLogins }) };
  },
  map(records, ctx, pre) {
    pre.sqlLogins?.add(gateRecords(ctx.gate, records), ctx.base);
    const r = parseCloudActivity("", {
      records,
      recordGate: ctx.gate,
      recordIndexBase: ctx.base,
      azureHistory: pre.azureHistory,
      // GCP records only — the importer grades no Azure Activity record with Sigma (#2346).
      sigma: ctx.sigma,
      debug: ctx.debug,
      rowsOnly: true,
    });
    return { ...asMapping(r), signInObservations: [] };
  },
  // The operation and the caller are read as the mapper reads them, so a limit counts by what the row
  // text names (#4210): every operation column, and a diagnostic record's caller from its claims. A Key
  // Vault record has no caller field, so it takes the identity its row shows (#4235).
  facts(raw) {
    if (isGcpLogEntry(raw) && !isGcpAuditRecord(raw))
      return { rule: gcpLogType(raw), actor: gcpLogHost(raw), ip: pick(raw, ["httpRequest.remoteIp"]) };
    const rec = adaptAzureDiagnosticActivity(raw);
    const rule = pick(rec, ["protoPayload.methodName", ...AZURE_OP_KEYS]);
    // A federated Google Cloud identity has a subject and no e-mail (#4241), and identities behind one
    // service account differ in the delegation chain only (#4258). A key to count by, not a name to show.
    const pp = getCI(rec, "protoPayload");
    const gcp = isObject(pp) ? gcpCaller(pp).key : "";
    const caller = gcp || pick(rec, ["caller", "identity.claims.name"]);
    return {
      rule,
      actor: caller || (keyVaultFacts(rec, rule, pick(rec, AZURE_RESOURCE_KEYS))?.display ?? ""),
      ip: pick(rec, [
        "protoPayload.requestMetadata.callerIp",
        "callerIpAddress",
        "httpRequest.clientIpAddress",
      ]),
    };
  },
  summaries(window, pre) {
    // The failed logins were read from every batch, not from this window, so the parse leaves them out.
    const r = parseCloudActivity("", { records: window, sqlLogins: false });
    return [...r.events.slice(r.kept), ...sqlLoginEvents(pre.sqlLogins)];
  },
  // A collection's service-account joins and compute lifecycles: one per collection run (#2493).
  collectionSummaries(window, scope) {
    const r = parseCloudActivity("", { records: window, scope });
    return r.events.slice(r.kept);
  },
};

/** One finding type on one resource of one account and region: what a counted finding row holds (#4210). */
const guardDutySubject = (rec: Row): string =>
  boundedAggKey(
    [pick(rec, ["Type"]), pick(rec, ["AccountId"]), pick(rec, ["Region"]), guardDutyResource(rec)]
      .join("|")
      .toLowerCase(),
  );

// GuardDuty findings (#2361): a large or gzipped export, and every page the live collector saved.
// `prepare` unwraps a {"Findings":[...]} document the scanner handed over whole (JSON lines of CLI
// outputs); the importer has no whole-export summaries.
const guardDuty: StreamProvider = {
  kind: "guardduty",
  source: GUARDDUTY_SOURCE,
  prepare: (raw) => unwrapGuardDutyRecords(raw),
  identities: (records) => records.map((rec) => cloudRecordIdentity("guardduty", rec)),
  map(records, ctx) {
    const r = parseGuardDuty("", {
      records,
      recordGate: ctx.gate,
      recordIndexBase: ctx.base,
      debug: ctx.debug,
      rowsOnly: true,
    });
    return { ...asMapping(r), signInObservations: [] };
  },
  facts: (rec) => ({
    rule: pick(rec, ["Type"]),
    actor: pick(rec, ["Resource.AccessKeyDetails.UserName", "Resource.AccessKeyDetails.PrincipalId"]),
    ip: guardDutyRemoteIp(rec),
    subject: guardDutySubject(rec),
  }),
  summaries: () => [],
};

/** A fresh WAF row's attack transactions (#3718): the note counts those no request row lists. */
function noteAttackKeys(row: MappedEvent, into: Set<string> | undefined): void {
  const w = row.canonical?.agwWaf;
  if (!w || !into) return;
  for (const t of w.txns) if (t.f.length && into.size < TXN_MAX) into.add(`${w.gateway}|${t.t}`);
}

// Azure Application Gateway access + WAF logs (#3692): a large export streams. The preliminary pass
// learns the upload's WAF verdicts so an access row joins its transaction in any batch, whatever
// the record order. Its one summary row discloses a join past its bound. Access rows are graded by
// the web-server Sigma pack with the import's snapshot (#3719). Across uploads (#3718): the learner is
// seeded with the WAF verdicts the case holds, and every row routed into a forensic group has its
// transaction ids collected under that group's key, so each finished group lists its own requests.
const appGateway: StreamProvider = {
  kind: "azureappgateway",
  source: AGW_ACCESS_SOURCE,
  seed: async (store, caseId) => ({ agwSeed: await seedAgwJoin(store, caseId), agwCase: { store, caseId } }),
  preliminary(seed) {
    const learner = createAgwJoinLearner(undefined, seed.agwSeed?.verdicts);
    return {
      add: (raw) => learner.add(raw),
      finish: () => ({
        ...seed,
        appGateway: learner.finish(),
        agwFold: createAgwFold(),
        agwAttackKeys: new Set<string>(),
        webTransfers: createWebFileTransfers(AGW_TRANSFERS),
        agwSecretRows: createSecretRows(),
        agwAttackRows: createAttackRows(),
      }),
    };
  },
  routed(row, decision, pre) {
    // The group the row lands in: Critical/High stay one row each (their own block is right); Medium
    // in detail merges by the importer's key; Low/Info fold by it while the budget has room. A Medium
    // row past its budget, or a coarse group, mixes requests and is not collected.
    const sev = row.severity;
    noteAttackKeys(row, pre.agwAttackKeys);
    if (decision === "forensic" && sev === "Medium") pre.agwFold?.add(row, row.aggKey);
    else if (
      (decision === "aggregate" || decision === "super+aggregate") &&
      (sev === "Low" || sev === "Info")
    )
      pre.agwFold?.add(row, lowInfoGroupKey(sev, row.aggKey));
  },
  async finishEvents(events, pre) {
    const stamped = pre.agwFold ? pre.agwFold.stamp(events, pre.appGateway) : { events, unchecked: 0 };
    const keys = [...(pre.agwAttackKeys ?? [])];
    const unlisted =
      keys.length && pre.agwCase
        ? await unlistedAgwClause(pre.agwCase.store, pre.agwCase.caseId, keys, stamped.events)
        : "";
    const clauses = [
      pre.agwSeed ? agwSeedNote(pre.agwSeed) : "",
      stamped.unchecked
        ? `${stamped.unchecked} App Gateway request(s) in mixed budget groups not checked for a WAF verdict`
        : "",
      unlisted,
    ].filter(Boolean);
    return { events: stamped.events, clauses };
  },
  prepare: (raw) => raw,
  identities: (records) => records.map((rec) => cloudRecordIdentity("azure-app-gateway", rec)),
  map(records, ctx, pre) {
    const r = parseAppGateway("", {
      records,
      recordGate: ctx.gate,
      recordIndexBase: ctx.base,
      debug: ctx.debug,
      rowsOnly: true,
      join: pre.appGateway ?? { verdicts: new Map(), overflow: 0, bound: 0 },
      sigma: ctx.sigma,
      secretRows: pre.agwSecretRows,
      attackRows: pre.agwAttackRows,
    });
    if (pre.webTransfers) noteAgwTransfers(pre.webTransfers, r.mapped ?? [], r.rowRequests ?? []);
    return { ...asMapping(r), signInObservations: [] };
  },
  facts: (rec) => agwRowFacts(rec),
  summaries: (window, pre) => [
    ...agwJoinOverflowRows(pre.appGateway, window),
    ...(pre.webTransfers ? transferEvents(pre.webTransfers, {}) : []),
  ],
};

// Microsoft Graph request logs (#3689): a large or gzipped MicrosoftGraphActivityLogs /
// GraphAPIAuditEvents export. The bulk-read summaries need every record, not the first window: each
// batch feeds its ledger-admitted records to a per-import counter, so a replayed export adds nothing.
const graph: StreamProvider = {
  kind: "graph",
  source: GRAPH_ACTIVITY_SOURCE,
  preliminary: () => ({ finish: () => ({ graphBulk: createGraphBulkReadCounter() }) }),
  prepare: (raw) => raw,
  identities: (records) => records.map((rec) => cloudRecordIdentity("graph-activity", rec)),
  map(records, ctx, pre) {
    // A request the case already holds adds nothing to a bulk-read count (the whole-file path agrees).
    pre.graphBulk?.add(records.filter((_, i) => !isDuplicateRecord(ctx.gate, i)));
    const r = parseGraphActivity("", {
      records,
      recordGate: ctx.gate,
      recordIndexBase: ctx.base,
      debug: ctx.debug,
      rowsOnly: true,
    });
    return { ...asMapping(r), signInObservations: [] };
  },
  facts: (rec) => graphFacts(rec),
  summaries: (_window, pre) => pre.graphBulk?.finish() ?? [],
};

// Azure Storage data-plane logs (#3709): a large or gzipped StorageBlobLogs / diagnostic-settings
// export. No pre-scan: the read summaries are fed by each batch's records the case does not hold yet
// and built once at the end, over the whole file — not only the summary window.
const azureStorage: StreamProvider = {
  kind: "azurestoragelog",
  source: AZURE_STORAGE_LOG_SOURCE,
  preliminary: () => ({ finish: () => ({ storageReads: createStorageReadGroups() }) }),
  prepare: (raw) => raw.map(normalizeStorageRecord),
  identities(records) {
    const identify = storageRecordIdentifier();
    return records.map((rec) => identify(rec));
  },
  map(records, ctx, pre) {
    const r = mapAzureStorageBatch(records, {
      gate: ctx.gate,
      base: ctx.base,
      debug: ctx.debug,
      readGroups: pre.storageReads,
    });
    return { ...r, coverage: [], format: "azure-storage-log", sigmaRows: 0, signInObservations: [] };
  },
  facts: (rec) => {
    const ip = stripPort(pick(rec, ["callerIpAddress"]));
    return {
      rule: `storage ${pick(rec, ["operationName"])}`,
      actor: pick(rec, ["identity.requester.upn", "identity.requester.objectId", "identity.tokenHash"]) || ip,
      ip,
    };
  },
  summaries: (_window, pre) => pre.storageReads?.rows() ?? [],
};

const PROVIDERS: Record<StreamKind, StreamProvider> = {
  m365,
  aws,
  cloud: cloudActivity,
  guardduty: guardDuty,
  azureappgateway: appGateway,
  graph,
  azurestoragelog: azureStorage,
};

/** The import kinds that stream (the route dispatches only these). */
export const STREAM_KINDS: readonly StreamKind[] = [
  "m365",
  "aws",
  "cloud",
  "guardduty",
  "azureappgateway",
  "graph",
  "azurestoragelog",
];

export function isStreamKind(kind: string): kind is StreamKind {
  return (STREAM_KINDS as readonly string[]).includes(kind);
}

export function streamProvider(kind: StreamKind): StreamProvider {
  return PROVIDERS[kind];
}

/** Whether a collection builds this kind's whole-export summaries once, over all its pages (#2482). */
export function summarizesPerCollection(kind: StreamKind): boolean {
  return !!PROVIDERS[kind].collectionSummaries;
}
