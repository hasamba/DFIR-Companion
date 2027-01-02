// Cloud bulk-read behaviour (#908 item 8).
//
// Data theft from object storage does not look like an intrusion. It looks like reading, and every
// read is an ordinary, successful, authorised API call. There is no failed login, no malware, no
// alert — a principal that is allowed to read the bucket reads the bucket, and the only thing that
// separates theft from work is HOW MUCH, HOW FAST, FROM WHERE, and BY WHOM.
//
// ─────────────────────────── ONE SUMMARY, NOT TEN THOUSAND ROWS ───────────────────────────
//
// The issue is explicit: "Emit a bounded summary with supporting evidence instead of promoting
// every object read." That is not a performance note. Promoting forty thousand GetObject calls to
// the forensic timeline would destroy the timeline as a working surface AND put forty thousand rows
// in front of the AI, which is precisely what the forensic/super-timeline boundary exists to
// prevent. The individual reads stay where they are. This pass adds ONE event per group of them,
// carrying the counts, the window, and a bounded sample of what was read.
//
// ─────────────────────────── WHAT THE LOGS DO NOT CONTAIN ───────────────────────────
//
// Two absences matter enough to state on every finding:
//
//   • S3 DATA EVENTS ARE OFF BY DEFAULT. Without them CloudTrail records ListBuckets and
//     ListObjects — the management calls — and NOT a single GetObject. An account with data events
//     disabled produces a log in which a complete exfiltration is invisible, and "no bulk read
//     found" means "not logged", not "did not happen".
//   • THERE ARE NO BYTE COUNTS. CloudTrail does not record response size for GetObject. The number
//     of objects is knowable; the volume of data is not. A finding that implied otherwise would be
//     inventing the one number an analyst most wants.
//
// ─────────────────────────── WHY BREADTH ALONE IS ONLY MEDIUM ───────────────────────────
//
// A backup job, a replication task, a search indexer and an analytics pipeline all read tens of
// thousands of objects on a schedule, from one principal, all night, every night. Breadth alone is
// therefore a question, not an answer, and it is graded Medium with the alternative named. It
// becomes High when something else about the reader is wrong: the role was assumed by a different
// principal shortly before, or the source address is a public one that has to be placed, or the
// client is an interactive sync tool rather than the service that normally does this work.

import { neutraliseForgedNotes } from "./derivedNote.js";
import type { ForensicEvent, Severity } from "./stateTypes.js";
import { addressReach } from "./publicAddress.js";
import { objectLoggingWindowEvent, withoutContradictedWindowNote } from "./objectLoggingWindow.js";
import {
  BULK_READ_TRUNCATION_ID,
  COVERAGE_SOURCE,
  earliestEventTime,
  OBJECT_LOGGING_COVERAGE_ID,
} from "./coverageEventTime.js";
import { legacySummaryId, summaryHead, summaryId } from "./cloudBulkReadSummaryId.js";

export { legacySummaryId, summaryHead, summaryId } from "./cloudBulkReadSummaryId.js";
// The client and its Terraform claim (#2607): beside the grouping key, never in it.
import * as client from "./cloudBulkReadClient.js";
export { clientFromDescription } from "./cloudBulkReadClient.js";
const { INTERACTIVE_CLIENT_RE, clientFromDescription } = client;

/** The marker this pass puts on its summary events. Stripped by correlate.ts before dedup keying. */
export const BULK_READ_MARKER = "[cloud bulk read:";

/** How many distinct objects in one window before the pattern is reported. */
export const MIN_OBJECTS = 50;

/** How many distinct containers — buckets, sites, drives — is enough on its own. */
export const MIN_CONTAINERS = 5;

/** The window the reads must fall inside. */
export const DEFAULT_WINDOW_MS = 60 * 60 * 1000;

/** Summary events one merge may produce, so a large export cannot flood the timeline. */
export const MAX_GROUPS = 20;

/** Sample object names carried on a summary, so the finding links to evidence without becoming it. */
export const SAMPLE_SIZE = 10;

/**
 * Read events considered PER GROUP, bounding the work on a very large export.
 *
 * The first version capped the total records SEEN across all groups and called it a per-group cap,
 * so one principal could still hold every record — and the O(n²) scan below turned that into hours.
 * It also dropped every later group silently once the total was reached, in a pass whose whole
 * premise is disclosing what it could not see. The cap is now per group and it is reported.
 */
export const MAX_RECORDS_PER_GROUP = 20_000;

/** A recorded outcome meaning the call did NOT return data (#1106) — AWS spells it "failed", Azure Storage "failure"; an absent/unrecognized outcome is NOT a failure (fail open — most sources carry none). */
const FAILED_OUTCOME_RE = /^(?:failed|failure)$/;

/** Actions that READ object content or enumerate it. */
const READ_ACTION_RE =
  /^(?:getobject(?:acl|tagging|torrent)?|headobject|selectobjectcontent|listobjects(?:v2)?|listbucket|getbucket(?:acl|policy|location)?|copyobject|storage\.objects\.(?:get|list)|filedownloaded|filesyncdownloadedfull|fileaccessed|filepreviewed|download|view|blob\.(?:read|download)|get blob|list blobs)$/i;

/** Actions that ENUMERATE only. Present without object reads, they are the "data events are off" shape. */
const LIST_ONLY_RE = /^(?:listobjects(?:v2)?|listbucket|listbuckets|storage\.objects\.list|list blobs)$/i;

export interface ReadRecord {
  id: string;
  time: number;
  /** The identity that made the call. */
  principal: string;
  /** The credential that signed the call (`authentication.credentialId`, #931 item 5); "" when the row carries none. */
  credentialId: string;
  /** The provider and the owning account / tenant (`cloud.provider`, `cloud.accountId` / `cloud.tenant`); "" when absent. */
  provider: string;
  account: string;
  sourceIp: string;
  userAgent: string;
  /** The row carries the importer's Terraform note (#2607) — read beside userAgent, never keyed on. */
  claimsTerraform?: boolean;
  action: string;
  /** The container — bucket, site, drive. */
  container: string;
  /** The object, when object-level logging recorded one. */
  object: string;
  /** `canonical.event.outcome`, trimmed/lowercased, "" if absent (#1106) — see FAILED_OUTCOME_RE. */
  outcome: string;
}

const lower = (s: string): string => (s ?? "").trim().toLowerCase();

/**
 * Read one timeline event as a cloud object-read record.
 *
 * The canonical envelope is used when the importer stamped one, because those are the source's own
 * fields. Falling back to the description is a last resort and is kept narrow: this codebase has
 * already been bitten by a pass that re-parsed prose and went silent when the prose changed.
 */
export function readCloudRecord(e: ForensicEvent): ReadRecord | null {
  const c = e.canonical;
  const action = c?.event?.action ?? actionFromDescription(e.description ?? "");
  if (!action || !READ_ACTION_RE.test(action.trim())) return null;

  const time = Date.parse(e.timestamp ?? "");
  if (!Number.isFinite(time)) return null;

  const principal = c?.actor?.name ?? principalFromDescription(e.description ?? "");
  const credentialId = (c?.authentication?.credentialId ?? "").trim();
  // A credential-only identity (Account Key / SAS auth carries no human/app actor — #931 item 4)
  // is still a real, distinguishable reader: groupKey() already keys on credentialId alongside
  // principal. Requiring a principal unconditionally made every credential-authenticated read
  // invisible to this pass, including the exact reads a key-listing correlation needs to join
  // against.
  if (!principal && !credentialId) return null;

  const resource = c?.cloud?.resource ?? c?.target?.name ?? resourceFromDescription(e.description ?? "");
  const { container, object } = splitResource(resource);

  return {
    id: e.id,
    time,
    principal: (principal ?? "").trim(),
    credentialId,
    provider: (c?.cloud?.provider ?? "").trim(),
    account: (c?.cloud?.accountId ?? c?.cloud?.tenant ?? "").trim(),
    sourceIp: (c?.network?.source?.address ?? e.srcIp ?? sourceFromDescription(e.description ?? "")).trim(),
    userAgent:
      clientFromDescription(e.description ?? "") || (c?.gcp?.principal?.userAgent ?? "").slice(0, 120),
    claimsTerraform: client.claimsTerraform(e.description),
    action: action.trim(),
    container,
    object,
    outcome: (c?.event?.outcome ?? "").trim().toLowerCase(),
  };
}

/** `bucket/key/parts` → container + object. A bare name is a container with no object recorded. */
export function splitResource(resource: string): { container: string; object: string } {
  const r = (resource ?? "").trim().replace(/^(?:s3|gs|az):\/\//i, "");
  if (!r) return { container: "", object: "" };
  const slash = r.indexOf("/");
  if (slash < 0) return { container: r, object: "" };
  return { container: r.slice(0, slash), object: r.slice(slash + 1) };
}

// The importers write "AWS <EventName> (<source>) by <principal> from <ip>", and the collaboration
// ones interpose a service: "M365 SharePoint: FileDownloaded by …". Reading the first word after
// the provider captured "SharePoint" for every one of those rows, so FileDownloaded,
// FileSyncDownloadedFull and FileAccessed — three of the actions READ_ACTION_RE lists — could
// never be reached. The optional service segment is skipped.
function actionFromDescription(d: string): string {
  const m =
    /^(?:AWS|GCP|Azure|M365|Google Workspace|Okta)\s+(?:([A-Za-z][\w ]*):\s*)?([A-Za-z][\w.]*)(\s+[A-Za-z]\w*)?/.exec(
      d ?? "",
    );
  if (!m) return "";
  // Azure writes a TWO-WORD operation — "Get Blob", "List Blobs" — and taking the first word alone
  // returned "Get", which matches no read action. The longer form is preferred when it is one of
  // the actions this pass knows; otherwise the single word stands.
  const one = m[2];
  const two = m[3] ? `${one}${m[3]}` : "";
  if (two && READ_ACTION_RE.test(two.trim())) return two.trim();
  return one;
}

/** The caller address a non-AWS importer named, read back from its description — GCP, Azure and the M365 UAL put the address in prose and set neither the canonical field nor `srcIp`, so without this every source collapsed to "" and fifty different callers were grouped as one. */
function sourceFromDescription(d: string): string {
  return /\sfrom\s([A-Za-z0-9.:]+)(?=\s|$)/.exec(d ?? "")?.[1] ?? "";
}

/**
 * The object a non-AWS importer named, read back from its description.
 *
 * Only awsImport stamps `canonical.cloud.resource`, so without this the container and the object
 * were EMPTY for GCP, Azure, M365 and Workspace — which means the object count was zero and the
 * pass was blind to every provider but one. The importers do record the resource, in their own
 * wording: GCP and Azure append " on <resource>", M365 appends " → <target>".
 */
function resourceFromDescription(d: string): string {
  const text = d ?? "";
  const arrow = /\s→\s([^[]+?)(?:\s\[|$)/.exec(text)?.[1];
  if (arrow) return arrow.trim();
  const on = /\son\s([^[]+?)(?:\s\[|$)/.exec(text)?.[1];
  return on ? on.trim() : "";
}

function principalFromDescription(d: string): string {
  // Stops before " on " and " → " as well as "from"/"in"/"[". Adding the resource fallback made
  // those two into terminators the parser did not know: without a source address the object path
  // was swallowed into the principal, so every read became a DIFFERENT principal and nothing grouped.
  return /\bby\s+([^\s][^\n]*?)(?:\s+from\s|\s+in\s|\s+on\s|\s+→\s|\s*\[|$)/.exec(d ?? "")?.[1]?.trim() ?? "";
}

export interface BulkGroup {
  principal: string;
  /** The one credential the group's rows carry; "" when they carry none. */
  credentialId: string;
  provider: string;
  account: string;
  sourceIp: string;
  userAgent: string;
  /** Whether the window's user agents claim Terraform (#2607): context only, never a grading input. */
  terraformClaim?: client.TerraformClaim;
  objectCount: number;
  containerCount: number;
  containers: string[];
  sampleObjects: string[];
  eventIds: string[];
  first: string;
  last: string;
  /** true when the group holds only enumeration calls — the shape of object logging being off. */
  listOnly: boolean;
  /** true when the group held more records than the cap and was measured on a prefix of them. */
  truncated: boolean;
  /** Denied/failed calls this identity made — excluded from objectCount/containerCount, disclosed here rather than silently dropped (#1106). */
  failedCount: number;
}

// A group is ONE credential in ONE account of ONE provider: two keys under one role name, address
// and client are two readers (two sessions issued to two people); a role named "Backup" in two
// accounts, or on two providers, is two readers — a match to an assumption must never span them.
function groupKey(r: ReadRecord): string {
  return `${lower(r.provider)}|${lower(r.account)}|${lower(r.principal)}|${lower(r.credentialId)}|${r.sourceIp}|${lower(r.userAgent)}`;
}

export interface GroupOpts {
  windowMs?: number;
  minObjects?: number;
  minContainers?: number;
}

/** The groups one pass found, and how many object-read records that same pass could not examine. */
export interface BulkGrouping {
  groups: BulkGroup[];
  dropped: number;
}

/**
 * Group object reads by who, from where, with what client, inside one window.
 *
 * The issue's five dimensions are principal, source, user agent, time and object breadth. The first
 * three are the key, time is the window, and breadth is what the group is measured on.
 */
export function groupBulkReads(events: readonly ForensicEvent[], opts: GroupOpts = {}): BulkGroup[] {
  return groupBulkReadsWithDropped(events, opts).groups;
}

/**
 * groupBulkReads plus the dropped-record count, returned TOGETHER. The count once sat in a
 * module-private variable that every call overwrote, so a second caller (the flow sensitive-data
 * join) could change what the truncation note reported; the note was right only because the merge
 * chain happened to call the two in one order (#1372). A value travels with the groups it belongs to.
 */
export function groupBulkReadsWithDropped(
  events: readonly ForensicEvent[],
  opts: GroupOpts = {},
): BulkGrouping {
  const windowMs = opts.windowMs ?? DEFAULT_WINDOW_MS;
  const minObjects = opts.minObjects ?? MIN_OBJECTS;
  const minContainers = opts.minContainers ?? MIN_CONTAINERS;

  const byKey = new Map<string, ReadRecord[]>();
  // Denied/failed calls, tallied by the SAME key but never entered into the sliding window — a call that returned no data must not inflate objectCount/containerCount (#1106).
  const failedByKey = new Map<string, number>();
  let bestCounts: { objects: number; containers: number } | null = null;
  // The cap bounds COLLECTION, not just the scan. Materialising every record and sorting every full
  // group before slicing meant a million-read export allocated and sorted a million objects while
  // holding the state lock — the cap saved the scan and nothing else.
  let dropped = 0;
  // Per-key, not just the global `dropped` tally: the per-group `truncated` flag below must name
  // ONLY the principal(s) that actually exceeded the cap, never every group in the export (#1140).
  const droppedKeys = new Set<string>();
  for (const e of events) {
    const r = readCloudRecord(e);
    if (!r) continue;
    const key = groupKey(r);
    if (FAILED_OUTCOME_RE.test(r.outcome)) {
      failedByKey.set(key, (failedByKey.get(key) ?? 0) + 1);
      continue;
    }
    const list = byKey.get(key) ?? [];
    if (list.length >= MAX_RECORDS_PER_GROUP) {
      dropped++;
      droppedKeys.add(key);
      continue;
    }
    list.push(r);
    byKey.set(key, list);
  }

  const out: BulkGroup[] = [];
  for (const [key, records] of byKey.entries()) {
    records.sort((a, b) => a.time - b.time);
    const list = records;

    // ONE forward pass with two pointers, not a fresh scan from every index.
    //
    // The first version restarted a Set from each start index and walked forward — O(n²) with an
    // allocation per start. Measured on one group inside one window: 2,000 records took 1.2 s,
    // 10,000 took 21 s, 20,000 took 111 s. A real CloudTrail export reaches those sizes easily, and
    // this runs inside mergeDelta while it holds the state lock, so the whole server stops with it.
    //
    // Distinct objects in a sliding window need counts, not a set: an object leaving the left edge
    // is only gone when its last occurrence leaves. Hence the two count maps.
    const objectCounts = new Map<string, number>();
    const containerCounts = new Map<string, number>();
    let left = 0;
    let bestLeft = 0;
    let bestRight = -1;
    const add = (m: Map<string, number>, k: string) => m.set(k, (m.get(k) ?? 0) + 1);
    const drop = (m: Map<string, number>, k: string) => {
      const n = (m.get(k) ?? 0) - 1;
      if (n <= 0) m.delete(k);
      else m.set(k, n);
    };

    for (let right = 0; right < list.length; right++) {
      const r = list[right];
      if (r.object) add(objectCounts, `${r.container}/${r.object}`);
      if (r.container) add(containerCounts, r.container);
      while (list[right].time - list[left].time > windowMs) {
        const l = list[left];
        if (l.object) drop(objectCounts, `${l.container}/${l.object}`);
        if (l.container) drop(containerCounts, l.container);
        left++;
      }
      // A window is only a candidate if it QUALIFIES. Ranking by score first and testing the winner
      // afterwards let a window with 49 objects across 4 buckets (score 53, qualifying for neither
      // threshold) beat one with 50 objects in 1 bucket (score 51, qualifying) — and the group was
      // then dropped entirely. A near-miss must never displace a hit.
      const qualifies = objectCounts.size >= minObjects || containerCounts.size >= minContainers;
      const score = objectCounts.size + containerCounts.size;
      if (qualifies && (!bestCounts || score > bestCounts.objects + bestCounts.containers)) {
        // Only the BOUNDS and the counts are recorded here. Materialising the sample arrays on
        // every improvement put an O(n) copy inside the loop and gave back the quadratic cost the
        // sliding window was written to remove. The sample is built once, after the scan.
        bestLeft = left;
        bestRight = right;
        bestCounts = { objects: objectCounts.size, containers: containerCounts.size };
      }
    }
    if (!bestCounts || bestRight < 0) {
      bestCounts = null;
      continue;
    }

    const window = list.slice(bestLeft, bestRight + 1);
    const sampleObjects: string[] = [];
    const containers: string[] = [];
    const seenObj = new Set<string>();
    const seenCon = new Set<string>();
    for (const r of window) {
      if (r.object && sampleObjects.length < SAMPLE_SIZE && !seenObj.has(`${r.container}/${r.object}`)) {
        seenObj.add(`${r.container}/${r.object}`);
        sampleObjects.push(`${r.container}/${r.object}`);
      }
      if (r.container && containers.length < SAMPLE_SIZE && !seenCon.has(r.container)) {
        seenCon.add(r.container);
        containers.push(r.container);
      }
    }

    const head = list[0];
    out.push({
      principal: head.principal,
      credentialId: head.credentialId,
      provider: head.provider,
      account: head.account,
      sourceIp: head.sourceIp,
      userAgent: head.userAgent,
      terraformClaim: client.terraformClaimOf(window),
      objectCount: bestCounts.objects,
      containerCount: bestCounts.containers,
      containers,
      sampleObjects,
      eventIds: window.slice(0, SAMPLE_SIZE * 2).map((r) => r.id),
      first: new Date(list[bestLeft].time).toISOString(),
      last: new Date(list[bestRight].time).toISOString(),
      // listOnly is judged on the WINDOW, not the whole group: a group whose densest window is
      // enumeration-only but which holds one object read elsewhere is not enumeration-only.
      listOnly: bestCounts.objects === 0 && window.every((r) => LIST_ONLY_RE.test(r.action)),
      truncated: droppedKeys.has(key),
      failedCount: failedByKey.get(key) ?? 0,
    });
    bestCounts = null;
  }

  // Biggest first, then bounded: an export covering a whole estate can hold many groups, and the
  // analyst needs the largest, not the first twenty alphabetically.
  out.sort((a, b) => b.objectCount + b.containerCount - (a.objectCount + a.containerCount));
  return { groups: out.slice(0, MAX_GROUPS), dropped };
}

// ─────────────────────────── role assumption ───────────────────────────

export interface RoleAssumption {
  /** The role that was assumed, as it appears in the reader's principal. */
  role: string;
  /** Who assumed it. */
  by: string;
  time: number;
  /** The key the issuance minted (`target.id` on an issuance row, #931 item 5); "" when the row carries none. */
  issuedKey: string;
  /** The account the issuance row names; "" when it names none. */
  account: string;
}

const ASSUME_RE = /^(?:sts\.)?assumerole(?:withsaml|withwebidentity)?$/i;

/** The role NAME out of a role ARN, or the value as written when it is already a bare name. */
export function roleSegment(value: string): string {
  const v = (value ?? "").trim();
  if (!v) return "";
  const arn = /:role\/(?:.*\/)?([^/\s"']+)$/.exec(v);
  if (arn) return arn[1];
  return v.includes("/") ? (v.split("/").pop() ?? "") : v;
}

/** Read AssumeRole calls out of the timeline, so a bulk read can be tied back to who took the role. */
export function roleAssumptions(events: readonly ForensicEvent[]): RoleAssumption[] {
  const out: RoleAssumption[] = [];
  for (const e of events) {
    const action = e.canonical?.event?.action ?? actionFromDescription(e.description ?? "");
    if (!ASSUME_RE.test((action ?? "").trim())) continue;
    const time = Date.parse(e.timestamp ?? "");
    if (!Number.isFinite(time)) continue;
    const raw = e.canonical?.cloud?.resource ?? e.canonical?.target?.name ?? "";
    const by = e.canonical?.actor?.name ?? principalFromDescription(e.description ?? "");
    const role = roleSegment(raw);
    if (!role || !by) continue;
    const issuedKey =
      e.canonical?.target?.name === "temporary credential" ? (e.canonical.target.id ?? "").trim() : "";
    out.push({ role, by: by.trim(), time, issuedKey, account: (e.canonical?.cloud?.accountId ?? "").trim() });
  }
  return out;
}

/** The role an assumed-role principal is using, from its ARN. */
export function assumedRoleOf(principal: string): string {
  return /assumed-role\/([^/\s"']+)\//.exec(principal ?? "")?.[1] ?? "";
}

/** The assumption that produced this reader's session, when the timeline holds one. */
export interface AssumptionMatch {
  assumption: RoleAssumption;
  /** `key`: the issuance minted the very credential the group's rows carry; `role-time`: the old match, said. */
  by: "key" | "role-time";
}

/**
 * The assumption that produced this reader's session, when the timeline holds one. The group's
 * credential id decides it when the rows carry one (#979): the issuance that minted THAT key,
 * whatever the time. Only rows that carry no key fall back to the role-name-and-time match, and
 * the caller says so.
 */
export function assumptionFor(
  group: BulkGroup,
  assumptions: readonly RoleAssumption[],
  windowMs = DEFAULT_WINDOW_MS,
): AssumptionMatch | null {
  const start = Date.parse(group.first);
  if (!Number.isFinite(start)) return null;
  if (group.credentialId) {
    // The tuple (account, key) when both sides name the account; the key alone when either does
    // not. An issuance AFTER the reads began minted nothing they used: not a match.
    const key = lower(group.credentialId);
    const minted = assumptions.filter(
      (a) =>
        a.issuedKey &&
        lower(a.issuedKey) === key &&
        a.time <= start &&
        (!a.account || !group.account || lower(a.account) === lower(group.account)),
    );
    if (minted.length) return { assumption: minted.reduce((m, a) => (a.time > m.time ? a : m)), by: "key" };
    // The rows name a key and no issuance minted it: a role-name match would attribute another
    // person's session to this key.
    return null;
  }
  // The reader's identity is `arn:aws:sts::…:assumed-role/<role>/<session>`. The ROLE SEGMENT is
  // compared, not a substring of the whole string.
  //
  // A substring match was wrong in both directions and steerable from imported data: role `admin`
  // matched principal `…/superadmin-role/sess`, and role `a` matched almost anything. The pass then
  // raised the group to High and asserted in the report that one named person had opened another
  // person's session — a false causal attribution, from an attacker-nameable role.
  const readerRole = lower(assumedRoleOf(group.principal));
  if (!readerRole) return null;
  let best: RoleAssumption | null = null;
  for (const a of assumptions) {
    if (a.time > start || start - a.time > windowMs) continue;
    if (lower(a.role) !== readerRole) continue;
    if (!best || a.time > best.time) best = a;
  }
  return best ? { assumption: best, by: "role-time" } : null;
}

// ─────────────────────────── grading ───────────────────────────

export interface BulkContext {
  /** Principals this environment expects to read in bulk — backup, replication, indexing. */
  expectedPrincipals?: readonly string[];
  /** Principals the case itself shows reading on a schedule. Computed, not configured. */
  recurringPrincipals?: readonly string[];
  /** Timeline-derived role assumptions, so a session can be tied to who opened it. */
  assumptions?: readonly RoleAssumption[];
}

export interface BulkVerdict {
  severity: Severity;
  reason: string;
}

/**
 * Grade one group.
 *
 * Breadth is the question. Something else about the reader is what answers it.
 */
export function gradeGroup(group: BulkGroup, ctx: BulkContext = {}): BulkVerdict | null {
  const expected = (ctx.expectedPrincipals ?? []).map(lower);
  if (expected.some((p) => lower(group.principal) === p)) return null;

  const minutes = Math.max(1, Math.round((Date.parse(group.last) - Date.parse(group.first)) / 60000));
  const what = group.objectCount
    ? `${group.objectCount} distinct object(s) across ${group.containerCount} container(s)`
    : `${group.containerCount} container(s)`;

  const corroboration: string[] = [];
  const match = assumptionFor(group, ctx.assumptions ?? []);
  if (match) {
    const { assumption } = match;
    const minutes = Math.max(1, Math.round((Date.parse(group.first) - assumption.time) / 60000));
    corroboration.push(
      match.by === "key"
        ? `the session's credential was issued to ${assumption.by} assuming this role ${minutes} minute(s) beforehand (matched by the key id)`
        : `the session was opened by ${assumption.by} assuming this role ${minutes} minute(s) beforehand (matched by role name and time; the key id is not on these rows)`,
    );
  }
  const reach = addressReach(group.sourceIp);
  if (reach === "public")
    // NOT "outside the cloud" — that claim is false for a cloud VM's own public address, a NAT
    // gateway and a hosted runner, all of which are public. What is true is that it is routable,
    // and that the analyst has to place it.
    corroboration.push(
      `the reads came from ${group.sourceIp}, a public address — place it before relying on this, because a cloud VM, a NAT gateway and a hosted runner all present one`,
    );
  if (INTERACTIVE_CLIENT_RE.test(group.userAgent)) {
    corroboration.push(
      `the client was ${group.userAgent.slice(0, 80)}, a tool a person drives rather than a scheduled service`,
    );
  }

  // THE SCHEDULE BASELINE ONLY APPLIES WHEN NOTHING ELSE IS WRONG.
  //
  // It used to return null outright, before any corroboration was considered — so a principal that
  // had read one routine object on three days was silenced completely, including the day it read
  // five thousand objects from a new public address with rclone. A schedule explains VOLUME. It
  // does not explain a new source, a new client, or a role someone else just assumed.
  const scheduled = (ctx.recurringPrincipals ?? []).some((p) => lower(p) === lower(group.principal));
  if (scheduled && corroboration.length === 0) return null;

  const severity: Severity = corroboration.length ? "High" : "Medium";
  const head =
    `${group.principal} read ${what} in ${minutes} minute(s)` +
    (group.sourceIp ? ` from ${group.sourceIp}` : "") +
    (group.userAgent ? ` using ${group.userAgent.slice(0, 80)}` : "") +
    `.${client.terraformClaimSentence(group.terraformClaim)}`;

  const why = corroboration.length
    ? ` What makes this more than volume: ${corroboration.join("; ")}.` +
      (scheduled
        ? " This principal also reads on a schedule, which explains the volume but explains none of the above."
        : "")
    : " Volume alone is the only signal here. Backup, replication, indexing and analytics jobs all read at this scale on a schedule — confirm against the expected workload for this principal before treating it as collection.";

  const limits =
    " Object-level logging records WHICH objects were read, never HOW MANY BYTES — the volume of data taken cannot be established from these logs." +
    // An address the code could not read must never be reported as "the source was internal". The
    // first version's two-state test did exactly that for every IPv6 and IPv4-mapped address, and
    // then printed "Volume alone is the only signal here" — an absence stated as a result.
    (reach === "unreadable" && group.sourceIp
      ? ` The source address recorded for these reads (${group.sourceIp}) could not be read, so where they came from is unknown here rather than answered.`
      : "") +
    (group.truncated
      ? ` This principal produced more read records than one pass measures (${MAX_RECORDS_PER_GROUP}); the counts above are from the earliest of them and the real total is higher.`
      : "") +
    (group.userAgent
      ? ""
      : " The client that made these calls was not retained by the import, so calls from different tools under one identity are grouped together here.") +
    (group.listOnly
      ? " This group holds enumeration calls only and no object reads, which is what an account with S3 data events disabled looks like: the listing is logged and the downloads are not. Absence of reads here is not evidence that none happened."
      : "") +
    (group.failedCount
      ? ` This identity also made ${group.failedCount} denied/failed call(s) (not limited to this window), excluded from the counts above because they returned no data.`
      : "");

  const sample = group.sampleObjects.length
    ? ` Sample of what was read: ${group.sampleObjects.slice(0, SAMPLE_SIZE).join(", ")}.`
    : group.containers.length
      ? ` Containers: ${group.containers.join(", ")}.`
      : "";

  const evidence = group.eventIds.length ? ` Contributing events: ${group.eventIds.join(", ")}.` : "";
  const claim = client.terraformClaimTail(group.terraformClaim); // LAST: the prompt keeps a note's tail
  return { severity, reason: `${head}${why}${limits}${sample}${evidence}${claim}` };
}

// ─────────────────────────── the timeline pass ───────────────────────────

/**
 * Principals that read in bulk on several different days.
 *
 * This is the "environment context" the issue asks for, computed from the case rather than from a
 * setting nobody fills in. A backup job, a replication task and a search indexer read at scale
 * every night; an operator collecting data does it once. Three or more distinct days is a schedule.
 */
export function recurringPrincipals(events: readonly ForensicEvent[], minDays = 3): string[] {
  const days = new Map<string, Set<string>>();
  for (const e of events) {
    const r = readCloudRecord(e);
    if (!r) continue;
    const key = lower(r.principal);
    const day = new Date(r.time).toISOString().slice(0, 10);
    const set = days.get(key) ?? new Set<string>();
    set.add(day);
    days.set(key, set);
  }
  return [...days.entries()].filter(([, d]) => d.size >= minDays).map(([p]) => p);
}

/**
 * Add one bounded summary per bulk-read group.
 *
 * The individual object reads are NOT touched and NOT promoted. They stay Info, in the
 * super-timeline, where forty thousand of them belong.
 */
export function summarizeBulkReads(
  input: readonly ForensicEvent[],
  ctx: BulkContext = {},
  opts: GroupOpts = {},
): ForensicEvent[] {
  const events = withoutContradictedWindowNote(input); // earlier object records arrived (#2564)
  const { groups, dropped } = groupBulkReadsWithDropped(events, opts);
  const coverage = objectLoggingEvent(events);
  const truncated = truncationEvent(events, dropped);
  if (groups.length === 0 && !coverage && !truncated) return events as ForensicEvent[];

  const assumptions = ctx.assumptions ?? roleAssumptions(events);
  const recurring = ctx.recurringPrincipals ?? recurringPrincipals(events);
  const summaries: ForensicEvent[] = [];
  const replaced = new Set<string>();

  for (const group of groups) {
    const verdict = gradeGroup(group, { ...ctx, assumptions, recurringPrincipals: recurring });
    if (!verdict) continue;
    const id = summaryId(group);
    replaced.add(id);
    replaced.add(legacySummaryId(group));
    // A GCP group stored before its client was part of it (canonical.gcp) was named without one.
    if (group.provider === "gcp") replaced.add(summaryId({ ...group, userAgent: "" }));
    summaries.push({
      id,
      timestamp: group.first,
      // THE IDENTITY IS OUTSIDE THE MARKER, deliberately. correlate.ts keys exact-duplicate
      // detection on timestamp + cleanDescription + host, and cleanDescription strips the whole
      // `[cloud bulk read: …]` note — so when the identity lived only inside the note, every
      // summary cleaned to the same four words and two sessions that started in the same second
      // deduplicated into one. A data-theft finding disappeared from the record with no trace.
      description: `${summaryHead(group)} ${BULK_READ_MARKER} ${neutraliseForgedNotes(verdict.reason)}]`,
      severity: verdict.severity,
      mitreTechniques: ["T1530", "T1213"],
      relatedFindingIds: [],
      sourceScreenshots: [],
      sources: ["Cloud bulk read"],
      count: group.objectCount || group.containerCount,
      ...(group.sourceIp ? { srcIp: group.sourceIp } : {}),
    });
  }
  if (coverage) {
    replaced.add(coverage.id);
    summaries.push(coverage);
  }
  if (truncated) {
    replaced.add(truncated.id);
    summaries.push(truncated);
  }
  if (summaries.length === 0) return events as ForensicEvent[];

  // A previous merge's summary for the same group is replaced, not duplicated: the group grows as
  // more of the export is imported, and two summaries of one session would read as two sessions.
  return [...events.filter((e) => !replaced.has(e.id)), ...summaries];
}

/** The id of the object-logging coverage event, so a re-merge replaces it. */
export const LOGGING_COVERAGE_ID = OBJECT_LOGGING_COVERAGE_ID;

/**
 * One event stating that object-level logging was off, when that is what the evidence shows.
 *
 * objectLoggingNote was an exported string builder no analyst ever saw. "No bulk read found" is the
 * wrong answer when nothing could have been found, and the only way to say so is to put it on the
 * timeline.
 */
/** The id of the truncation-coverage event. */
export const TRUNCATION_COVERAGE_ID = BULK_READ_TRUNCATION_ID;

/**
 * One event saying the pass did not read everything, when it did not.
 *
 * Truncation used to be disclosed only on a group that actually formed — so an export whose first
 * twenty thousand records were one object read repeatedly, followed by the sixty unique reads that
 * mattered, produced NO group and NO warning. The analyst was told nothing at all.
 */
export function truncationEvent(events: readonly ForensicEvent[], dropped: number): ForensicEvent | null {
  if (dropped <= 0) return null;
  return {
    id: TRUNCATION_COVERAGE_ID,
    timestamp: earliestEventTime(events, (e) => e.id !== TRUNCATION_COVERAGE_ID && !!readCloudRecord(e)),
    description: `Cloud object reads were not all examined ${BULK_READ_MARKER} ${dropped} object-read record(s) past the per-principal cap of ${MAX_RECORDS_PER_GROUP} were not examined, so any bulk read among them is NOT reflected above. Narrow the import — by principal, by bucket, or by time — and re-import to cover the rest.]`,
    severity: "Medium",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    sources: [COVERAGE_SOURCE],
  };
}

export function objectLoggingEvent(events: readonly ForensicEvent[]): ForensicEvent | null {
  const window = objectLoggingWindowEvent(events, BULK_READ_MARKER); // logging began part-way (#2542)
  if (window) return window;
  let reads = 0;
  let lists = 0;
  for (const e of events) {
    if (e.id === LOGGING_COVERAGE_ID) continue;
    const r = readCloudRecord(e);
    if (!r) continue;
    if (r.object) reads++;
    else if (LIST_ONLY_RE.test(r.action)) lists++;
  }
  if (reads > 0 || lists === 0) return null;
  return {
    id: LOGGING_COVERAGE_ID,
    timestamp: earliestEventTime(events, (e) => e.id !== LOGGING_COVERAGE_ID && !!readCloudRecord(e)),
    description: `Cloud object logging is off ${BULK_READ_MARKER} ${objectLoggingNote(events)}]`,
    severity: "Medium",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    sources: [COVERAGE_SOURCE],
  };
}

/**
 * What the case's cloud logging could and could not show, for the analyst.
 *
 * S3 data events are off by default. Saying "no bulk read found" without saying that would present
 * a configuration gap as a negative result.
 */
export function objectLoggingNote(events: readonly ForensicEvent[]): string {
  let reads = 0;
  let lists = 0;
  for (const e of events) {
    const r = readCloudRecord(e);
    if (!r) continue;
    if (r.object) reads++;
    else if (LIST_ONLY_RE.test(r.action)) lists++;
  }
  if (reads > 0)
    return `Object-level logging is on: ${reads} object read(s) are recorded. Byte counts are not recorded by any provider's audit log, so the volume of data read cannot be established from them.`;
  if (lists > 0) {
    return `This case holds ${lists} object ENUMERATION call(s) and no object reads. That is what an account with S3 data events (or the equivalent) disabled looks like — listings are logged, downloads are not. No conclusion about what was downloaded can be drawn from these logs.`;
  }
  return "This case holds no cloud object-storage activity, so nothing here can show whether objects were read.";
}
