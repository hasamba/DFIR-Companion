// What the imported Entra ID Protection rows (entraRiskRows.ts) say about each account (#4012), and
// the three uses synthesis makes of it: the at-risk list shown to the model, the risk line beside a
// finding or key-question answer that names the account, and a Medium lead for an account at risk
// inside the case window that no finding names. All pure; read from the forensic timeline only.

import { createHash } from "node:crypto";
import { OBSERVED_WORDING } from "./cloudSnapshotModel.js";
import { ENTRA_RISK_DETECTION_SUBJECT, ENTRA_RISK_USER_SUBJECT } from "./entraRiskRows.js";
import { applyFalsePositive, falsePositiveEventIds, type FalsePositiveMarker } from "./falsePositive.js";
import { ENTRA_RISK_FINDING_ID_PREFIX } from "./responseSchema.js";
import type { Finding, ForensicEvent, InvestigationState } from "./stateTypes.js";

/** The analyst's scope window (scope.ts), by shape: the importer layer cannot import it. */
export interface CaseScope {
  start?: string | null;
  end?: string | null;
}

export interface EntraRiskRow {
  eventId: string;
  account: string;
  source: "user" | "detection";
  level: string;
  state: string;
  /** Entra's time for the row (ISO), "" when the export gave none. */
  time: string;
}

export interface EntraAccountRisk {
  account: string;
  level: string;
  state: string;
  time: string;
  atRisk: boolean;
  rows: EntraRiskRow[];
}

const ROW_HEAD = new RegExp(
  `^Entra snapshot: (${ENTRA_RISK_USER_SUBJECT}|${ENTRA_RISK_DETECTION_SUBJECT}) (\\S+@\\S+) — `,
);
const ROW_RISK =
  /^Entra risk: (low|medium|high|none|hidden|unknown), (at risk|confirmed compromised|dismissed|remediated|confirmed safe|no risk|unknown)(?: \([^()]*\))?, (?:last updated|activity) ([0-9T:.Z-]+|not recorded);/;

export function entraRiskRow(e: Pick<ForensicEvent, "id" | "description">): EntraRiskRow | null {
  const head = ROW_HEAD.exec(e.description);
  if (!head) return null;
  // The LAST occurrence: a changed row carries a diff before the current state.
  const at = e.description.lastIndexOf("Entra risk: ");
  const risk = at < 0 ? null : ROW_RISK.exec(e.description.slice(at));
  if (!risk) return null;
  return {
    eventId: e.id,
    account: head[2],
    source: head[1] === ENTRA_RISK_USER_SUBJECT ? "user" : "detection",
    level: risk[1],
    state: risk[2],
    time: risk[3] === "not recorded" ? "" : risk[3],
  };
}

const AT_RISK = new Set(["at risk", "confirmed compromised"]);
const LEVEL_RANK: Readonly<Record<string, number>> = { high: 3, medium: 2, low: 1 };

const newest = (rows: readonly EntraRiskRow[]): EntraRiskRow =>
  rows.reduce((m, r) => (r.time >= m.time ? r : m));

function accountRisk(account: string, rows: EntraRiskRow[]): EntraAccountRisk {
  // The account's own RiskyUsers row is Entra's current verdict; detections only fill in without it.
  const users = rows.filter((r) => r.source === "user");
  const open = rows.filter((r) => AT_RISK.has(r.state));
  const current = users.length
    ? newest(users)
    : open.length
      ? open.reduce((m, r) => ((LEVEL_RANK[r.level] ?? 0) >= (LEVEL_RANK[m.level] ?? 0) ? r : m))
      : newest(rows);
  const { level, state, time } = current;
  return { account, level, state, time, atRisk: AT_RISK.has(state), rows };
}

/** One entry per account, at-risk first, then by level. False-positive rows are left out. */
export function entraAccountRisks(
  events: readonly ForensicEvent[],
  markers: FalsePositiveMarker[] = [],
): EntraAccountRisk[] {
  const benign = falsePositiveEventIds(markers);
  const byAccount = new Map<string, EntraRiskRow[]>();
  for (const e of events) {
    if (benign.has(e.id.trim().toLowerCase())) continue;
    const row = entraRiskRow(e);
    if (!row) continue;
    const rows = byAccount.get(row.account);
    if (rows) rows.push(row);
    else byAccount.set(row.account, [row]);
  }
  return [...byAccount]
    .map(([account, rows]) => accountRisk(account, rows))
    .sort(
      (a, b) =>
        Number(b.atRisk) - Number(a.atRisk) ||
        (LEVEL_RANK[b.level] ?? 0) - (LEVEL_RANK[a.level] ?? 0) ||
        a.account.localeCompare(b.account),
    );
}

// Too ordinary as a word to mean the account: these need the full address.
const COMMON_LOCAL = new Set([
  "admin",
  "administrator",
  "user",
  "users",
  "test",
  "info",
  "root",
  "support",
  "service",
  "helpdesk",
  "security",
]);

const escapeRe = (s: string): string => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** True when `text` names the account: its address, or its local part standing alone. */
export function namesAccount(text: string, account: string): boolean {
  const [local, domain] = account.split("@");
  const lower = text.toLowerCase();
  if (new RegExp(`(?<![\\w.+-])${escapeRe(account)}(?![\\w-]|\\.\\w)`).test(lower)) return true;
  if (local.length < 3 || COMMON_LOCAL.has(local)) return false;
  // Not followed by another domain's "@": that is a different account.
  const alone = `(?<![\\w.+-])${escapeRe(local)}(?![\\w-]|\\.\\w|@(?!${escapeRe(domain)}))`;
  return new RegExp(alone).test(lower);
}

const shortTime = (iso: string): string => (iso ? `${iso.slice(0, 16).replace("T", " ")} UTC` : "");

export function entraRiskLine(a: EntraAccountRisk): string {
  const when = a.time ? ` (last updated ${shortTime(a.time)})` : "";
  return `Entra risk: ${a.level}, ${a.state} — ${a.account}${when}`;
}

// ───────────────────────────── the block the model reads ─────────────────────────────

export const ENTRA_RISK_LIST_MAX = 15;

/** The at-risk accounts for the synthesis prompt; "" when the case holds no Entra risk rows. */
export function buildEntraRiskBlock(
  events: readonly ForensicEvent[],
  markers: FalsePositiveMarker[] = [],
): string {
  const all = entraAccountRisks(events, markers);
  const open = all.filter((a) => a.atRisk);
  const closed = all.filter((a) => !a.atRisk);
  if (!all.length) return "";
  const list = (items: EntraAccountRisk[]): string => {
    const lines = items.slice(0, ENTRA_RISK_LIST_MAX).map((a) => `- ${entraRiskLine(a)}`);
    const more = items.length - lines.length;
    return [...lines, ...(more > 0 ? [`(${more} more not listed)`] : [])].join("\n");
  };
  return (
    (open.length
      ? `ENTRA ID PROTECTION — ACCOUNTS MICROSOFT RATES AT RISK. A rating, not proof. For each one, ` +
        `either confirm it from the timeline in a finding or say in the compromised-users answer why ` +
        `the evidence does not support it:\n${list(open)}\n`
      : "") +
    (closed.length
      ? `ENTRA ID PROTECTION — risk already closed (dismissed, remediated or cleared); do not report ` +
        `these as open risk:\n${list(closed)}\n`
      : "") +
    "\n"
  );
}

// ───────────────────────────── the lead ─────────────────────────────

const WINDOW_MARGIN_MS = 24 * 60 * 60 * 1000;
const WINDOW_SEVERITIES = new Set(["Critical", "High", "Medium"]);

/**
 * The case window: the analyst's scope when set, else the span of the Medium-and-above activity
 * (snapshot rows left out: their time is not activity) with a day either side. Null when neither.
 */
export function caseWindow(
  events: readonly ForensicEvent[],
  scope: CaseScope,
): { from: number; to: number } | null {
  if (scope.start || scope.end) {
    return {
      from: scope.start ? Date.parse(scope.start) : -Infinity,
      to: scope.end ? Date.parse(scope.end) : Infinity,
    };
  }
  let from = Infinity;
  let to = -Infinity;
  for (const e of events) {
    if (!WINDOW_SEVERITIES.has(e.severity) || e.description.includes(OBSERVED_WORDING)) continue;
    const t = Date.parse(e.timestamp);
    if (!Number.isFinite(t)) continue;
    from = Math.min(from, t);
    to = Math.max(to, t);
  }
  return from <= to ? { from: from - WINDOW_MARGIN_MS, to: to + WINDOW_MARGIN_MS } : null;
}

export const entraRiskFindingId = (account: string): string =>
  `${ENTRA_RISK_FINDING_ID_PREFIX}${createHash("sha256").update(account).digest("hex").slice(0, 12)}`;

const findingText = (f: Finding): string => `${f.title}\n${f.description}`;

function leadFinding(a: EntraAccountRisk, seen: EntraRiskRow, timestamp: string): Finding {
  const title = `Entra rates ${a.account} at risk (${a.level}, ${shortTime(seen.time)}); no finding covers it`;
  return {
    id: entraRiskFindingId(a.account),
    severity: "Medium",
    confidence: 40,
    confidenceReason:
      "Microsoft's risk rating from an Entra ID Protection export; nothing in this case confirms or clears it.",
    title,
    description:
      `Entra ID Protection marks ${a.account} as ${a.state} (${a.level}) inside the case window, and no ` +
      `finding names this account. Check its sign-ins, MFA changes and mailbox activity around ` +
      `${shortTime(seen.time)}, then confirm the account as compromised or record why it is not.`,
    relatedIocs: [],
    mitreTechniques: [],
    sourceScreenshots: [],
    firstSeen: seen.time || timestamp,
    lastUpdated: timestamp,
    status: "open",
  };
}

export interface EntraRiskLeadInput {
  scope: CaseScope;
  markers: FalsePositiveMarker[];
  /** Findings before this run: an analyst's dismissal of a lead survives its re-minting. */
  prior: readonly Finding[];
  timestamp: string;
}

/**
 * Add one Medium lead per at-risk account that no finding names. A lead already among the findings
 * (the model may echo it) is dropped first, so it never outlives its reason. Pure + idempotent.
 */
export function backfillEntraRiskLeads(
  before: InvestigationState,
  input: EntraRiskLeadInput,
): InvestigationState {
  const others = before.findings.filter((f) => !f.id.startsWith(ENTRA_RISK_FINDING_ID_PREFIX));
  const state = others.length === before.findings.length ? before : { ...before, findings: others };
  const accounts = entraAccountRisks(state.forensicTimeline, input.markers).filter((a) => a.atRisk);
  if (!accounts.length) return state;
  const window = caseWindow(state.forensicTimeline, input.scope);
  if (!window) return state;
  const inWindow = (r: EntraRiskRow): boolean => {
    const t = Date.parse(r.time);
    return t >= window.from && t <= window.to;
  };
  const texts = state.findings.map(findingText);
  const priorById = new Map(input.prior.map((f) => [f.id, f] as const));
  const links = new Map<string, string>();
  const leads: Finding[] = [];
  for (const a of accounts) {
    if (texts.some((t) => namesAccount(t, a.account))) continue;
    const open = a.rows.filter((r) => AT_RISK.has(r.state) && inWindow(r));
    if (!open.length) continue;
    const seen = open.find((r) => r.source === "user") ?? newest(open);
    const lead = leadFinding(a, seen, input.timestamp);
    const status = priorById.get(lead.id)?.status;
    leads.push(status ? { ...lead, status } : lead);
    for (const r of open) links.set(r.eventId, lead.id);
  }
  const kept = applyFalsePositive({ ...state, findings: leads }, input.markers).findings;
  if (!kept.length) return state;
  const ids = new Set(kept.map((f) => f.id));
  return {
    ...state,
    findings: [...state.findings, ...kept],
    forensicTimeline: state.forensicTimeline.map((e) => {
      const id = links.get(e.id);
      return id && ids.has(id) && !e.relatedFindingIds.includes(id)
        ? { ...e, relatedFindingIds: [...e.relatedFindingIds, id] }
        : e;
    }),
  };
}

// ───────────────────────────── the line beside findings and answers ─────────────────────────────

const RISK_LINES_MAX = 6;

function riskLines(text: string, accounts: readonly EntraAccountRisk[]): string[] {
  return accounts
    .filter((a) => namesAccount(text, a.account))
    .slice(0, RISK_LINES_MAX)
    .map(entraRiskLine);
}

function withRisk<T extends { identityRisk?: string[] }>(item: T, lines: string[]): T {
  if (lines.length) return { ...item, identityRisk: lines };
  if (!item.identityRisk) return item;
  const { identityRisk: _stale, ...rest } = item;
  return rest as T;
}

/** Set (or clear) each finding's and key question's `identityRisk` lines from the timeline. */
export function stampEntraRisk(
  state: InvestigationState,
  markers: FalsePositiveMarker[] = [],
): InvestigationState {
  const accounts = entraAccountRisks(state.forensicTimeline, markers);
  return {
    ...state,
    findings: state.findings.map((f) => withRisk(f, riskLines(findingText(f), accounts))),
    keyQuestions: state.keyQuestions.map((q) =>
      withRisk(q, riskLines(`${q.answer}\n${q.pointer}`, accounts)),
    ),
  };
}
