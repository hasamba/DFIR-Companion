// Entra ID Protection exports from Microsoft-Extractor-Suite (#4012): RiskyUsers.csv (the current
// risk of each account) and RiskyEvents.csv (the detections behind it). Rows become snapshot
// observations (cloudSnapshotParse.ts), but unlike the other snapshots each one carries Entra's own
// time, so the event is timed there and not at collection.
//
// The summary each row writes is read back by entraRisk.ts, so the two share the wording below.

import { identityKey, type MappedSnapshot, type SnapRow } from "./cloudSnapshotModel.js";

export const ENTRA_RISK_USER_SUBJECT = "risky user";
export const ENTRA_RISK_DETECTION_SUBJECT = "risk detection for";

export const ENTRA_RISK_STATE_WORDS: Readonly<Record<string, string>> = {
  atrisk: "at risk",
  confirmedcompromised: "confirmed compromised",
  dismissed: "dismissed",
  remediated: "remediated",
  confirmedsafe: "confirmed safe",
  none: "no risk",
};

const LEVELS = new Set(["low", "medium", "high", "none", "hidden"]);
const VALUE_MAX = 80;

/** One line, no separator the read-back splits on. */
const clean = (v: string | undefined): string =>
  (v ?? "")
    .replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2066-\u2069;()]+/g, " ")
    .replace(/Entra risk:/gi, "Entra risk")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, VALUE_MAX);

/** A UPN with no space or separator in it; "" otherwise. */
function upnOf(row: SnapRow): string {
  const upn = (row.userprincipalname ?? "").trim().toLowerCase();
  return /^[^\s;,"'<>()]{1,64}@[^\s;,"'<>()@]{1,190}$/.test(upn) ? upn : "";
}

const SLASH_DATE = /^(\d{1,2})\/(\d{1,2})\/(\d{4})[ ,]+(\d{1,2}):(\d{2})(?::(\d{2}))?\s*([ap])?\.?m?\.?$/i;

/**
 * True when the file's slash dates are month-first: some date can only be read that way and none can
 * only be read day-first. MES writes day-first, which is the default.
 */
export function monthFirstDates(values: readonly string[]): boolean {
  let monthOnly = false;
  for (const v of values) {
    const m = SLASH_DATE.exec(v.trim());
    if (!m) continue;
    if (Number(m[1]) > 12) return false;
    if (Number(m[2]) > 12) monthOnly = true;
  }
  return monthOnly;
}

/** An export date as ISO UTC: day/month/year 12- or 24-hour, or ISO. "" when it is neither. */
export function riskDate(value: string | undefined, monthFirst = false): string {
  const raw = (value ?? "").trim();
  const m = SLASH_DATE.exec(raw);
  if (!m) {
    if (!/^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}/.test(raw)) return "";
    const zoned = /(?:z|[+-]\d{2}:?\d{2})$/i.test(raw) ? raw : `${raw}Z`;
    const ms = Date.parse(zoned.replace(" ", "T"));
    return Number.isFinite(ms) ? new Date(ms).toISOString().replace(".000Z", "Z") : "";
  }
  const [, a, b, year, h, min, sec = "0", half] = m;
  const day = Number(monthFirst ? b : a);
  const month = Number(monthFirst ? a : b);
  let hour = Number(h);
  if (half) {
    if (hour < 1 || hour > 12) return "";
    hour = (hour % 12) + (half.toLowerCase() === "p" ? 12 : 0);
  }
  const d = new Date(Date.UTC(Number(year), month - 1, day, hour, Number(min), Number(sec)));
  const rolled = d.getUTCDate() !== day || d.getUTCMonth() !== month - 1 || d.getUTCHours() !== hour;
  return rolled ? "" : d.toISOString().replace(".000Z", "Z");
}

interface Risk {
  level: string;
  state: string;
  detail: string;
}

function riskOf(row: SnapRow): Risk {
  const level = (row.risklevel ?? "").trim().toLowerCase();
  const state = (row.riskstate ?? "").trim().toLowerCase();
  const detail = clean(row.riskdetail);
  return {
    level: LEVELS.has(level) ? level : "unknown",
    state: ENTRA_RISK_STATE_WORDS[state] ?? "unknown",
    detail: detail.toLowerCase() === "none" ? "" : detail,
  };
}

const riskWords = (r: Risk): string =>
  `Entra risk: ${r.level}, ${r.state}${r.detail ? ` (${r.detail})` : ""}`;

/** Above Info so the row reaches the forensic timeline; a dismissed risk is still worth showing. */
function severityOf(r: Risk): MappedSnapshot["severity"] {
  if (r.state === "confirmed compromised") return "Medium";
  return r.state === "no risk" && r.level === "none" ? "Info" : "Low";
}

export function mapRiskyUser(row: SnapRow, monthFirst: boolean): MappedSnapshot | null {
  const upn = upnOf(row);
  if (!upn) return null;
  const risk = riskOf(row);
  const updated = riskDate(row.risklastupdateddatetime, monthFirst);
  return {
    identityKey: identityKey("entra", "", "riskyUser", upn),
    state: { riskLevel: risk.level, riskState: risk.state, riskDetail: risk.detail, lastUpdated: updated },
    subject: `${ENTRA_RISK_USER_SUBJECT} ${upn}`,
    summary: `${riskWords(risk)}, last updated ${updated || "not recorded"}`,
    severity: severityOf(risk),
    mitre: [],
    details: [],
    ...(updated ? { eventTime: updated } : {}),
  };
}

export function mapRiskDetection(row: SnapRow, monthFirst: boolean): MappedSnapshot | null {
  const upn = upnOf(row);
  const id = (row.id ?? "").trim();
  if (!upn || !id) return null;
  const risk = riskOf(row);
  const when = riskDate(row.activitydatetime, monthFirst) || riskDate(row.detecteddatetime, monthFirst);
  const kind = clean(row.riskeventtype) || "unnamed detection";
  const ip = clean(row.ipaddress);
  const place = [clean(row.city), clean(row.countryorregion)].filter(Boolean).join(", ");
  const from = `${ip ? ` from ${ip}` : ""}${place ? `, ${place}` : ""}`;
  return {
    identityKey: identityKey("entra", "", "riskDetection", id),
    state: { riskLevel: risk.level, riskState: risk.state, riskDetail: risk.detail },
    subject: `${ENTRA_RISK_DETECTION_SUBJECT} ${upn}`,
    summary: `${kind}${from} — ${riskWords(risk)}, activity ${when || "not recorded"}`,
    severity: severityOf(risk),
    mitre: [],
    details: [
      `Detected ${riskDate(row.detecteddatetime, monthFirst) || "at a time not recorded"}`,
      ...(row.source ? [`Source: ${clean(row.source)}`] : []),
    ],
    ...(when ? { eventTime: when } : {}),
  };
}
