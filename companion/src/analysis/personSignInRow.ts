// One SUCCESSFUL sign-in of a person, as the unusual-sign-in record keeps it (#4386). Its own store
// kind: the spray and MFA checks never read it, it is never pruned, and it never reaches the AI, a
// report or either timeline; only a long-unused account that registers MFA becomes a timeline row
// (dormantMfa.ts), which is what `mark` rows are for. Every string is bounded and stripped here, whatever the source. Pure.

import { createHash } from "node:crypto";

export type PersonSignInProvider = "entra" | "m365-ual" | "mde" | "okta" | "gws" | "aws";

/** Set on a row that is not a sign-in (mfaRegistration.ts). The Unusual Sign-ins panel skips these. */
export type PersonSignInMark = "mfa-registered" | "account-created";

export interface PersonSignIn {
  timestamp: string; // ISO
  provider: PersonSignInProvider;
  account: string;
  ip: string; // "" when the record named none
  country?: string; // as the record states it (code or name)
  city?: string;
  lat?: number;
  lon?: number;
  asn?: string; // "AS64496"
  asOrg?: string;
  interactive?: boolean; // false only when the record says non-interactive
  app?: string;
  recordId?: string; // the record's own id in its source
  mark?: PersonSignInMark;
  by?: string; // a mark only: who made the change, when it was not the account itself
}

/** What a reader hands over: any value, checked here. */
export interface PersonSignInInput {
  provider: PersonSignInProvider;
  time: string;
  account: string;
  ip?: string;
  country?: unknown;
  city?: unknown;
  lat?: unknown;
  lon?: unknown;
  asn?: unknown;
  asOrg?: unknown;
  interactive?: boolean;
  app?: unknown;
  recordId?: unknown;
  mark?: PersonSignInMark;
  by?: string;
}

const ACCOUNT_MAX = 254;
const PLACE_MAX = 80;
const APP_MAX = 120;
const IP_MAX = 64;

const text = (v: unknown, max: number): string =>
  typeof v === "string" || typeof v === "number"
    ? String(v)
        .replace(/[\p{Cc}\p{Cf}\u2028\u2029]+/gu, " ")
        .trim()
        .slice(0, max)
    : "";

const degrees = (v: unknown, limit: number): number | undefined => {
  const n = typeof v === "number" ? v : typeof v === "string" && v.trim() ? Number(v) : NaN;
  return Number.isFinite(n) && Math.abs(n) <= limit ? n : undefined;
};

/** (0,0) and anything out of range count as "no coordinates" (the GeoIP provider's own rule). */
export function coordinates(lat: unknown, lon: unknown): { lat: number; lon: number } | undefined {
  const a = degrees(lat, 90);
  const b = degrees(lon, 180);
  return a === undefined || b === undefined || (a === 0 && b === 0) ? undefined : { lat: a, lon: b };
}

function asNumber(v: unknown): string | undefined {
  const n = Number(text(v, 16).replace(/^AS/i, ""));
  return Number.isInteger(n) && n > 0 && n <= 0xffffffff ? `AS${n}` : undefined;
}

const optional = <K extends string>(key: K, value: string | undefined): Partial<Record<K, string>> =>
  (value ? { [key]: value } : {}) as Partial<Record<K, string>>;

/** The stored row, or undefined when the record names no person or no readable time. */
export function personSignIn(input: PersonSignInInput): PersonSignIn | undefined {
  const account = text(input.account, ACCOUNT_MAX);
  const ms = Date.parse(input.time);
  if (!account || !Number.isFinite(ms)) return undefined;
  return {
    timestamp: new Date(ms).toISOString(),
    provider: input.provider,
    account,
    ip: text(input.ip, IP_MAX),
    ...optional("country", text(input.country, PLACE_MAX)),
    ...optional("city", text(input.city, PLACE_MAX)),
    ...coordinates(input.lat, input.lon),
    ...optional("asn", asNumber(input.asn)),
    ...optional("asOrg", text(input.asOrg, PLACE_MAX)),
    ...(input.interactive === false ? { interactive: false } : {}),
    ...optional("app", text(input.app, APP_MAX)),
    ...optional("recordId", text(input.recordId, ACCOUNT_MAX)),
    ...(input.mark ? { mark: input.mark, ...optional("by", text(input.by, ACCOUNT_MAX)) } : {}),
  };
}

/** The stored identity: the record itself where it has an id, so a re-import adds nothing. */
export function personSignInId(s: PersonSignIn): string {
  const key = s.recordId
    ? [s.provider, s.recordId, s.account.toLowerCase(), s.timestamp]
    : [s.provider, s.account.toLowerCase(), s.ip, s.timestamp];
  return createHash("sha256")
    .update(JSON.stringify(s.mark ? [...key, s.mark] : key))
    .digest("hex")
    .slice(0, 24);
}
