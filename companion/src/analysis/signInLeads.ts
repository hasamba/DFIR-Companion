// Unusual sign-ins for people (#4386): first success from a new country or network, and two
// successes too far apart for the time between them. Computed when the panel is read, from the
// person sign-in record, fed oldest first a page at a time. Leads only: no severity, no timeline
// row, no finding, no AI, and no address leaves the machine — a place comes from the log, or from a
// GeoIP result the case already holds. Pure.

import { isIP } from "node:net";
import { addressNetwork } from "./azureCallerNetwork.js";
import { countryCentroid } from "./countryCentroids.js";
import { isInternalIpv4 } from "./internalIp.js";
import type { NamedLocationHit } from "./namedLocations.js";
import type { PersonSignIn, PersonSignInProvider } from "./personSignInRow.js";
import {
  enoughHistory,
  isNewValue,
  newAttribute,
  PERSON_SET_MAX,
  remember,
  type SeenAttribute,
} from "./signInLeadState.js";

export const LEADS_MAX = 500;
export const TRAVEL_KM_MIN = 500;
export const TRAVEL_KMH_MIN = 900;
/** A sign-in exported twice (Entra, Unified Audit Log, Defender) counts once inside this span. */
export const COPY_SPAN_MS = 5_000;
const COPY_PROVIDERS: ReadonlySet<PersonSignInProvider> = new Set(["entra", "mde", "m365-ual"]);
const DAY_MS = 86_400_000;

export interface StoredGeo {
  country?: string;
  lat?: number;
  lon?: number;
  asn?: string;
}

export interface LeadLookups {
  /** A GeoIP result already stored for this address; never a lookup. */
  geoOf(ip: string): StoredGeo | undefined;
  namedAt(ip: string, at: string): NamedLocationHit[];
}

export interface SignInSide {
  time: string;
  ip: string;
  provider: PersonSignInProvider;
  country?: string;
  city?: string;
  lat?: number;
  lon?: number;
  asn?: string;
  asOrg?: string;
  app?: string;
  interactive?: false;
  placeFrom?: "log" | "geoip";
  namedLocation?: string;
  trusted?: true;
}

export interface SignInLead {
  kind: "new-country" | "new-network" | "travel";
  account: string;
  reasons: string[];
  current: SignInSide;
  previous?: SignInSide;
  gapMinutes?: number;
  distanceKm?: number;
  speedKmh?: number;
  history: { signIns: number; days: number };
  repeats: number;
}

export interface SignInLeadReport {
  leads: SignInLead[];
  omitted: number;
  people: number;
  peopleWithShortHistory: number;
  /** People with more distinct networks than are kept: no further "new" claim for them. */
  cappedPeople: number;
  signIns: number;
  withoutCountry: number;
  hiddenTrusted: number;
  /** Sign-ins past the computation budget, the newest ones. */
  notChecked: number;
}

interface Person {
  account: string;
  signIns: number;
  firstMs: number;
  countries: SeenAttribute;
  networks: SeenAttribute;
  asns: Set<string>;
  judged: boolean;
  previous?: SignInSide;
  /** The last interactive sign-in with coordinates. */
  located?: SignInSide;
  travel: Map<string, SignInLead>;
}

interface Pending {
  row: PersonSignIn;
  ms: number;
  providers: Set<PersonSignInProvider>;
}

const km = (a: SignInSide, b: SignInSide): number => {
  const rad = (d: number) => (d * Math.PI) / 180;
  const h =
    Math.sin(rad(b.lat! - a.lat!) / 2) ** 2 +
    Math.cos(rad(a.lat!)) * Math.cos(rad(b.lat!)) * Math.sin(rad(b.lon! - a.lon!) / 2) ** 2;
  return 2 * 6371 * Math.asin(Math.min(1, Math.sqrt(h)));
};

/** The /24 or /64 of a public address; "" for an internal or unreadable one. */
export function publicNetwork(ip: string): string {
  const version = isIP(ip);
  if (version === 4) return isInternalIpv4(ip) ? "" : addressNetwork(ip);
  if (version !== 6 || /^(::1?$|f[cd]|fe[89ab])/i.test(ip)) return "";
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(ip)?.[1];
  return mapped ? publicNetwork(mapped) : addressNetwork(ip);
}

const countryName = (value: string | undefined): string | undefined =>
  value ? (countryCentroid(value)?.name ?? value) : undefined;

/** The record's own place; a stored GeoIP result fills what it lacks, and is marked as such. */
function placeOf(row: PersonSignIn, geo: StoredGeo | undefined): Partial<SignInSide> {
  const own = countryName(row.country);
  const country = own ?? countryName(geo?.country);
  // GeoIP coordinates are used only where GeoIP does not contradict the country the log states.
  const agrees = !own || !geo?.country || countryName(geo.country) === own;
  const borrowed = row.lat === undefined && agrees && geo?.lat !== undefined && geo.lon !== undefined;
  const coords = borrowed ? { lat: geo.lat, lon: geo.lon } : { lat: row.lat, lon: row.lon };
  const fromGeo = borrowed || (!own && !!country);
  return {
    ...(country ? { country } : {}),
    ...(row.city ? { city: row.city } : {}),
    ...(coords.lat !== undefined && coords.lon !== undefined ? coords : {}),
    ...(country || coords.lat !== undefined ? { placeFrom: fromGeo ? "geoip" : "log" } : {}),
    ...((row.asn ?? geo?.asn) ? { asn: row.asn ?? geo?.asn } : {}),
  };
}

function sideOf(row: PersonSignIn, lookups: LeadLookups): SignInSide {
  const hits = row.ip ? lookups.namedAt(row.ip, row.timestamp) : [];
  const named = hits[0]; // trusted ones sort first
  const { app } = row;
  return {
    time: row.timestamp,
    ip: row.ip,
    provider: row.provider,
    ...placeOf(row, row.ip ? lookups.geoOf(row.ip) : undefined),
    ...(row.asOrg ? { asOrg: row.asOrg } : {}),
    ...(app ? { app } : {}),
    ...(row.interactive === false ? { interactive: false as const } : {}),
    ...(named ? { namedLocation: named.name } : {}),
    ...(named?.trusted ? { trusted: true as const } : {}),
  };
}

const placeKey = (s: SignInSide): string =>
  s.city ? `${s.country ?? ""}|${s.city}` : `${s.lat!.toFixed(1)},${s.lon!.toFixed(1)}`;

const history = (p: Person, ms: number): { signIns: number; days: number } => ({
  signIns: p.signIns,
  days: p.signIns ? Math.floor((ms - p.firstMs) / DAY_MS) : 0,
});

const hundred = (n: number): string => (Math.round(n / 100) * 100).toLocaleString("en-US");

function gapWords(minutes: number): string {
  if (minutes < 1) return "under 1 minute";
  if (minutes < 120) return `${minutes} minute${minutes === 1 ? "" : "s"}`;
  return `${Math.round(minutes / 60)} hours`;
}

/** The reasons this sign-in is new for this person, before the trusted-location rule. */
function newPlaceReasons(
  p: Person,
  side: SignInSide,
  ms: number,
): { kind: SignInLead["kind"]; reasons: string[] } {
  const reasons: string[] = [];
  const country = side.country && isNewValue(p.countries, side.country, ms);
  if (country) reasons.push(`First sign-in from ${side.country} for this person.`);
  const network = publicNetwork(side.ip);
  const freshNetwork = network && isNewValue(p.networks, network, ms) && !(side.asn && p.asns.has(side.asn));
  if (freshNetwork)
    reasons.push(
      `First sign-in from a new network (${side.asn ?? `${network}, compared by address block`}) for this person.`,
    );
  return { kind: country ? "new-country" : "new-network", reasons };
}

export class SignInLeadBuilder {
  private readonly persons = new Map<string, Person>();
  private readonly pending: Pending[] = [];
  private readonly copies = new Map<string, Pending[]>();
  private leads: SignInLead[] = [];
  private dropped = 0;
  private rows = 0;
  private withoutCountry = 0;
  private hiddenTrusted = 0;

  constructor(private readonly lookups: LeadLookups) {}

  /** One page of the record, oldest first. */
  add(page: readonly PersonSignIn[]): void {
    for (const row of page) {
      const ms = Date.parse(row.timestamp);
      this.rows++;
      this.flush(ms - COPY_SPAN_MS);
      this.queue(row, ms);
    }
  }

  private copyKey(row: PersonSignIn): string {
    return `${row.account.toLowerCase()}|${row.ip}`;
  }

  // A second export of one sign-in joins the pending row; the copy with a place is kept.
  private queue(row: PersonSignIn, ms: number): void {
    const copyable = COPY_PROVIDERS.has(row.provider);
    const key = this.copyKey(row);
    const same = copyable ? this.copies.get(key)?.find((p) => !p.providers.has(row.provider)) : undefined;
    if (!same) {
      const entry = { row, ms, providers: new Set([row.provider]) };
      this.pending.push(entry);
      if (copyable) this.copies.set(key, [...(this.copies.get(key) ?? []), entry]);
      return;
    }
    same.providers.add(row.provider);
    const rank = (r: PersonSignIn) =>
      (r.lat !== undefined ? 4 : 0) + (r.country ? 2 : 0) + (r.provider === "entra" ? 1 : 0);
    if (rank(row) > rank(same.row)) same.row = row;
  }

  private flush(before: number): void {
    let n = 0;
    while (n < this.pending.length && this.pending[n].ms < before) n++;
    if (!n) return;
    const order = (p: Pending) => `${p.row.account.toLowerCase()}|${p.row.ip}|${p.row.provider}`;
    const ready = this.pending.splice(0, n).sort((a, b) => a.ms - b.ms || order(a).localeCompare(order(b)));
    for (const entry of ready) {
      const key = this.copyKey(entry.row);
      const rest = this.copies.get(key)?.filter((p) => p !== entry) ?? [];
      if (rest.length) this.copies.set(key, rest);
      else this.copies.delete(key);
      this.judge(entry.row, entry.ms);
    }
  }

  private person(row: PersonSignIn, ms: number): Person {
    const key = row.account.toLowerCase();
    let p = this.persons.get(key);
    if (!p) {
      p = {
        account: row.account,
        signIns: 0,
        firstMs: ms,
        countries: newAttribute(),
        networks: newAttribute(),
        asns: new Set(),
        judged: false,
        travel: new Map(),
      };
      this.persons.set(key, p);
    }
    return p;
  }

  private push(lead: SignInLead): void {
    this.leads.push(lead);
    if (this.leads.length < 2 * LEADS_MAX) return;
    this.leads = this.leads.slice(LEADS_MAX);
    this.dropped += LEADS_MAX;
  }

  private judge(row: PersonSignIn, ms: number): void {
    const p = this.person(row, ms);
    const side = sideOf(row, this.lookups);
    if (!side.country) this.withoutCountry++;
    this.judgePlace(p, side, ms);
    if (row.interactive !== false && side.lat !== undefined) {
      this.judgeTravel(p, side, ms);
      p.located = side;
    }
    this.learn(p, side, ms);
  }

  private judgePlace(p: Person, side: SignInSide, ms: number): void {
    if (enoughHistory(p.countries, ms) || enoughHistory(p.networks, ms)) p.judged = true;
    const { kind, reasons } = newPlaceReasons(p, side, ms);
    if (!reasons.length) return;
    if (side.trusted) return void this.hiddenTrusted++;
    this.push({
      kind,
      account: p.account,
      reasons,
      current: side,
      ...(p.previous ? { previous: p.previous } : {}),
      ...(p.previous ? { gapMinutes: Math.round((ms - Date.parse(p.previous.time)) / 60_000) } : {}),
      history: history(p, ms),
      repeats: 1,
    });
  }

  private judgeTravel(p: Person, side: SignInSide, ms: number): void {
    const from = p.located;
    if (!from) return;
    // One address, or one network, is placed differently by different vendors: not travel.
    if (from.ip === side.ip || (publicNetwork(side.ip) && publicNetwork(from.ip) === publicNetwork(side.ip)))
      return;
    const distance = km(from, side);
    const gap = (ms - Date.parse(from.time)) / 60_000;
    const speed = distance / (Math.max(gap, 1) / 60);
    if (distance <= TRAVEL_KM_MIN || speed <= TRAVEL_KMH_MIN) return;
    if (from.trusted && side.trusted) return void this.hiddenTrusted++;
    const key = [placeKey(from), placeKey(side)].sort().join(">");
    const known = p.travel.get(key);
    if (known) return void known.repeats++;
    const minutes = Math.round(gap);
    const lead: SignInLead = {
      kind: "travel",
      account: p.account,
      reasons: [
        `Two sign-ins about ${hundred(distance)} km apart in ${gapWords(minutes)} (about ${hundred(speed)} km/h).`,
      ],
      current: side,
      previous: from,
      gapMinutes: minutes,
      distanceKm: Math.round(distance),
      speedKmh: Math.round(speed),
      history: history(p, ms),
      repeats: 1,
    };
    if (p.travel.size < PERSON_SET_MAX) p.travel.set(key, lead);
    this.push(lead);
  }

  private learn(p: Person, side: SignInSide, ms: number): void {
    p.signIns++;
    if (side.country) remember(p.countries, side.country, ms);
    const network = publicNetwork(side.ip);
    if (network) remember(p.networks, network, ms);
    if (side.asn && p.asns.size < PERSON_SET_MAX) p.asns.add(side.asn);
    p.previous = side;
  }

  finish(notChecked = 0): SignInLeadReport {
    this.flush(Infinity);
    const persons = [...this.persons.values()];
    const newest = [...this.leads].sort((a, b) => b.current.time.localeCompare(a.current.time));
    return {
      leads: newest.slice(0, LEADS_MAX),
      omitted: this.dropped + Math.max(0, newest.length - LEADS_MAX),
      people: persons.length,
      peopleWithShortHistory: persons.filter((p) => !p.judged).length,
      cappedPeople: persons.filter((p) => p.networks.full).length,
      signIns: this.rows,
      withoutCountry: this.withoutCountry,
      hiddenTrusted: this.hiddenTrusted,
      notChecked,
    };
  }
}
