import type { ForensicEvent } from "./stateTypes.js";
import type { SecondLookRequest, SecondLookResolution } from "./secondLook.js";
import { hostPart, shortHost } from "./iocAnchors.js";
import { sameMachine } from "./correlateHost.js";

/**
 * The second look's matcher, fed page by page (#3345).
 *
 * #3290 made the sweep read the whole active window — up to 100,000 raw rows — and it then held every
 * row in one pool until all of them had been read, before matching. On a full window that was about
 * 15 s and 350 MB per preview, and the dashboard asks for a preview on every case connect. This
 * matcher takes the rows a page at a time and keeps, per request, only what the answer can use: the
 * `perTerm` earliest rows it could promote and the `perTerm` earliest rows already in the forensic
 * timeline. Nothing else of a page outlives the call that fed it.
 *
 * The answer is the one the whole-pool matcher gave, for any page split. That matcher sorted every
 * match by event time (undated last), stably, so rows with equal times kept the order they arrived
 * in, then took the first `perTerm` promotable rows and the first `perTerm` analysed ones. Keeping
 * the `perTerm` smallest by (time, arrival) under each heading is the same selection; the two lists
 * merged in that order are exactly the ids it reported. A request's bounds are parsed once, each
 * row's time and search text once, and each host comparison once per distinct asset.
 */

interface Ranked {
  event: ForensicEvent;
  ms: number; // event time, Infinity when undated (sorts last)
  seq: number; // arrival order, the tie-break a stable sort gave
}

interface RequestState {
  request: SecondLookRequest;
  fromMs: number; // NaN when absent or unparseable: no bound
  toMs: number;
  hostMemo: Map<string, boolean>; // asset as written → matches this request's host restriction
  promotable: Ranked[]; // the earliest perTerm rows not yet in the forensic timeline
  analysed: Ranked[]; // the earliest perTerm rows already there
}

export interface SecondLookMatcher {
  /** Match one page of candidates. The page is not kept, only the few rows the answer needs. */
  add(rows: readonly ForensicEvent[]): void;
  /** The resolutions for every row added so far, in request order. */
  finish(): SecondLookResolution[];
}

// Combine an event's searchable fields into one lowercased haystack (broader than searchFilter's
// eventMatchesSearch — includes message/path/process names/artifact, which carry recon/exfil signal).
function eventHaystack(e: ForensicEvent): string {
  return [
    e.description,
    e.message,
    e.asset,
    e.path,
    e.processName,
    e.parentName,
    e.artifactName,
    ...(e.sources ?? []),
    ...(e.mitreTechniques ?? []),
  ]
    .filter(Boolean)
    .join("  ")
    .toLowerCase();
}

const parseBound = (value: string | undefined): number => (value ? Date.parse(value) : NaN);

// An undated row is kept — it can't be proven out of range.
function inWindow(ms: number, s: RequestState): boolean {
  if (ms === Infinity) return true;
  if (!Number.isNaN(s.fromMs) && ms < s.fromMs) return false;
  return Number.isNaN(s.toMs) || ms <= s.toMs;
}

function hostMatches(e: ForensicEvent, s: RequestState, distinct?: ReadonlySet<string>): boolean {
  const host = s.request.host;
  if (!host) return true;
  if (!e.asset) return false;
  let ok = s.hostMemo.get(e.asset);
  if (ok === undefined) {
    ok = shortHost(e.asset) === shortHost(host) && sameMachine(hostPart(e.asset), hostPart(host), distinct);
    s.hostMemo.set(e.asset, ok);
  }
  return ok;
}

const before = (a: Ranked, b: Ranked): boolean => a.ms < b.ms || (a.ms === b.ms && a.seq < b.seq);

// Keep the k earliest by (time, arrival), in that order. A list never holds more than k rows.
function keepEarliest(list: Ranked[], item: Ranked, k: number): void {
  if (k <= 0) return;
  if (list.length >= k && !before(item, list[list.length - 1])) return;
  let i = list.length;
  while (i > 0 && before(item, list[i - 1])) i -= 1;
  list.splice(i, 0, item);
  if (list.length > k) list.pop();
}

function mergeIds(a: readonly Ranked[], b: readonly Ranked[]): string[] {
  const out: string[] = [];
  let i = 0;
  let j = 0;
  while (i < a.length || j < b.length) {
    const takeA = j >= b.length || (i < a.length && before(a[i], b[j]));
    out.push((takeA ? a[i++] : b[j++]).event.id);
  }
  return out;
}

export function createSecondLookMatcher(
  requests: readonly SecondLookRequest[],
  forensicEventIds: ReadonlySet<string>,
  perTerm: number,
  // Bare names dismissed as different machines from an FQDN of their name (#3250).
  distinct?: ReadonlySet<string>,
): SecondLookMatcher {
  const states: RequestState[] = requests.map((request) => ({
    request,
    fromMs: parseBound(request.from),
    toMs: parseBound(request.to),
    hostMemo: new Map(),
    promotable: [],
    analysed: [],
  }));
  let seq = 0;
  return {
    add(rows) {
      for (const event of rows) {
        const parsed = Date.parse(event.timestamp);
        const ranked: Ranked = { event, ms: Number.isNaN(parsed) ? Infinity : parsed, seq: seq++ };
        let hay: string | undefined;
        for (const s of states) {
          if (!inWindow(ranked.ms, s) || !hostMatches(event, s, distinct)) continue;
          hay ??= eventHaystack(event);
          const text = hay;
          if (!s.request.keywords.some((k) => text.includes(k))) continue;
          keepEarliest(forensicEventIds.has(event.id) ? s.analysed : s.promotable, ranked, perTerm);
        }
      }
    },
    finish() {
      return states.map((s) => ({
        request: s.request,
        matchedEventIds: mergeIds(s.promotable, s.analysed),
        promotable: s.promotable.map((r) => r.event),
      }));
    },
  };
}
