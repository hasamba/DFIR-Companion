// What an App Gateway import reads of the case for the join across uploads (#3718). Forensic timeline
// only — nothing here reads the super-timeline (owner decision on #3718).
//
//   - the seed: the WAF verdicts the case's WAF rows carry (their `agwWaf` blocks), so an access file
//     imported after its WAF file is graded exactly as one upload — before the event cap and the
//     severity floor can drop the request. WAF rows grade Low or above, so they live in the forensic
//     timeline; one the floor, the cap or an analyst removed is not used.
//   - the listing: the transaction keys the case's access rows list (`agwAccess`), so a WAF import can
//     say how many of its attack transactions have no request row in the forensic timeline (an
//     Info request lives in the super-timeline, which is never read; the note says to search it).
// Each read is a stored-JSON prefilter on the block name, at most AGW_SEED_ROWS rows in pages of 500,
// every row re-checked by its block. Same shape as azureThreatSeed.ts (#3724).

import type { ForensicEvent } from "../stateTypes.js";
import type { EntityPage, EntityQuery } from "../stateStore.js";
import type { AgwFacts } from "../appGatewayJoin.js";
import { agwCaseFacts } from "../agwJoinMerge.js";

export const AGW_SEED_ROWS = 20_000;
const PAGE_ROWS = 500;

export interface AgwSeedDeps {
  queryForensicTimeline(caseId: string, q: EntityQuery): Promise<EntityPage<ForensicEvent>>;
}

export interface AgwSeed {
  verdicts: Map<string, AgwFacts>;
  /** The read stopped at AGW_SEED_ROWS rows. */
  truncated: boolean;
}

/** Every row of the forensic timeline whose stored JSON names `block`, up to the row cap. */
async function readBlockRows(
  deps: AgwSeedDeps,
  caseId: string,
  block: string,
  onPage: (rows: readonly ForensicEvent[]) => void,
): Promise<boolean> {
  let cursor: number | undefined;
  for (let read = 0; read < AGW_SEED_ROWS;) {
    const page = await deps.queryForensicTimeline(caseId, {
      searchLike: `%"${block}"%`,
      searchPrefilter: true,
      limit: Math.min(PAGE_ROWS, AGW_SEED_ROWS - read),
      includeTotal: false,
      ...(cursor !== undefined ? { cursor } : {}),
    });
    read += page.entities.length;
    onPage(page.entities);
    if (page.nextCursor === null || !page.entities.length) return false;
    cursor = page.nextCursor;
  }
  return true;
}

/** The verdicts of the WAF rows the case holds, by "<gateway>|<transaction>". */
export async function seedAgwJoin(deps: AgwSeedDeps, caseId: string): Promise<AgwSeed> {
  const rows: ForensicEvent[] = [];
  const truncated = await readBlockRows(deps, caseId, "agwWaf", (page) =>
    rows.push(...page.filter((e) => e.canonical?.agwWaf)),
  );
  const verdicts = new Map<string, AgwFacts>();
  for (const [gw, txns] of agwCaseFacts(rows))
    for (const [t, v] of txns) verdicts.set(`${gw}|${t}`, { families: [...v.f], blocked: v.b, allowed: v.a });
  return { verdicts, truncated };
}

/** The import note's clause for a seed the row cap stopped. */
export function agwSeedNote(seed: AgwSeed): string {
  return seed.truncated
    ? `the lookup of WAF verdicts already in the case stopped after ${AGW_SEED_ROWS} rows`
    : "";
}

export interface AgwListing {
  keys: Set<string>;
  /** Gateways with a row whose key list overflowed: a key missing from `keys` may still be there. */
  overflowGateways: Set<string>;
  truncated: boolean;
}

const gatewayOf = (key: string): string => key.slice(0, key.lastIndexOf("|"));

/** Add one access row's listed keys to `into`. */
export function addListedKeys(into: AgwListing, e: Pick<ForensicEvent, "canonical">): void {
  const b = e.canonical?.agwAccess;
  if (!b) return;
  for (const [gw, ids] of Object.entries(b.keys)) {
    for (const t of ids) into.keys.add(`${gw}|${t}`);
    if (b.overflow) into.overflowGateways.add(gw);
  }
}

/** The keys the case's forensic access rows list. */
export async function listAgwRequests(deps: AgwSeedDeps, caseId: string): Promise<AgwListing> {
  const out: AgwListing = { keys: new Set(), overflowGateways: new Set(), truncated: false };
  out.truncated = await readBlockRows(deps, caseId, "agwAccess", (page) => {
    for (const e of page) addListedKeys(out, e);
  });
  return out;
}

/**
 * The note's clause for WAF attack transactions with no request row in the forensic timeline:
 * `attackKeys` this import brought, less the keys `listing` holds. "" when every one is listed.
 */
export function unlistedAgwNote(attackKeys: readonly string[], listing: AgwListing): string {
  const missing = attackKeys.filter((k) => !listing.keys.has(k));
  if (!missing.length) return "";
  const unsure =
    listing.truncated || missing.some((k) => listing.overflowGateways.has(gatewayOf(k))) ? " may" : "";
  return (
    `${missing.length} WAF-matched transaction(s)${unsure} have no request row in the forensic timeline ` +
    `(not imported yet, or graded Info — search the super-timeline for the transaction id)`
  );
}

/**
 * The import note's clause for WAF attack transactions no forensic access row lists (#3718): rows the
 * case holds, and this import's own rows that stay in the forensic timeline (Info is demoted).
 */
export async function unlistedAgwClause(
  deps: AgwSeedDeps,
  caseId: string,
  attackKeys: readonly string[],
  events: readonly Pick<ForensicEvent, "canonical" | "severity">[],
): Promise<string> {
  if (!attackKeys.length) return "";
  const listing = await listAgwRequests(deps, caseId);
  for (const e of events) if (e.severity !== "Info") addListedKeys(listing, e);
  return unlistedAgwNote(attackKeys, listing);
}
