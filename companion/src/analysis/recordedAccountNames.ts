import { isIP } from "node:net";
import { shortHostKey } from "./hostShortKey.js";
import type { ForensicEvent } from "./stateTypes.js";

// Which name the case records for an account's SID (#4234). A process start names the account beside its
// SID and a script block record holds the SID alone, so one person read as two.
//
// A SID gets a name only when nothing contradicts it: the case records one name for it, and the host of
// the row that asks records that name with no other SID and with no other domain. Every computer has its
// own local `administrator`, so without the last two a local and a domain account could join. A SID with
// no name stays its own account, which can split one person and never joins two.
//
// Read from the forensic timeline only, never the super-timeline. Pure.

export interface AccountName {
  name: string;
  /** "" when not recorded. */
  domain: string;
}

/** The recorded name of `sid` for a row on `host` (a short host key); undefined when it is not certain. */
export type AccountNames = (host: string, sid: string) => AccountName | undefined;

// Entities that are where an action came from, not who did it. An address is listed, never keyed on.
const NOT_AN_ACTOR = new Set(["network", "host", "process", "file"]);
const NO_NAME = new Set(["", "-", "n/a", "unknown", "(unknown)", "null"]);
const SID = /^S-1-\d{1,14}(?:-\d{1,10}){1,15}$/;
// A domain's, a computer's or an Entra user. A service account's SID is the same on every computer and
// is recorded there under the computer's own name, so it is never given one.
const USER_SID = /^S-1-(?:5-21|12-1)(?:-\d{1,10}){4}$/;

const flat = (s: string | undefined): string => (s ?? "").replace(/\s+/g, " ").trim();
const usable = (s: string): boolean => !NO_NAME.has(s.toLowerCase()) && !isIP(s);

/** The SID in an account id. A cloud or Linux account id is no SID and is not read. */
function sidOf(id: string | undefined): string | undefined {
  const sid = flat(id).toUpperCase();
  return SID.test(sid) ? sid : undefined;
}

/** The SID a row records for its account (#4212). */
export const recordedSid = (e: ForensicEvent): string | undefined => sidOf(e.canonical?.account?.id);

/** A `DOMAIN\user` or a bare user split from its domain; undefined for a placeholder or an address. */
function accountName(raw: string | undefined, domain: string | undefined): AccountName | undefined {
  const parts = flat(raw).split("\\");
  const name = parts.pop()!.trim();
  if (!usable(name)) return undefined;
  const dom = parts.pop()?.trim() || flat(domain);
  return { name, domain: usable(dom) && dom !== "." ? dom : "" };
}

/** The name a row records for who acted; undefined when it has none. */
export function recordedName(e: ForensicEvent): AccountName | undefined {
  const actor = e.canonical?.actor;
  const own = actor && !NOT_AN_ACTOR.has(actor.kind) ? accountName(actor.name, actor.domain) : undefined;
  return own ?? accountName(e.callerName, "");
}

interface Known {
  /** The first spelling recorded, one with a domain before one without. */
  shown: AccountName;
  names: Set<string>;
  domains: Set<string>;
}
interface OnHost {
  sids: Set<string>;
  domains: Set<string>;
}

const nameKey = (a: AccountName): string => a.name.toLowerCase();
const domainKey = (a: AccountName): string => a.domain.split(".")[0].toLowerCase();
const hostKey = (host: string, name: string): string => `${host}\u0000${name}`;

function tablesOf(timeline: readonly ForensicEvent[]) {
  const bySid = new Map<string, Known>();
  const onHost = new Map<string, OnHost>();
  const note = (host: string, who: AccountName | undefined, sid?: string): void => {
    if (!who || SID.test(who.name.toUpperCase())) return; // some records write the SID as the name
    const [name, domain] = [nameKey(who), domainKey(who)];
    const key = hostKey(host, name);
    const here = onHost.get(key) ?? { sids: new Set(), domains: new Set() };
    onHost.set(key, here);
    if (domain) here.domains.add(domain);
    if (!sid) return;
    here.sids.add(sid);
    const known = bySid.get(sid) ?? { shown: who, names: new Set(), domains: new Set() };
    bySid.set(sid, known);
    if (!known.shown.domain && domain) known.shown = who;
    known.names.add(name);
    if (domain) known.domains.add(domain);
  };
  for (const e of timeline) {
    const host = shortHostKey(e.asset);
    note(host, recordedName(e));
    for (const who of [e.canonical?.account, e.canonical?.subject])
      if (who) note(host, accountName(who.name, who.domain), sidOf(who.id));
  }
  return { bySid, onHost };
}

/** The timeline is read once, at the first row that holds a user's SID. */
export function recordedAccountNames(timeline: readonly ForensicEvent[]): AccountNames {
  let tables: ReturnType<typeof tablesOf> | undefined;
  return (host, sid) => {
    if (!USER_SID.test(sid)) return undefined;
    tables ??= tablesOf(timeline);
    const known = tables.bySid.get(sid);
    if (known?.names.size !== 1) return undefined;
    const here = tables.onHost.get(hostKey(host, nameKey(known.shown)));
    const contradicted =
      here && ([...here.sids].some((s) => s !== sid) || [...here.domains].some((d) => !known.domains.has(d)));
    return contradicted ? undefined : known.shown;
  };
}
