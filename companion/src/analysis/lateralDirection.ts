import { worstSeverity, type ForensicEvent, type Severity } from "./stateTypes.js";
import { canonicalHostName } from "./hostAlias.js";
import {
  buildHostBindingIndex,
  isIdentifyingClientName,
  ipResolverFor,
  isIdentifyingIp,
} from "./hostBinding.js";
import {
  eventAsset,
  eventPath,
  hostNodeId,
  isPseudoAccount,
  timeOf,
  type Confidence,
} from "./evidenceFields.js";
import { fieldProvenanceAt } from "./canonicalProvenanceCompact.js";

// DIRECTED lateral-movement hops (#3085): "who connected to whom", read from evidence the TARGET
// host itself recorded about an inbound connection. A hop exists only when the record names its
// source and that source resolves to a host the case knows — a source is never guessed, so fan-out
// (SRC→A, SRC→B) stays two hops and never becomes A→B.
//
//   • network-logon (medium): a successful network logon (4624 type 3) on the target whose
//     Workstation Name, source hostname or edge-observed source IP resolves to a case host.
//   • remote-service (high): a remote-execution service (PSEXESVC, RemCom, CSExec, winexe, PAExec)
//     INSTALLED or STARTED on the target, with a source on the same record, or from network-logon
//     evidence onto that target within ±10 min that names exactly one source and no unresolved one.
//   • A file sighting of such a binary, or any other service install, only CORROBORATES a logon
//     episode on the same target (its event joins the hop; confidence stays medium).
//   • explicit-credential (medium, #3091): a network logon on the target whose own record names no
//     usable source (no Workstation Name, and no address or one no record binds to a host) is
//     CONFIRMED by a 4648 recorded on the source that names the target in TargetServerName, for the
//     same account, within ±10 min — when exactly one source host's 4648s fit. The target's own
//     logon is still required: a 4648 alone is an attempt and never draws a hop. A confirmed logon
//     does not lend its source to the remote-service pairing (a nearby PSEXESVC proves execution on
//     the target, not that THIS source did it), so the hop stays medium.
//
// IP → host comes ONLY from records that state the pairing themselves (hostBinding.ts: a successful
// logon carrying both the IP and the client's Workstation Name). Never from `asset` + `srcIp`: an
// inbound record carries the TARGET as its asset and the SOURCE's IP. Any doubt — an IP bound to two
// hosts or to a machine the case does not know, a name and an IP that disagree — means no hop.
// A 4648's network address is never read: sources disagree on what it names (#3096, #3091 review).
//
// Pure + deterministic, no AI, forensic timeline only.

export interface LateralHop {
  from: string; // host node id — where the connection came from
  to: string; // host node id — the host that recorded it
  // When the hop happened: both are the episode's earliest evidence time, since the source acted at
  // the moment the target recorded it. `toTimestamp` is the stitcher's order key.
  fromTimestamp: string;
  toTimestamp: string;
  confidence: Confidence;
  rule: "remote-service" | "network-logon" | "explicit-credential";
  // WHO/WHAT carried this hop, as a STRUCTURED field — consumers never parse it out of `basis`.
  actor: string;
  actorKind: "account" | "binary";
  basis: string; // human one-liner, display only
  eventIds: string[]; // backing events: the target's records plus any IP-binding record used
}

export interface DirectedLateralHop extends LateralHop {
  fromHost: string; // display names, for graph node labels
  toHost: string;
  severity: Severity; // worst severity among the backing events
}

const EPISODE_GAP_MS = 60 * 60_000; // evidence on one host pair further apart than this = a new hop
const SERVICE_PAIR_MS = 10 * 60_000; // a service install this close to a network logon is paired with it
const BINDING_TOLERANCE_MS = 60 * 60_000; // an IP→host sample counts this close to the record
const MAX_HOP_EVENTS = 20;
const MAX_BASIS_NOTES = 4;
const REMOTE_EXEC_SERVICE = /^(?:(?:psexesvc|remcomsvc|csexecsvc|winexesvc)(?:\.exe)?|paexec-.+\.exe)$/i;

const baseName = (p: string | undefined): string => (p ?? "").trim().split(/[\\/]/).pop() ?? "";

// The hosts the case knows: every asset named anywhere in the forensic timeline.
class CaseHosts {
  private readonly byName = new Map<string, string>();
  private readonly byShort = new Map<string, Set<string>>();

  constructor(timeline: readonly ForensicEvent[]) {
    for (const e of timeline) {
      const display = eventAsset(e);
      const key = canonicalHostName(display);
      if (!key || this.byName.has(key)) continue;
      this.byName.set(key, display);
      const short = key.split(".")[0];
      this.byShort.set(short, (this.byShort.get(short) ?? new Set()).add(key));
    }
  }

  // #3557: resolve() is a pure function of the name once the case hosts are built, and a read asks
  // it for the same few names tens of thousands of times.
  private readonly resolved = new Map<string, string | undefined>();

  resolve(raw: string | undefined): string | undefined {
    const name = raw ?? "";
    if (this.resolved.has(name)) return this.resolved.get(name);
    const host = this.resolveName(name);
    this.resolved.set(name, host);
    return host;
  }

  // Exact name first; else a short-name match, only when one side is a bare short name and exactly
  // one case host fits (so "srv.a.example" never collapses onto "srv.b.example").
  private resolveName(raw: string): string | undefined {
    const key = canonicalHostName(raw);
    if (!key) return undefined;
    const exact = this.byName.get(key);
    if (exact) return exact;
    const fits = [...(this.byShort.get(key.split(".")[0]) ?? [])].filter(
      (k) => !key.includes(".") || !k.includes("."),
    );
    return fits.length === 1 ? this.byName.get(fits[0]) : undefined;
  }
}

type IpResolver = ReturnType<typeof ipResolverFor>;

interface Source {
  host?: string; // undefined = unresolved or in doubt
  evidence: string[]; // IP-binding records used
  // The record names a source at all (a workstation, hostname or address). When it does and that
  // source did not resolve, it must never be swapped for a nearby logon's source (#3085 review).
  stated: boolean;
}

function resolveAddress(
  hosts: CaseHosts,
  resolveIp: IpResolver,
  ip: string,
  at: string,
): { host?: string; evidence: string[]; doubt: boolean } {
  const found = resolveIp(ip, at, BINDING_TOLERANCE_MS);
  if (!found.length) return { evidence: [], doubt: false };
  const named = new Set<string>();
  for (const b of found) {
    const h = hosts.resolve(b.host);
    if (!h) return { evidence: [], doubt: true }; // bound to a machine the case does not know
    named.add(h);
  }
  if (named.size !== 1) return { evidence: [], doubt: true };
  return { host: [...named][0], evidence: found.map((b) => b.evidenceEventId), doubt: false };
}

// The source a record names: Workstation Name, source hostname, edge-observed source IP. All that
// are present must agree on one case host.
function sourceOf(hosts: CaseHosts, resolveIp: IpResolver, e: ForensicEvent): Source {
  const c = e.canonical;
  const net = c?.network?.source;
  const names = [c?.session?.terminal, net?.hostname]
    .map((n) => (n ?? "").trim())
    .filter((n) => n && isIdentifyingClientName(n));
  const address = (net?.address ?? "").trim();
  const stated = names.length > 0 || (!!address && isIdentifyingIp(address));
  const doubt: Source = { evidence: [], stated };
  const candidates = new Set<string>();
  for (const n of names) {
    const h = hosts.resolve(n);
    if (!h) return doubt; // names a machine the case does not know
    candidates.add(h);
  }
  let evidence: string[] = [];
  // Only an edge-observed address can name the source; an unstamped one is still "stated".
  const ip = net?.provenance === "edge-observed" && isIdentifyingIp(address) ? address : "";
  if (ip) {
    const r = resolveAddress(hosts, resolveIp, ip, e.timestamp);
    if (r.doubt || (!r.host && !names.length)) return doubt;
    if (r.host) candidates.add(r.host);
    // The binding records are cited only when the IP is what named the source; when a name on the
    // record already did, the IP merely agreed with it.
    if (!names.length) evidence = r.evidence.filter((id) => id !== e.id);
  }
  return candidates.size === 1 ? { host: [...candidates][0], evidence, stated } : doubt;
}

function networkLogonAccount(e: ForensicEvent): string | undefined {
  const c = e.canonical;
  if (c?.event.type !== "logon" || c.event.outcome !== "success") return undefined;
  if (c.authentication?.logonType !== 3) return undefined;
  const account = ((c.actor?.kind === "account" ? c.actor.name : undefined) ?? c.account?.name ?? "").trim();
  const user = account.split("\\").pop() ?? "";
  if (!account || user.endsWith("$") || isPseudoAccount(account)) return undefined;
  return account;
}

// A remote-execution service installed (service record) or started (process start) on this host.
function remoteExecService(e: ForensicEvent): string | undefined {
  const c = e.canonical;
  if (c?.event.category === "service" && c.service) {
    const exe = baseName(c.service.executable);
    if (REMOTE_EXEC_SERVICE.test(exe)) return exe;
    if (REMOTE_EXEC_SERVICE.test((c.service.name ?? "").trim())) return (c.service.name ?? "").trim();
  }
  const proc = baseName(c?.process?.name);
  if (c?.event.category === "process" && c.event.type === "start" && REMOTE_EXEC_SERVICE.test(proc))
    return proc;
  return undefined;
}

// What a record can only corroborate: any other service install, or a remote-exec binary sighted.
function corroboration(e: ForensicEvent): string | undefined {
  const c = e.canonical;
  if (c?.event.category === "service" && c.service) {
    return `service ${c.service.name || baseName(c.service.executable) || "?"} installed`;
  }
  const seen = [eventPath(e), c?.file?.name, c?.process?.name]
    .map(baseName)
    .find((n) => REMOTE_EXEC_SERVICE.test(n));
  return seen ? `${seen} on the target` : undefined;
}

interface Evidence {
  from: string; // display names
  to: string;
  time: number;
  timestamp: string;
  kind: "remote-service" | "network-logon" | "explicit-credential" | "corroboration";
  actor: string;
  note: string;
  eventIds: string[];
  severity: Severity;
}

interface LogonSighting {
  time: number;
  source?: string;
  event: ForensicEvent;
  evidence: string[];
}

// The single source of the network logons onto `target` within the pairing window of `at`, or
// undefined when there is none, more than one, or any logon whose source is unresolved.
function pairedSource(logons: readonly LogonSighting[] | undefined, at: number): LogonSighting[] | undefined {
  const near = (logons ?? []).filter((l) => Math.abs(l.time - at) <= SERVICE_PAIR_MS);
  if (!near.length || near.some((l) => !l.source)) return undefined;
  return new Set(near.map((l) => l.source)).size === 1 ? near : undefined;
}

function collectEvidence(
  timeline: readonly ForensicEvent[],
  fullTimeline: readonly ForensicEvent[],
): Evidence[] {
  const hosts = new CaseHosts(fullTimeline);
  const resolveIp = ipResolverFor(buildHostBindingIndex(fullTimeline)); // #3557: index never edited after
  const out: Evidence[] = [];
  const logonsByTarget = new Map<string, LogonSighting[]>();
  for (const e of timeline) {
    const account = networkLogonAccount(e);
    const target = hosts.resolve(eventAsset(e));
    if (!account || !target) continue;
    const src = sourceOf(hosts, resolveIp, e);
    const source = src.host && src.host !== target ? src.host : undefined;
    const list = logonsByTarget.get(target) ?? [];
    list.push({ time: timeOf(e.timestamp), source: src.host, event: e, evidence: src.evidence });
    logonsByTarget.set(target, list);
    if (!source) continue;
    out.push({
      from: source,
      to: target,
      time: timeOf(e.timestamp),
      timestamp: e.timestamp,
      kind: "network-logon",
      actor: account,
      note: `network logon as ${account}`,
      eventIds: [e.id, ...src.evidence],
      severity: e.severity,
    });
  }
  for (const e of timeline) {
    const target = hosts.resolve(eventAsset(e));
    if (!target) continue;
    const service = remoteExecService(e);
    const note = service ? undefined : corroboration(e);
    // #3557: a record that is neither a remote-exec service nor corroboration yields nothing, so it
    // never needs the nearby-logon search below (checked first; the outcome is the same).
    if (!service && !note) continue;
    const own: Source = service ? sourceOf(hosts, resolveIp, e) : { evidence: [], stated: false };
    // A nearby logon may name the source only when this record names none of its own.
    const paired = own.stated ? undefined : pairedSource(logonsByTarget.get(target), timeOf(e.timestamp));
    const source = own.host ?? paired?.[0].source;
    if (!source || source === target) continue;
    const base = {
      from: source,
      to: target,
      time: timeOf(e.timestamp),
      timestamp: e.timestamp,
      severity: e.severity,
    };
    const backing = [e.id, ...own.evidence, ...(paired ?? []).flatMap((l) => [l.event.id, ...l.evidence])];
    if (service) {
      out.push({
        ...base,
        kind: "remote-service",
        actor: service,
        note: `remote service ${service}`,
        eventIds: backing,
      });
    } else if (paired) {
      out.push({ ...base, kind: "corroboration", actor: "", note: note!, eventIds: [e.id] });
    }
  }
  return [...out, ...explicitCredentialEvidence(timeline, fullTimeline, hosts)];
}

// ── explicit-credential confirmation (#3091) ─────────────────────────────────────────────

const BUILTIN_LOCAL_ACCOUNTS = new Set(["administrator", "guest", "defaultaccount", "wdagutilityaccount"]);
const LOOPBACK = /^(?:127\.|::1$|::ffff:127\.|localhost$)/i;

interface AccountId {
  user: string;
  realm: string; // "" = no domain stated
}

function accountId(name: string, domain?: string): AccountId {
  const n = name.trim().toLowerCase();
  const slash = n.lastIndexOf("\\");
  if (slash >= 0) return { user: n.slice(slash + 1), realm: n.slice(0, slash) };
  const d = (domain ?? "").trim().toLowerCase();
  const recorded = d === "-" || d === "*" ? "" : d;
  // A UPN's user is before the @; a separately recorded domain wins over its suffix (#1253).
  const at = n.lastIndexOf("@");
  if (at >= 0) return { user: n.slice(0, at), realm: recorded || n.slice(at + 1) };
  return { user: n, realm: recorded };
}

// One account: same user; when both state a realm, the same realm (a NetBIOS label matches its DNS
// name's first label, two different DNS realms never match); a bare built-in local account
// (Administrator, Guest, …) never matches across hosts on its name alone.
function sameAccount(a: AccountId, b: AccountId): boolean {
  if (!a.user || a.user !== b.user) return false;
  if (a.realm && b.realm) {
    if (a.realm === b.realm) return true;
    if (a.realm.includes(".") && b.realm.includes(".")) return false;
    return a.realm.split(".")[0] === b.realm.split(".")[0];
  }
  return !BUILTIN_LOCAL_ACCOUNTS.has(a.user);
}

const validTime = (ts: string): number | undefined => {
  const t = Date.parse(ts);
  return Number.isFinite(t) ? t : undefined;
};

const readFrom = (e: ForensicEvent, field: string): boolean =>
  (fieldProvenanceAt(e.canonical, "actor.name")?.rawFields ?? []).includes(field);

interface ExplicitCredential {
  source: string; // display names
  target: string;
  account: AccountId;
  time: number;
  event: ForensicEvent;
}

// A 4648 that names a case host other than its own, for a real user's credentials read from the
// record's Target user fields (never the Subject fallback).
function explicitCredential(hosts: CaseHosts, e: ForensicEvent): ExplicitCredential | undefined {
  const c = e.canonical;
  if (c?.event.type !== "explicit-credential-logon" || c.actor?.kind !== "account") return undefined;
  if (!readFrom(e, "EventData.TargetUserName")) return undefined;
  const name = (c.actor.name ?? "").trim();
  const account = accountId(name, c.actor.domain);
  if (!account.user || account.user.endsWith("$") || isPseudoAccount(name)) return undefined;
  const source = hosts.resolve(eventAsset(e));
  const target = hosts.resolve(c.network?.destination?.hostname);
  const time = validTime(e.timestamp);
  if (!source || !target || source === target || time === undefined) return undefined;
  return { source, target, account, time, event: e };
}

// The logon's own record names no source at all: no identifying client name and no client address.
// Any recorded address — bound to a host or not — may be another machine's, so a 4648 never replaces
// it; a loopback address means a local logon (#3091 review).
function unattributed(e: ForensicEvent): boolean {
  const c = e.canonical;
  const net = c?.network?.source;
  const named = [c?.session?.terminal, net?.hostname].some((n) => !!n?.trim() && isIdentifyingClientName(n));
  if (named || readFrom(e, "EventData.SubjectUserName")) return false;
  const address = (net?.address ?? "").trim();
  return !LOOPBACK.test(address) && !(address && isIdentifyingIp(address));
}

function explicitCredentialEvidence(
  timeline: readonly ForensicEvent[],
  fullTimeline: readonly ForensicEvent[],
  hosts: CaseHosts,
): Evidence[] {
  // Competing 4648s come from the WHOLE timeline, so narrowing the window cannot make one unique.
  const creds = fullTimeline.flatMap((e) => explicitCredential(hosts, e) ?? []);
  if (!creds.length) return [];
  const out: Evidence[] = [];
  for (const e of timeline) {
    const account = networkLogonAccount(e);
    const target = hosts.resolve(eventAsset(e));
    const time = validTime(e.timestamp);
    if (!account || !target || time === undefined || !unattributed(e)) continue;
    const id = accountId(account, e.canonical?.account?.domain);
    const fits = creds.filter(
      (x) => x.target === target && Math.abs(x.time - time) <= SERVICE_PAIR_MS && sameAccount(x.account, id),
    );
    const sources = new Set(fits.map((x) => x.source));
    if (sources.size !== 1) continue;
    const source = fits[0].source;
    out.push({
      from: source,
      to: target,
      time,
      timestamp: e.timestamp,
      kind: "explicit-credential",
      actor: account,
      note: `network logon as ${account}, explicit credentials used on ${source} (4648)`,
      eventIds: [e.id, ...fits.map((x) => x.event.id)],
      severity: fits.reduce<Severity>((s, x) => worstSeverity(s, x.event.severity), e.severity),
    });
  }
  return out;
}

function episodeHop(ev: readonly Evidence[]): DirectedLateralHop {
  const first = ev[0];
  const remote = ev.find((x) => x.kind === "remote-service");
  const logon = ev.find((x) => x.kind === "network-logon");
  const explicit = ev.find((x) => x.kind === "explicit-credential");
  const lead = remote ?? logon ?? explicit ?? first;
  const notes = [...new Set(ev.map((x) => x.note))];
  return {
    from: hostNodeId(first.from),
    to: hostNodeId(first.to),
    fromHost: first.from,
    toHost: first.to,
    fromTimestamp: first.timestamp,
    toTimestamp: first.timestamp,
    confidence: remote ? "high" : "medium",
    rule: remote
      ? "remote-service"
      : logon
        ? "network-logon"
        : explicit
          ? "explicit-credential"
          : "network-logon",
    actor: lead.actor,
    actorKind: remote ? "binary" : "account",
    basis:
      `${first.from} → ${first.to}: ${notes.slice(0, MAX_BASIS_NOTES).join("; ")}` +
      (notes.length > MAX_BASIS_NOTES ? ` (+${notes.length - MAX_BASIS_NOTES} more)` : ""),
    eventIds: [...new Set(ev.flatMap((x) => x.eventIds))].slice(0, MAX_HOP_EVENTS),
    severity: ev.reduce<Severity>((s, x) => worstSeverity(s, x.severity), "Info"),
  };
}

/**
 * Directed hops, one per ordered host pair per episode (evidence on the pair more than an hour apart
 * starts a new hop, so a later return to the same pair keeps its own time for the path stitcher).
 * `timeline` is the (windowed, upgraded) evidence; `fullTimeline` the whole upgraded forensic
 * timeline, which supplies the case's hosts and IP bindings so narrowing the window never erases a
 * source host.
 */
export function directedLateralHops(
  timeline: readonly ForensicEvent[],
  fullTimeline: readonly ForensicEvent[] = timeline,
): DirectedLateralHop[] {
  const byPair = new Map<string, Evidence[]>();
  for (const x of collectEvidence(timeline, fullTimeline)) {
    const key = `${hostNodeId(x.from)}>${hostNodeId(x.to)}`;
    byPair.set(key, [...(byPair.get(key) ?? []), x]);
  }
  const hops: DirectedLateralHop[] = [];
  for (const ev of byPair.values()) {
    const sorted = [...ev].sort((a, b) => a.time - b.time);
    let episode: Evidence[] = [];
    for (const x of sorted) {
      if (episode.length && x.time - episode[episode.length - 1].time > EPISODE_GAP_MS) {
        if (episode.some((y) => y.kind !== "corroboration")) hops.push(episodeHop(episode));
        episode = [];
      }
      episode.push(x);
    }
    if (episode.some((y) => y.kind !== "corroboration")) hops.push(episodeHop(episode));
  }
  return hops.sort(
    (a, b) =>
      timeOf(a.toTimestamp) - timeOf(b.toTimestamp) ||
      a.from.localeCompare(b.from) ||
      a.to.localeCompare(b.to),
  );
}

/** One entry per ordered host pair, every episode folded in — the evidence graph's directed edge. */
export function directedLateralPairs(hops: readonly DirectedLateralHop[]): DirectedLateralHop[] {
  const byPair = new Map<string, DirectedLateralHop>();
  for (const h of hops) {
    const key = `${h.from}>${h.to}`;
    const seen = byPair.get(key);
    if (!seen) {
      byPair.set(key, { ...h, eventIds: [...h.eventIds] });
      continue;
    }
    const better = h.confidence === "high" && seen.confidence !== "high";
    byPair.set(key, {
      ...(better ? h : seen),
      eventIds: [...new Set([...seen.eventIds, ...h.eventIds])].slice(0, MAX_HOP_EVENTS),
      severity: worstSeverity(seen.severity, h.severity),
      fromTimestamp: seen.fromTimestamp,
      toTimestamp: seen.toTimestamp,
    });
  }
  return [...byPair.values()];
}
