// The AWS sweeps a single CloudTrail row cannot show, counted over the raw records of one upload or
// one live collection (awsTrailSummaries.ts):
//
//   refused actions — one identity is refused on many DIFFERENT actions within ten minutes: someone
//     finding out what a credential may do. One refusal is an everyday event, and so is one job
//     retrying the same refused call, so repeats of one action count once;
//   identity checks — one address asks "who am I" (sts GetCallerIdentity) as many different
//     identities within ten minutes: someone testing a set of collected credentials;
//   role guessing — one identity is refused on many different ROLES within ten minutes;
//   startup data — one identity reads the startup data (user data) of many servers within ten minutes;
//   secret reads — one identity reads many different secrets within an hour.
//
// The first two patterns are described in ThreatDefence/agentic-attack-detections (MIT, see NOTICE); the
// thresholds, the exclusions and the code are this project's own.
//
// What is left out, or graded Low, so that ordinary work stays quiet:
//   - a call an AWS service made, for itself or on a caller's behalf, is not counted;
//   - a caller the record does not identify, and a record with no real address, are not counted:
//     they would pool strangers into one "identity" or one "address";
//   - a sweep that needs AWS web console calls to reach the threshold is Low: one console page asks
//     for many things at once, and a user with few rights is refused on most of them;
//   - a startup-data or secret-read sweep that needs Terraform's calls to reach the limit is Low;
//   - one role NAME tried in many accounts is one role: an administrator's script does that;
//   - an identity-check sweep that needs calls from Terraform, or from the bare Go client that EKS
//     and Vault use to check a login somebody else signed, is Low. The user agent is the caller's own
//     text, so the row is lowered and says why; it is never dropped.
//
// Who is ONE identity: a role is one across its sessions, because a thief can start a new session at
// will and a fleet shares one role. An IAM Identity Center (SSO) role is the exception: its session
// is a person, and a team shares the role. For the identity checks the same role NAME in several
// accounts is also one, because an administrator's script walks one role over every account.
//
// A refused AssumeRole is one refused ACTION however many roles were tried; the roles are counted by
// their own kind. AWS leaves the request out of that record, so the role is read from the message.
// AWS logs one GetSecretValue for each secret of a batch read, so the batch call itself is not counted.
//
// Memory: at most one small entry per record, and the callers bound the records (a file past
// CLOUD_STREAM_MIN_BYTES is streamed into a window of SUMMARY_RECORDS_MAX).

import { createHash } from "node:crypto";
import type { Severity } from "./stateTypes.js";
import { boundedAggKey, boundedTextTo } from "./aggKey.js";
import { createCanonicalEvent } from "./canonicalEvent.js";
import { shownUserAgent, terraformClaimed } from "./awsClientHint.js";
import { isDenial } from "./awsEnumerationBurst.js";
import { readAwsIdentity, type AwsIdentity } from "./awsIdentity.js";
import { awsPrincipal } from "./awsIocCandidates.js";
import { SWEEP_KINDS, SWEEPS, type SweepKind } from "./awsSweepKinds.js";
import { breakHashRuns, showToken } from "./recordIdentity.js";
import { cleanIp, getCI, isObject, normalizeTime, str, type MappedEvent } from "./siemImport.js";
import { scopeNoun, UPLOAD_SCOPE, type SummaryScope } from "./summaryScope.js";

type Row = Record<string, unknown>;

export {
  CHECKED_IDENTITIES_MIN,
  GUESSED_ROLES_MIN,
  READ_SECRETS_MIN,
  REFUSED_ACTIONS_MIN,
  STARTUP_SERVERS_MIN,
} from "./awsSweepKinds.js";

/** Sweeps closer together than this are one, reported once. */
const SWEEP_JOIN_MS = 10 * 60_000;
/** Rows for each kind of sweep; the rest are counted in one more row. */
export const SWEEP_ROWS_MAX = 64;
const VALUES_SHOWN = 8;
const ADDRESSES_SHOWN = 4;
const LOCATORS_MAX = 50;
const NAME_MAX = 80;
const AGENT_MAX = 60;
const DESCRIPTION_MAX = 900;

const SSO_ROLE_RE = /^AWSReservedSSO_/i;
/** The Go standard library's own user agent, with no AWS SDK behind it. */
const FORWARDED_CHECK_RE = /^\[?Go-http-client\/[\d.]+\]?$/i;

/** A command line or script client: never the web console, whatever issued its credential. */
const SCRIPT_CLIENT_RE = /^\[?(?:aws-cli|boto3?|botocore)\//i;

interface Hit {
  time: number;
  index: number;
  /** What is counted: the action, the identity, the role, the server or the secret. */
  value: string;
  shown: string;
  /** An ordinary reason for this call is likely: it alone never makes the sweep Medium. */
  soft: boolean;
  address: string;
  agent: string;
  region: string;
}

interface Subject {
  /** The one who swept: the identity, or the address. */
  key: string;
  shown: string;
  account: string;
  /** The identity's full name for the structured fields; "" for an address. */
  id: string;
  hits: Hit[];
}

interface Sweep {
  kind: SweepKind;
  subject: Subject;
  hits: Hit[];
  strong: boolean;
}

const show = (text: string, max = NAME_MAX): string => boundedTextTo(breakHashRuns(showToken(text)), max);
const lastOfArn = (arn: string): string => arn.slice(arn.lastIndexOf(":") + 1);
const plural = (n: number, one: string, many = `${one}s`): string => `${n} ${n === 1 ? one : many}`;

interface Who {
  /** One identity in one account. */
  key: string;
  /** The same identity with a role's account and path left out. */
  acrossAccounts: string;
  shown: string;
  account: string;
  /** The ARN when the record has one. */
  id: string;
}

/** The role behind a session, from the session's issuer or, without one, from the session's own ARN. */
function roleNameOf(who: AwsIdentity): string {
  const issuer = who.issuer?.arn ?? "";
  return (
    issuer.slice(issuer.lastIndexOf("/") + 1) ||
    who.issuer?.userName ||
    (/:assumed-role\/([^/]+)\//.exec(who.arn)?.[1] ?? "")
  );
}

function identityOf(who: AwsIdentity, principalId: string): Who | null {
  if (who.kind === "AWSService" || who.invokedBy) return null;
  const account = who.accounts.caller;
  const role = who.kind === "AssumedRole" ? roleNameOf(who) : "";
  if (role && !SSO_ROLE_RE.test(role)) {
    const name = `role/${role}`;
    return {
      key: `${account}|${name}`.toLowerCase(),
      acrossAccounts: name.toLowerCase(),
      shown: show(name),
      account,
      id: who.issuer?.arn || who.arn || name,
    };
  }
  const id = who.arn || principalId;
  if (!id) return null;
  return { key: id.toLowerCase(), acrossAccounts: id.toLowerCase(), shown: show(lastOfArn(id)), account, id };
}

/** Distinct values inside a moving window: all of them, and those with a hit that is not soft. */
class Distinct {
  private readonly all = new Map<string, number>();
  private readonly firm = new Map<string, number>();
  move(hit: Hit, by: 1 | -1): void {
    for (const counts of hit.soft ? [this.all] : [this.all, this.firm]) {
      const n = (counts.get(hit.value) ?? 0) + by;
      if (n > 0) counts.set(hit.value, n);
      else counts.delete(hit.value);
    }
  }
  get total(): number {
    return this.all.size;
  }
  get strong(): number {
    return this.firm.size;
  }
}

/** The windows of one subject that reach `min` different values, joined into sweeps. */
function sweepsOf(kind: SweepKind, subject: Subject): Sweep[] {
  const { min, windowMs } = SWEEPS[kind];
  const hits = [...subject.hits].sort((a, b) => a.time - b.time || a.index - b.index);
  const seen = new Distinct();
  const spans: Array<{ from: number; to: number; strong: boolean }> = [];
  let from = 0;
  hits.forEach((hit, to) => {
    seen.move(hit, 1);
    for (; hit.time - hits[from].time > windowMs; from += 1) seen.move(hits[from], -1);
    if (seen.total < min) return;
    const strong = seen.strong >= min;
    const last = spans.at(-1);
    if (last && hits[from].time - hits[last.to].time <= SWEEP_JOIN_MS) {
      last.to = to;
      last.strong ||= strong;
    } else spans.push({ from, to, strong });
  });
  return spans.map((s) => ({ kind, subject, hits: hits.slice(s.from, s.to + 1), strong: s.strong }));
}

/** The distinct values in order of first appearance, some named and the rest counted. */
function named(values: readonly string[], max: number): string {
  const distinct = [...new Set(values)];
  const more = distinct.length - max;
  return distinct.slice(0, max).join(", ") + (more > 0 ? `, +${more} more` : "");
}

/** The records the row points at: the first of every counted value, then repeats while there is room. */
function cited(hits: readonly Hit[]): Hit[] {
  const firsts = new Map<string, Hit>();
  for (const h of hits) if (!firsts.has(h.value)) firsts.set(h.value, h);
  const chosen = new Set([...firsts.values()].slice(0, LOCATORS_MAX));
  for (const h of hits) {
    if (chosen.size >= LOCATORS_MAX) break;
    chosen.add(h);
  }
  return hits.filter((h) => chosen.has(h));
}

const mostUsed = (values: readonly string[]): string => {
  const counts = new Map<string, number>();
  for (const v of values) if (v) counts.set(v, (counts.get(v) ?? 0) + 1);
  return [...counts].sort((a, b) => b[1] - a[1])[0]?.[0] ?? "";
};

function headline({ kind, subject, hits }: Sweep, start: string, end: string): string {
  const { title, did, things } = SWEEPS[kind];
  const distinct = new Set(hits.map((h) => h.value)).size;
  const account = subject.account ? ` (account ${show(subject.account, 12)})` : "";
  return `${title}: ${subject.shown}${account} ${did} ${distinct} ${things} between ${start} and ${end}`;
}

function sweepRow(sweep: Sweep, scope: SummaryScope): MappedEvent {
  const { kind, subject, hits, strong } = sweep;
  const start = new Date(hits[0].time).toISOString();
  const end = new Date(hits[hits.length - 1].time).toISOString();
  const severity: Severity = strong ? "Medium" : "Low";
  const addresses = [...new Set(hits.map((h) => h.address).filter(Boolean))];
  const agent = mostUsed(hits.map((h) => h.agent));
  const words = SWEEPS[kind];
  const byIdentity = words.subject === "identity";
  const details = [
    ...(strong ? [] : [words.lowReason].filter(Boolean)),
    `${words.list}: ${named(
      hits.map((h) => h.shown),
      VALUES_SHOWN,
    )}`,
    ...(byIdentity && addresses.length ? [`from ${named(addresses, ADDRESSES_SHOWN)}`] : []),
    ...(agent ? [`client ${show(shownUserAgent(agent, AGENT_MAX), AGENT_MAX)}`] : []),
    `${plural(hits.length, "record")} of this ${scopeNoun(scope)}`,
    words.also,
  ];
  const regions = new Set(hits.map((h) => h.region));
  const identity = createHash("sha256").update(subject.key).digest("hex").slice(0, 32);
  return {
    timestamp: normalizeTime(start),
    description: boundedTextTo(`${headline(sweep, start, end)} [${details.join("; ")}]`, DESCRIPTION_MAX),
    severity,
    mitre: words.mitre,
    aggKey: boundedAggKey(`aws-sweep|${kind}|${identity}|${start}`),
    sources: ["AWS CloudTrail"],
    canonical: createCanonicalEvent({
      event: { category: "cloud", type: "aws-sweep", action: kind, outcome: "pattern" },
      ...(byIdentity ? { actor: { kind: "cloud_principal", name: subject.shown, id: subject.id } } : {}),
      ...(addresses.length === 1
        ? { network: { source: { address: addresses[0], provenance: "edge-observed" } } }
        : {}),
      cloud: {
        provider: "aws",
        ...(subject.account ? { accountId: subject.account } : {}),
        ...(regions.size === 1 && hits[0].region ? { region: hits[0].region } : {}),
      },
      time: { observed: start, normalized: normalizeTime(start) },
      evidence: {
        rawRecords: cited(hits).map((h) => ({ source: "cloudtrail", locator: `record:${h.index}` })),
      },
      producer: {
        importer: "aws-cloudtrail",
        parserVersion: "1",
        mappingVersion: "aws-sweep-v1",
        ruleVersions: ["aws-sweep-v1"],
      },
    }),
  };
}

function omittedRow(kind: SweepKind, omitted: readonly Sweep[], scope: SummaryScope): MappedEvent {
  const n = omitted.length;
  return {
    timestamp: "",
    description: `${SWEEPS[kind].title}: ${n} further ${n === 1 ? "sweep" : "sweeps"} in this ${scopeNoun(scope)} beyond the ${SWEEP_ROWS_MAX} reported, not shown`,
    severity: omitted.some((s) => s.strong) ? "Medium" : "Low",
    mitre: [],
    aggKey: `aws-sweep|${kind}|omitted|${n}`,
    sources: ["AWS CloudTrail"],
  };
}

function rowsOf(kind: SweepKind, subjects: Iterable<Subject>, scope: SummaryScope) {
  const byTime = (a: Sweep, b: Sweep): number =>
    a.hits[0].time - b.hits[0].time || a.subject.key.localeCompare(b.subject.key);
  const ranked = [...subjects]
    .flatMap((s) => sweepsOf(kind, s))
    .sort((a, b) => Number(b.strong) - Number(a.strong) || byTime(a, b));
  const omitted = ranked.slice(SWEEP_ROWS_MAX);
  return [
    ...ranked
      .slice(0, SWEEP_ROWS_MAX)
      .sort(byTime)
      .map((s) => sweepRow(s, scope)),
    ...(omitted.length ? [omittedRow(kind, omitted, scope)] : []),
  ];
}

/**
 * CloudTrail marks every call of a console SESSION, also one a script made with that session's
 * credential. `tlsDetails` is on the record only when the caller's own client reached the AWS
 * endpoint; the console's calls go through its proxy and have none.
 */
function outsideConsole(rec: Row, agent: string): boolean {
  const tls = getCI(rec, "tlsDetails");
  return (isObject(tls) && Object.keys(tls).length > 0) || SCRIPT_CLIENT_RE.test(agent);
}

function add(subjects: Map<string, Subject>, subject: Omit<Subject, "hits">, hit: Hit): void {
  const held = subjects.get(subject.key);
  if (held) held.hits.push(hit);
  else subjects.set(subject.key, { ...subject, hits: [hit] });
}

/** The most rows awsSweeps can return: every kind full, each with its "not shown" row. */
export const AWS_SWEEPS_MAX = SWEEP_KINDS.length * (SWEEP_ROWS_MAX + 1);

/** One record's part in one kind of sweep. */
interface Counted {
  kind: SweepKind;
  value: string;
  shown: string;
  soft: boolean;
}

const ROLE_IN_MESSAGE_RE = /\bon resource: (arn:[\w-]+:iam::\d{12}:role\/[^\s"',]+)/i;

/** The name of the role a refused AssumeRole asked for, "" when the record does not say. */
function guessedRole(rec: Row, request: Row): string {
  const arn = str(getCI(request, "roleArn")) || ROLE_IN_MESSAGE_RE.exec(str(getCI(rec, "errorMessage")))?.[1];
  return arn && arn.includes(":role/") ? arn.slice(arn.lastIndexOf("/") + 1) : "";
}

/**
 * One secret: its account, region and name. An ARN states all three, with six random characters after
 * the name; a bare name is a secret of the record's own account and region.
 */
function secretOf(id: string, rec: Row): { key: string; name: string } {
  const arn = /^arn:[^:]*:secretsmanager:([^:]*):([^:]*):secret:(.+)$/i.exec(id);
  const region = arn?.[1] || str(getCI(rec, "awsRegion")).trim();
  const account = arn?.[2] || str(getCI(rec, "recipientAccountId")).trim();
  const name = arn ? arn[3].replace(/-[A-Za-z0-9]{6}$/, "") : id;
  return { key: name && `${account}|${region}|${name}`, name };
}

/** What a caller who was let through read that the later kinds count. */
function readCall(rec: Row, service: string, action: string, request: Row, agent: string): Counted[] {
  const soft = terraformClaimed(agent);
  if (service === "ec2" && action === "describeinstanceattribute") {
    const server = str(getCI(request, "instanceId")).trim();
    if (!server || str(getCI(request, "attribute")).toLowerCase() !== "userdata") return [];
    return [{ kind: "startup-data", value: server.toLowerCase(), shown: show(server), soft }];
  }
  if (service === "secretsmanager" && action === "getsecretvalue") {
    const { key, name } = secretOf(str(getCI(request, "secretId")).trim(), rec);
    return key ? [{ kind: "secret-reads", value: key, shown: show(name), soft }] : [];
  }
  return [];
}

function refusedCall(
  rec: Row,
  service: string,
  name: string,
  request: Row,
  agent: string,
  identity: AwsIdentity,
): Counted[] {
  const role = service === "sts" && name.toLowerCase() === "assumerole" ? guessedRole(rec, request) : "";
  return [
    {
      kind: "refused-actions",
      value: `${service}|${name.toLowerCase()}`,
      shown: show(`${service} ${name}`),
      soft: identity.session.fromConsole && !outsideConsole(rec, agent),
    },
    ...(role
      ? [{ kind: "role-guessing" as const, value: role.toLowerCase(), shown: show(role), soft: false }]
      : []),
  ];
}

/** The sweep rows of one upload or collection, kind by kind in the order of SWEEP_KINDS. */
export function awsSweeps(records: readonly Row[], scope: SummaryScope = UPLOAD_SCOPE): MappedEvent[] {
  const subjects = new Map(SWEEP_KINDS.map((kind) => [kind, new Map<string, Subject>()]));
  records.forEach((rec, index) => {
    const name = str(getCI(rec, "eventName")).trim();
    const service = str(getCI(rec, "eventSource"))
      .trim()
      .toLowerCase()
      .replace(/\.amazonaws\.com$/, "");
    if (!name || !service) return;
    const error = str(getCI(rec, "errorCode"));
    const agent = str(getCI(rec, "userAgent")).trim();
    const checking = service === "sts" && name.toLowerCase() === "getcalleridentity";
    const denied = isDenial(error);
    const asked = getCI(rec, "requestParameters");
    const request = isObject(asked) ? asked : {};
    const reads = error ? [] : readCall(rec, service, name.toLowerCase(), request, agent);
    if (!denied && !checking && !reads.length) return;
    const time = Date.parse(normalizeTime(str(getCI(rec, "eventTime"))));
    const identity = readAwsIdentity(rec);
    const who = Number.isFinite(time)
      ? identityOf(identity, awsPrincipal(getCI(rec, "userIdentity")).id ?? "")
      : null;
    if (!who) return;
    const address = cleanIp(str(getCI(rec, "sourceIPAddress")));
    const seen = { time, index, address, agent, region: str(getCI(rec, "awsRegion")).trim() };
    const counted = [...reads, ...(denied ? refusedCall(rec, service, name, request, agent, identity) : [])];
    for (const { kind, ...hit } of counted) add(subjects.get(kind)!, who, { ...seen, ...hit });
    if (checking && address)
      add(
        subjects.get("identity-checks")!,
        { key: address, shown: address, account: "", id: "" },
        {
          ...seen,
          value: who.acrossAccounts,
          shown: who.shown,
          soft: FORWARDED_CHECK_RE.test(agent) || terraformClaimed(agent),
        },
      );
  });
  return SWEEP_KINDS.flatMap((kind) => rowsOf(kind, subjects.get(kind)!.values(), scope));
}
