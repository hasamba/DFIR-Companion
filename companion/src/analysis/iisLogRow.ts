// One IIS W3C request → one web-request row. The row reads like a combined-log row and is built from
// the same shared pieces (the request inspector, the secret-spill rules, the target and status words,
// the `canonical.web` shape), as appGatewayAccess.ts is. The file is read by iisLogRead.ts.
//
// What IIS records that Apache's format does not, and what the row does with it:
//   - The detailed status (404.15, 401.1) is shown and is part of the row's identity.
//   - A 401 that only asks the client to sign in is Info. Windows sign-in starts every session with
//     one or two of them, so grading them Low, as a refusal, would fill the timeline with ordinary use.
//   - `X-Forwarded-For`, a custom column, names the client behind a gateway. The client or any proxy
//     can write it, so it is shown and keeps rows apart, and is never the source address or an
//     indicator. Its port changes with every connection and is dropped.
//   - The server's own name is the row's host.
//   - Byte counts: the size of an answer to a GET is shown and kept apart, as in a combined log. Any
//     other size is left out, or hundreds of uploads to one page would be hundreds of rows.
//   - The Cookie column holds live session secrets: it is never shown, keyed or made an indicator.
//
// Every value a client wrote is shown through showToken and bounded before it reaches a row.

import { isIP } from "node:net";
import { boundedAggKey } from "./aggKey.js";
import { createCanonicalEvent } from "./canonicalEvent.js";
import type { IisRequest } from "./iisLogRead.js";
import { breakHashRuns, identityMark, keyDigest } from "./recordIdentity.js";
import { secretFamilyRow, type SecretRows } from "./secretRowVariants.js";
import { secretSpillSignal } from "./secretSpillRules.js";
import { applySigmaMatches, sigmaMatchesFor, type SigmaGradingSnapshot } from "./sigmaImportGrade.js";
import type { SigmaRuleRef } from "./sigmaRuleSet.js";
import {
  buildWebSigmaRecord,
  webSigmaMayGrade,
  WEB_VETO_NOTE,
  type NotRecordedField,
} from "./sigmaWebRecord.js";
import { addIoc, oneLine, type MappedEvent, type SiemIoc } from "./siemImport.js";
import { worstSeverity as worst, type Severity } from "./stateTypes.js";
import type { AttackMeta } from "./webAttackVariants.js";
import { packTags, readSize, readTarget, showToken, statusWords } from "./webRecordFields.js";
import { inspectRequestFields } from "./webRequestDecode.js";
import { fitShownSlots } from "./webShownMatch.js";

export const IIS_SIGMA_SOURCE = "web-server";

export interface IisRowContext {
  /** The importer id and source label of the web access log importer, whose rows these are. */
  importer: string;
  source: string;
  sigma?: SigmaGradingSnapshot;
  onSigmaMatch?: () => void;
  /** One import's count of the different keys a client sent to a page (#4146). */
  secretRows?: SecretRows;
}

const METHOD_MAX = 24;
const TARGET_SHOWN = 260;
const SHORT_SHOWN = 80;
const ATTACK_SHOWN = 120;
const FORWARDED_SHOWN = 90;
const FORWARDED_MAX = 4; // addresses of one chain that are shown
// A conventional User-Agent opens with a Product/Version token (combinedLogImport.ts UA_PRODUCT).
const UA_PRODUCT = /^[A-Za-z][\w.-]*\/[\w.]/;
const FORWARDED_COLUMNS = ["x-forwarded-for", "cs(x-forwarded-for)"] as const;
/** SEC_E_NO_CREDENTIALS: the first leg of a Windows sign-in, before any password was sent. */
const NO_CREDENTIALS_YET = "2148074254";
// Beside it: access denied (5), or no error, as `401.2` logs for a first request without a sign-in.
const FIRST_REQUEST_WIN32: ReadonlySet<string> = new Set(["0", "5"]);

const logged = (v: string | undefined): string => (v === undefined || v === "-" ? "" : v);
const spaced = (v: string): string => v.replace(/\+/g, " ");
const clip = (v: string, max: number): string => (v.length <= max ? v : `${v.slice(0, max - 1)}…`);

/** The request target. IIS logs the path decoded, so a `?` inside a name is put back as `%3F`. */
function targetOf(r: IisRequest): string {
  const stem = (r.get("cs-uri-stem") ?? "").replace(/\?/g, "%3F");
  const query = logged(r.get("cs-uri-query"));
  return query ? `${stem}?${query}` : stem;
}

/** One forwarded hop without its port: `198.51.100.7:50001`, `[2001:db8::9]:443`, or as written. */
function hopAddress(hop: string): string {
  const bracketed = /^\[([^\]]+)\](?::\d+)?$/.exec(hop)?.[1];
  const v4 = /^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/.exec(hop)?.[1];
  const address = bracketed ?? v4 ?? hop;
  return isIP(address) ? address.toLowerCase() : hop;
}

function forwardedFor(r: IisRequest): { words: string; key: string } {
  const raw = FORWARDED_COLUMNS.map((c) => logged(r.get(c))).find(Boolean) ?? "";
  const hops = raw
    .split(/[,+]+/)
    .map((h) => h.trim())
    .filter(Boolean)
    .map(hopAddress);
  if (!hops.length) return { words: "", key: "" };
  const more = hops.length - FORWARDED_MAX;
  const shown = clip(breakHashRuns(showToken(hops.slice(0, FORWARDED_MAX).join(", "))), FORWARDED_SHOWN);
  return {
    words: `X-Forwarded-For ${shown}${more > 0 ? ` and ${more} more` : ""}, written by the client or a proxy`,
    key: `|xff:${keyDigest(hops.join("|"))}`,
  };
}

/**
 * A 401 that is a step of the sign-in itself: `401.2` answers the first, anonymous request (win32 5 or
 * 2148074254) and win32 2148074254 asks the client to go on. A rejected account is 401.1 with its own
 * win32 code.
 */
function isSignInChallenge(r: IisRequest, status: number): boolean {
  if (status !== 401 || logged(r.get("cs-username"))) return false;
  const win32 = r.get("sc-win32-status");
  if (win32 === NO_CREDENTIALS_YET) return true;
  return r.get("sc-substatus") === "2" && (win32 === undefined || FIRST_REQUEST_WIN32.has(win32));
}

function baseSeverity(status: number, challenge: boolean): Severity {
  if (challenge) return "Info";
  return status === 401 || status === 403 || status === 407 ? "Low" : "Info";
}

interface SigmaParts {
  method: string;
  target: string;
  referer: string;
  ua: string;
  user: string;
  host: string;
  client: string;
  status: number;
  clipped: ReadonlySet<string>;
}

/** The rules' view of a request. A column this log never had is unknown to them, never empty. */
function sigmaMatches(r: IisRequest, p: SigmaParts, snapshot: SigmaGradingSnapshot): readonly SigmaRuleRef[] {
  const hasReferer = r.get("cs(referer)") !== undefined || r.get("cs(referrer)") !== undefined;
  const notRecorded: NotRecordedField[] = [
    ...(hasReferer ? [] : (["referer"] as const)),
    ...(r.get("cs-username") === undefined ? (["user"] as const) : []),
  ];
  const record = buildWebSigmaRecord({ ...p, notRecorded }, "webserver");
  const missing = [
    ...(r.get("cs(user-agent)") === undefined ? ["cs-user-agent"] : []),
    ...(r.get("cs-uri-query") === undefined ? ["cs-uri-query"] : []),
    ...(r.get("cs-host") === undefined ? ["cs-host"] : []),
    ...(r.get("c-ip") === undefined ? ["c-ip"] : []),
    ...(r.get("sc-status") === undefined ? ["sc-status"] : []),
  ];
  const known = Array.isArray(record.__sigmaIncomplete) ? (record.__sigmaIncomplete as string[]) : [];
  const incomplete = [...new Set([...known, ...missing])];
  return sigmaMatchesFor(
    snapshot,
    IIS_SIGMA_SOURCE,
    incomplete.length ? { ...record, __sigmaIncomplete: incomplete } : record,
  );
}

/** Map one request, collecting its indicators. `meta` receives what the per-path row bound needs. */
export function mapIisRequest(
  r: IisRequest,
  sink: Map<string, SiemIoc>,
  meta: Map<MappedEvent, AttackMeta>,
  ctx: IisRowContext,
): MappedEvent {
  const status = Number(/^\d{3}$/.exec(r.get("sc-status") ?? "")?.[0] ?? 0);
  const method = clip(showToken(r.get("cs-method") ?? "-"), METHOD_MAX);
  const raw = {
    target: targetOf(r),
    referer: r.get("cs(referer)") ?? r.get("cs(referrer)") ?? "-",
    ua: spaced(r.get("cs(user-agent)") ?? "-"),
  };
  const { inspection: attack, fields, decodedTarget, decodedReferer } = inspectRequestFields(raw);
  const target = fields.target;
  const referer = logged(fields.referer);
  const ua = logged(fields.ua);
  const user = logged(r.get("cs-username"));
  const address = r.get("c-ip") ?? "";
  const client = isIP(address) ? address : "";
  const reading = readTarget(method, target);
  // The Host header is the client's claim: shown and keyed only when it is a real host name.
  const host = readTarget("GET", `http://${logged(r.get("cs-host")).slice(0, 200)}/`).host;
  const server = clip(showToken(logged(r.get("s-computername"))), SHORT_SHOWN);
  const site = clip(showToken(logged(r.get("s-sitename"))), SHORT_SHOWN);
  const serverIp = r.get("s-ip") ?? "";
  const serverAddress = isIP(serverIp) ? serverIp : "";
  const serverPort = /^\d{1,5}$/.exec(r.get("s-port") ?? "")?.[0] ?? "";
  const subStatus = /^\d{1,4}$/.exec(r.get("sc-substatus") ?? "")?.[0] ?? "";
  const size = method === "GET" ? (/^\d{1,15}$/.exec(r.get("sc-bytes") ?? "")?.[0] ?? "") : "";
  const challenge = isSignInChallenge(r, status);
  const forwarded = forwardedFor(r);

  // Indicators, by the combined log's rules: the Referer's named host, a Referer carrying a query, and
  // a User-Agent no real program sends. The site's own Host name is none.
  const refHost = referer ? readTarget("GET", referer).host : "";
  if (refHost && refHost !== host && !refHost.startsWith("[") && !isIP(refHost))
    addIoc(sink, "domain", refHost);
  if (/^https?:\/\//i.test(referer) && referer.includes("?")) addIoc(sink, "url", referer);
  if (ua && !UA_PRODUCT.test(ua)) addIoc(sink, "other", ua.slice(0, 400));

  const spill = secretSpillSignal(`${target} ${referer} ${decodedTarget} ${decodedReferer}`);
  const severity =
    attack || spill ? worst(baseSeverity(status, challenge), "Medium") : baseSeverity(status, challenge);
  const mitre = [...new Set([...(spill?.mitre ?? []), ...(attack ? ["T1190"] : [])])];

  // Bounded and server-written parts first; the path, which the client writes, last and framed with its
  // length (aggKey.ts). What makes a row a VARIANT of its path is bounded by boundRecordVariants.
  const path = target.split("?")[0];
  const requestKey = [
    `iis|${method}|${status}.${subStatus}|z${size}|${client}|${host}`,
    `${server}|${site}|${serverAddress}|${serverPort}|${challenge ? "challenge" : ""}`,
  ]
    .join("|")
    .toLowerCase();
  const pathKey = `|p${path.length}:${path}`;
  // Two different keys in the query are two rows, up to a limit (#4146).
  const secret = (ctx.secretRows ?? secretFamilyRow)(requestKey + pathKey, spill);
  const prefix = `${requestKey}|spill:${secret.segment}`;
  // Two forwarded clients sending one payload stay two rows; the bound counts the pair as one variant.
  const attackKey = attack ? `|attack:${attack.families.join(",")}:${attack.digest}` : "";
  const variant = `${attackKey}${forwarded.key}`;
  const fullKey = `${prefix}${variant}${pathKey}`;

  const lead = attack
    ? [
        `web-attack: ${clip(attack.labels.join(","), ATTACK_SHOWN)}`,
        `match: ${clip(fitShownSlots(attack.shown, ATTACK_SHOWN), ATTACK_SHOWN)}`,
      ]
    : [];
  const facts = [
    secret.words,
    subStatus && subStatus !== "0" ? `IIS ${status}.${subStatus}` : "",
    challenge ? "sign-in challenge, no user name was logged" : "",
    statusWords(status),
    readSize(method, status, size),
    reading.words,
  ].filter(Boolean);
  const tagged = (words: readonly string[]): string => words.map((w) => ` [${showToken(w)}]`).join("");
  const shown = {
    target: clip(showToken(target), TARGET_SHOWN),
    referer: clip(showToken(referer), SHORT_SHOWN),
    ua: clip(showToken(ua), SHORT_SHOWN),
    user: clip(showToken(user), SHORT_SHOWN),
  };
  // Shown text that is not the whole record ends in a mark of its key: two rows never read the same.
  const lossy =
    !!forwarded.key ||
    !!attack ||
    shown.target !== target ||
    shown.referer !== referer ||
    shown.ua !== ua ||
    shown.user !== user;
  const description =
    oneLine(
      `${tagged(lead)} ${method} ${shown.target} -> ${status || "-"}${size ? ` (${size}b with headers)` : ""}` +
        `${tagged(forwarded.words ? [...facts, forwarded.words] : facts)}${shown.user ? ` [${shown.user}]` : ""}${host ? ` (host ${clip(host, SHORT_SHOWN)})` : ""}` +
        `${serverAddress ? ` (server ${serverAddress}${serverPort ? ` port ${serverPort}` : ""})` : ""}${site ? ` (site ${site})` : ""}${shown.referer ? ` (ref ${shown.referer})` : ""}` +
        `${shown.ua ? ` (ua ${shown.ua})` : ""}`,
    ).trim() + (lossy ? identityMark(fullKey) : "");

  const port = Number(serverPort);
  const destination = {
    ...(serverAddress ? { address: serverAddress } : {}),
    ...(port > 0 && port <= 65535 ? { port } : {}),
  };
  const built: MappedEvent = {
    timestamp: r.time,
    description,
    severity,
    mitre,
    aggKey: boundedAggKey(fullKey),
    sources: [ctx.source],
    ...(client ? { srcIp: client } : {}),
    ...(server ? { asset: server } : {}),
    canonical: createCanonicalEvent({
      event: { category: "network", type: "web-request" },
      network: {
        ...(client ? { source: { address: client, provenance: "edge-observed" as const } } : {}),
        ...(Object.keys(destination).length ? { destination } : {}),
      },
      // The account IIS itself verified (Windows, Basic or certificate sign-in), as `%u` is for Apache.
      ...(user ? { account: { name: user } } : {}),
      web: {
        method,
        ...(host ? { host } : {}),
        target: target.slice(0, 2048),
        targetForm: reading.form,
        ...(status ? { statusCode: status } : {}),
        responseState: status ? "recorded" : "not recorded",
        // No responseBodyLen: IIS's sc-bytes counts the headers too, so it proves no body was sent.
        bodies: [],
        bodiesTotal: 0,
        records: 1,
      },
      time: { observed: `${r.get("date") ?? ""} ${r.get("time") ?? ""}`.trim(), normalized: r.time },
      evidence: { rawRecords: [{ source: "iis-w3c-log", locator: `line:${r.lineNumber}` }] },
      producer: { importer: ctx.importer, parserVersion: "1", mappingVersion: "iis-w3c-v1" },
    }),
  };

  const refs = ctx.sigma
    ? sigmaMatches(
        r,
        {
          method,
          target,
          referer: fields.referer,
          ua: fields.ua,
          user,
          host,
          client,
          status,
          clipped: new Set((["target", "referer", "ua"] as const).filter((k) => fields[k] !== raw[k])),
        },
        ctx.sigma,
      )
    : [];
  if (refs.length) ctx.onSigmaMatch?.();
  const event = ctx.sigma
    ? applySigmaMatches(built, [...refs], ctx.sigma, undefined, {
        mayGrade: webSigmaMayGrade(IIS_SIGMA_SOURCE, status),
        note: WEB_VETO_NOTE,
      })
    : built;
  if (variant)
    meta.set(event, {
      base: `${requestKey}${spill ? "|spill" : ""}${pathKey}`, // one bound for every key on the page (#4146)
      prefix,
      path: pathKey,
      families: [...(attack?.families ?? []), ...refs.map((ref) => `sigma ${ref.title}`)],
      digest: `${secret.segment}|${variant}`,
      hasAttack: Boolean(attack),
      overflowTail: `${method} ${clip(showToken(path), TARGET_SHOWN)} -> ${status || "-"}${packTags(facts, ATTACK_SHOWN)}`,
    });
  return event;
}
