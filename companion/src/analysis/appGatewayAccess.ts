// One Azure Application Gateway ACCESS record → one web-request row (#3692). The gateway is the
// internet-facing web server here, so the row reads like a combined-log row (combinedLogImport.ts)
// and uses the same shared pieces: the request inspector (web-attack families on the decoded target
// and the User-Agent), the secret-spill rules, the RFC 9112 target reading, the status words and the
// `canonical.web` shape. It is not the combined-log mapper itself — that one is bound to its line
// grammar.
//
// Sigma (#3719): with a snapshot, an access row is graded by the bundled web-SERVER pack (the gateway
// fronts the application, so the proxy pack never applies) under the same status veto as the
// combined log: a match on a request not answered 2xx/3xx only tags, unless the rule is a web-shell
// rule or tests the status itself. The gateway never logs a Referer or an authenticated user, so
// those fields are UNKNOWN to the rules, never absent (sigmaWebRecord.ts notRecorded) — a rule that
// needs their value, or their absence, cannot match here. Connection rows and WAF rows are not graded.
//
// Grading: raw web telemetry is Info; an access-denied response (401/403/407) is Low; an inspector
// hit or a secret in the URL is Medium (T1190). The WAF verdict of the SAME transaction, when the
// upload holds the WAF rows too (appGatewayJoin.ts), is shown on the row and is part of its identity;
// a request the WAF matched with an attack rule, did not block, and that was answered 2xx is High —
// the gateway passed an attack-shaped request to the application and it answered successfully. It
// does not prove the attack worked; the row says what was observed.
//
// Across uploads (#3718): every web-request row carries its transaction key in an `agwAccess` block
// (canonicalAgwJoin.ts). A verdict the seed brought (WAF rows of a separate upload) grades the row
// and keys it exactly as an in-upload verdict, plus a mark so it never folds with an in-upload one,
// but its words stay out of the description: the description holds only what this file says, so the
// Sigma re-grade's re-parse of this one file still pairs with it. The note that states the seeded
// verdict is written once the row's members are known (appGatewayFold.ts).
//
// Every client-written value (target, User-Agent, Host header) is shown through showToken and bounded
// before it reaches a row. The client address is the gateway's immediate TCP peer — edge-observed,
// the same trust as the combined log's first field.

import { isIP } from "node:net";
import { worstSeverity as worst, type Severity } from "./stateTypes.js";
import { addIoc, cleanIp, oneLine, type MappedEvent, type SiemIoc } from "./siemImport.js";
import { boundedAggKey, boundedTextTo } from "./aggKey.js";
import { inspectRequestFields } from "./webRequestDecode.js";
import { readSize, readTarget, showToken, statusWords } from "./webRecordFields.js";
import { createAttackRows, type AttackRows } from "./webAttackVariants.js";
import { secretFamilyRow, type SecretRows } from "./secretRowVariants.js";
import { secretSpillSignal } from "./secretSpillRules.js";
import { createCanonicalEvent } from "./canonicalEvent.js";
import { agwGateway, agwTime, field, type AgwFields } from "./appGatewayRecord.js";
import { agwJoinKey, verdictWords, type AgwJoin } from "./appGatewayJoin.js";
import { AGW_GATEWAY_LEN, AGW_TXN_LEN, type AgwAccessBlock } from "./canonicalAgwJoin.js";
import { applySigmaMatches, sigmaMatchesFor, type SigmaGradingSnapshot } from "./sigmaImportGrade.js";
import { splitSigmaOverlay } from "./sigmaOverlay.js";
import { buildWebSigmaRecord, webSigmaMayGrade, WEB_VETO_NOTE } from "./sigmaWebRecord.js";
import { AGW_ACCESS_SOURCE } from "./appGatewaySources.js";

export { AGW_ACCESS_SOURCE };
const DESCRIPTION_MAX = 600;
// The least of the description a Sigma head may leave room for (a digest is 17 characters).
const DESCRIPTION_MIN_ROOM = 64;
const MESSAGE_MAX = 2000;
// A conventional User-Agent opens with a Product/Version token (combinedLogImport.ts UA_PRODUCT).
const UA_PRODUCT = /^[A-Za-z][\w.-]*\/[\w.]/;

const bounded = (text: string, max: number): string => boundedTextTo(oneLine(text), max);

/** The target the client sent: the original URI with its arguments, else the URI plus its query. */
export function clientTarget(f: AgwFields): string {
  const original = field(f, "originalrequesturiwithargs");
  if (original) return original;
  const uri = field(f, "requesturi");
  const query = field(f, "requestquery");
  if (!query) return uri;
  return `${uri}${uri.includes("?") ? "&" : "?"}${query}`;
}

const isSuccess = (status: number): boolean => status >= 200 && status < 300;

/** The record's gateway and transaction id for the envelope blocks, or null when they cannot join. */
export function agwBlockIds(f: AgwFields): { gateway: string; txn: string } | null {
  const gateway = agwGateway(f);
  const txn = field(f, "transactionid").toLowerCase();
  if (!gateway || !txn || gateway.length > AGW_GATEWAY_LEN || txn.length > AGW_TXN_LEN) return null;
  return { gateway, txn };
}

function baseSeverity(status: number): Severity {
  return status === 401 || status === 403 || status === 407 ? "Low" : "Info";
}

/** Gateway-side facts for the row's detail: routing, backend answer, rewrite, error, mode. */
function detail(f: AgwFields, target: string, verdict: string): string {
  const rewritten = field(f, "requesturi");
  const parts = [
    verdict && `WAF verdict for this transaction: ${verdict}`,
    rewritten && target && !target.startsWith(rewritten) && `rewritten to ${showToken(rewritten)}`,
    field(f, "serverrouted") && `backend ${field(f, "serverrouted")}`,
    field(f, "serverstatus") && `backend status ${field(f, "serverstatus")}`,
    field(f, "errorinfo") &&
      field(f, "errorinfo") !== "ERRORINFO_NO_ERROR" &&
      `error ${field(f, "errorinfo")}`,
    field(f, "listenername") && `listener ${field(f, "listenername")}`,
    field(f, "rulename") && `rule ${field(f, "rulename")}`,
    field(f, "wafmode") && `WAF mode ${field(f, "wafmode")}`,
    field(f, "transactionid") && `transaction ${field(f, "transactionid")}`,
    agwGateway(f) && `gateway ${agwGateway(f)}`,
  ];
  return bounded(parts.filter(Boolean).join("; "), MESSAGE_MAX);
}

/** The logged HTTP status, or 0 when absent or not a positive integer — a negative one fails the canonical schema (#3864). */
function agwStatus(f: AgwFields): number {
  const parsed = Math.trunc(Number(field(f, "httpstatus")));
  return Number.isFinite(parsed) && parsed > 0 ? parsed : 0;
}

/** A record with no request line: a TLS or connection failure the gateway logged. Info, no HTTP claim. */
function connectionRow(f: AgwFields, client: string, status: number, index: number): MappedEvent {
  const error = field(f, "errorinfo");
  const description = bounded(
    `App Gateway connection without a request line${client ? ` from ${client}` : ""}` +
      `${status ? ` (status ${status})` : ""}${error ? ` [${showToken(error)}]` : ""}`,
    DESCRIPTION_MAX,
  );
  return {
    timestamp: agwTime(f),
    description,
    severity: "Info",
    mitre: [],
    aggKey: boundedAggKey(`agw|conn|${status}|${client}|${error}`.toLowerCase()),
    sources: [AGW_ACCESS_SOURCE],
    ...(client ? { srcIp: client } : {}),
    message: detail(f, "", ""),
    sourceRecordId: `record:${index}`,
  };
}

/** The Sigma log source that grades every access row: the gateway is the internet-facing web server. */
const SIGMA_SOURCE = "web-server";

/** What the request inspector kept of the request, for the Sigma record. */
interface SigmaRequest {
  method: string;
  target: string;
  ua: string;
  host: string;
  client: string;
  status: number;
  /** Which of target / ua the inspector clipped. */
  clipped: ReadonlySet<string>;
}

/**
 * The row graded by the snapshot's web-server rules, under the web status veto. The token is stamped
 * even with no match. A matched row's key gains `|sigma:<ids>`, so it is re-bounded with the ids
 * inside its identity — a matched request never folds into an unmatched sibling on the same path.
 */
function gradeWithSigma(row: MappedEvent, req: SigmaRequest, snapshot: SigmaGradingSnapshot): MappedEvent {
  const record = buildWebSigmaRecord(
    { ...req, referer: "", user: "", notRecorded: ["referer", "user"] },
    "webserver",
  );
  const refs = sigmaMatchesFor(snapshot, SIGMA_SOURCE, record);
  const graded = applySigmaMatches(row, refs, snapshot, undefined, {
    mayGrade: webSigmaMayGrade(SIGMA_SOURCE, req.status),
    note: WEB_VETO_NOTE,
  });
  if (!refs.length) return graded;
  return {
    ...graded,
    description: keepDigest(row.description, graded),
    aggKey: boundedAggKey(graded.aggKey),
  };
}

/**
 * The Sigma head is put in front of the description and the whole cut at 600 (#3719 review F1),
 * which can drop the digest tail that kept two long descriptions apart — and the merge dedups
 * forensic rows on timestamp + description + host. When the head cut it, the row's own description
 * is re-bounded to the room left, with the digest of the WHOLE pre-Sigma description at its tail.
 */
function keepDigest(before: string, graded: MappedEvent): string {
  const after = graded.description;
  if (after.endsWith(before)) return after; // nothing was cut
  const rest = splitSigmaOverlay(after, graded.message).description;
  const head = after.slice(0, after.length - rest.length);
  if (!head) return after; // no head recognised: leave the overlay's text as it is
  return `${head}${boundedTextTo(before, Math.max(DESCRIPTION_MIN_ROOM, DESCRIPTION_MAX - head.length))}`;
}

/**
 * One access record → one row (collecting IOCs into `sink`). `index` is the record's place in the
 * upload. With `sigma`, the row is graded by the web-server Sigma pack (#3719).
 */
export function mapAgwAccess(
  f: AgwFields,
  sink: Map<string, SiemIoc>,
  index: number,
  join?: AgwJoin,
  sigma?: SigmaGradingSnapshot,
  secretRows: SecretRows = secretFamilyRow,
  attackRows: AttackRows = createAttackRows(),
): MappedEvent {
  const rawClient = field(f, "clientip");
  const client = isIP(rawClient) ? rawClient : "";
  const indicator = cleanIp(client);
  if (indicator) addIoc(sink, "ip", indicator);
  const status = agwStatus(f);
  const methodRaw = field(f, "httpmethod").toUpperCase();
  const method = /^[A-Z-]{1,24}$/.test(methodRaw) ? methodRaw : "";
  const targetRaw = clientTarget(f);
  if (!method && !targetRaw) return connectionRow(f, client, status, index);

  const uaRaw = field(f, "useragent");
  const {
    inspection: attack,
    fields,
    decodedTarget,
  } = inspectRequestFields({
    target: targetRaw,
    referer: "",
    ua: uaRaw,
  });
  const target = fields.target;
  const ua = fields.ua;
  if (ua && !UA_PRODUCT.test(ua)) addIoc(sink, "other", ua.slice(0, 400));
  const reading = readTarget(method || "GET", target);
  // The Host header is the client's claim: shown and keyed only when it is a real host.
  const host = readTarget("GET", `http://${field(f, "host").slice(0, 200)}/`).host;
  const spill = secretSpillSignal(`${target} ${decodedTarget}`);
  const verdict = join?.verdicts.get(agwJoinKey(f));
  // What this file's own records say: the description's words (#3718). The grade and key use all.
  const own = verdict?.seeded ? verdict.own : verdict;
  const words = verdictWords(verdict);
  const ownWords = verdictWords(own);
  const ownLetThrough = !!own && own.families.length > 0 && !own.blocked && !own.allowed && isSuccess(status);
  // An explicit custom-rule Allow is the operator's own decision, not the WAF letting an attack slip.
  const letThrough =
    !!verdict && verdict.families.length > 0 && !verdict.blocked && !verdict.allowed && isSuccess(status);

  let severity = baseSeverity(status);
  if (attack || spill) severity = worst(severity, "Medium");
  if (verdict?.families.length) severity = worst(severity, "Medium");
  if (letThrough) severity = "High";
  const mitre = [
    ...new Set([...(attack || verdict?.families.length ? ["T1190"] : []), ...(spill?.mitre ?? [])]),
  ];

  // Bounded discriminators first, the attacker-controlled path last and framed (aggKey.ts rule).
  const path = target.split("?")[0];
  const pathKey = `|p${path.length}:${path}`;
  const requestKey = `agw|${method}|${status}|${client}|${host}|waf:${words}${verdict?.seeded ? "|x" : ""}`;
  // Two different keys in the query are two rows, up to a limit (#4146).
  const secret = secretRows(
    `${requestKey}|attack:${attack?.families.join(",") ?? ""}`.toLowerCase() + pathKey,
    spill,
  );
  // Two different payloads are two rows, up to a limit per page, whatever the WAF said (#4159).
  const payload = attackRows(`${method}|${status}|${client}|${host}`.toLowerCase() + pathKey, attack);
  const aggKey = boundedAggKey(
    `${requestKey}|attack:${payload.segment}|spill:${secret.segment}`.toLowerCase() + pathKey,
  );

  const sent = field(f, "sentbytes");
  const bytes = /^\d{1,19}$/.test(sent) ? sent : "";
  const tags = [
    ownWords && `waf: ${ownWords}${ownLetThrough ? " — answered 2xx" : ""}`,
    secret.words,
    attack && `web-attack: ${attack.labels.join(",").slice(0, 120)}`,
    payload.words,
    statusWords(status),
    method ? readSize(method, status, bytes) : "",
    reading.words,
  ].filter((t): t is string => !!t);
  const head = tags.map((t) => `[${showToken(t)}]`).join(" ");
  const tail =
    `${host ? ` (host ${host})` : ""}${ua ? ` (ua ${showToken(ua).slice(0, 120)})` : ""}` +
    `${client ? ` from ${client}` : ""}`;
  const description = bounded(
    `${head ? `${head} ` : ""}${method || "-"} ${showToken(target).slice(0, 300)} -> ${status}` +
      `${bytes ? ` (${bytes}b)` : ""}${tail}`,
    DESCRIPTION_MAX,
  );

  const time = agwTime(f);
  const ids = agwBlockIds(f);
  const block: AgwAccessBlock = {
    keys: ids ? { [ids.gateway]: [ids.txn] } : {},
    total: ids ? 1 : 0,
    overflow: false,
    success: isSuccess(status),
    ...(verdict ? { scope: verdict.seeded ? ("case" as const) : ("upload" as const) } : {}),
  };

  const row: MappedEvent = {
    timestamp: time,
    description,
    severity,
    mitre,
    aggKey,
    sources: [AGW_ACCESS_SOURCE],
    ...(client ? { srcIp: client } : {}),
    message: detail(f, target, ownWords),
    sourceRecordId: `record:${index}`,
    canonical: {
      ...createCanonicalEvent({
        event: { category: "network", type: "web-request" },
        ...(client ? { network: { source: { address: client, provenance: "edge-observed" } } } : {}),
        web: {
          method: method || "-",
          ...(host ? { host } : {}),
          target: target.slice(0, 2048),
          targetForm: reading.form,
          ...(field(f, "httpversion") ? { version: field(f, "httpversion").slice(0, 16) } : {}),
          ...(status ? { statusCode: status } : {}),
          responseState: "recorded",
          ...(ua ? { userAgent: ua.slice(0, 2048) } : {}),
          ...(bytes ? { responseBodyLen: Number(bytes) } : {}),
          bodies: [],
          bodiesTotal: 0,
          records: 1,
        },
        time: {
          observed: field(f, "timegenerated") || field(f, "time") || field(f, "timestamp"),
          normalized: time,
        },
        evidence: { rawRecords: [{ source: "azure-app-gateway-access", locator: `record:${index}` }] },
        producer: {
          importer: "azure-app-gateway",
          parserVersion: "1",
          mappingVersion: "azure-app-gateway-v1",
        },
      }),
      agwAccess: block,
    },
  };
  if (!sigma) return row;
  // The inspector's bounded fields, as the combined log hands them: a clipped field is incomplete.
  const clipped = new Set([...(target !== targetRaw ? ["target"] : []), ...(ua !== uaRaw ? ["ua"] : [])]);
  return gradeWithSigma(row, { method, target, ua, host, client, status, clipped }, sigma);
}
