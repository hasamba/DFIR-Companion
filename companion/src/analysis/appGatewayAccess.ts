// One Azure Application Gateway ACCESS record → one web-request row (#3692). The gateway is the
// internet-facing web server here, so the row reads like a combined-log row (combinedLogImport.ts)
// and uses the same shared pieces: the request inspector (web-attack families on the decoded target
// and the User-Agent), the secret-spill rules, the RFC 9112 target reading, the status words and the
// `canonical.web` shape. It is not the combined-log mapper itself — that one is bound to its line
// grammar — and the web Sigma pack does not grade these rows yet.
//
// Grading: raw web telemetry is Info; an access-denied response (401/403/407) is Low; an inspector
// hit or a secret in the URL is Medium (T1190). The WAF verdict of the SAME transaction, when the
// upload holds the WAF rows too (appGatewayJoin.ts), is shown on the row and is part of its identity;
// a request the WAF matched with an attack rule, did not block, and that was answered 2xx is High —
// the gateway passed an attack-shaped request to the application and it answered successfully. It
// does not prove the attack worked; the row says what was observed.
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
import { secretSpillSignal } from "./secretSpillRules.js";
import { createCanonicalEvent } from "./canonicalEvent.js";
import { agwGateway, agwTime, field, type AgwFields } from "./appGatewayRecord.js";
import { agwJoinKey, verdictWords, type AgwJoin } from "./appGatewayJoin.js";

export const AGW_ACCESS_SOURCE = "Azure Application Gateway";
const DESCRIPTION_MAX = 600;
const MESSAGE_MAX = 2000;
// A conventional User-Agent opens with a Product/Version token (combinedLogImport.ts UA_PRODUCT).
const UA_PRODUCT = /^[A-Za-z][\w.-]*\/[\w.]/;

const bounded = (text: string, max: number): string => boundedTextTo(oneLine(text), max);

/** The target the client sent: the original URI with its arguments, else the URI plus its query. */
function clientTarget(f: AgwFields): string {
  const original = field(f, "originalrequesturiwithargs");
  if (original) return original;
  const uri = field(f, "requesturi");
  const query = field(f, "requestquery");
  if (!query) return uri;
  return `${uri}${uri.includes("?") ? "&" : "?"}${query}`;
}

const isSuccess = (status: number): boolean => status >= 200 && status < 300;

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

/** One access record → one row (collecting IOCs into `sink`). `index` is the record's place in the upload. */
export function mapAgwAccess(
  f: AgwFields,
  sink: Map<string, SiemIoc>,
  index: number,
  join?: AgwJoin,
): MappedEvent {
  const rawClient = field(f, "clientip");
  const client = isIP(rawClient) ? rawClient : "";
  const indicator = cleanIp(client);
  if (indicator) addIoc(sink, "ip", indicator);
  const status = Math.trunc(Number(field(f, "httpstatus"))) || 0;
  const methodRaw = field(f, "httpmethod").toUpperCase();
  const method = /^[A-Z-]{1,24}$/.test(methodRaw) ? methodRaw : "";
  const targetRaw = clientTarget(f);
  if (!method && !targetRaw) return connectionRow(f, client, status, index);

  const {
    inspection: attack,
    fields,
    decodedTarget,
  } = inspectRequestFields({
    target: targetRaw,
    referer: "",
    ua: field(f, "useragent"),
  });
  const target = fields.target;
  const ua = fields.ua;
  if (ua && !UA_PRODUCT.test(ua)) addIoc(sink, "other", ua.slice(0, 400));
  const reading = readTarget(method || "GET", target);
  // The Host header is the client's claim: shown and keyed only when it is a real host.
  const host = readTarget("GET", `http://${field(f, "host").slice(0, 200)}/`).host;
  const spill = secretSpillSignal(`${target} ${decodedTarget}`);
  const verdict = join?.verdicts.get(agwJoinKey(f));
  const words = verdictWords(verdict);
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

  const sent = field(f, "sentbytes");
  const bytes = /^\d{1,19}$/.test(sent) ? sent : "";
  const tags = [
    words && `waf: ${words}${letThrough ? " — answered 2xx" : ""}`,
    attack && `web-attack: ${attack.labels.join(",").slice(0, 120)}`,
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

  // Bounded discriminators first, the attacker-controlled path last and framed (aggKey.ts rule).
  const path = target.split("?")[0];
  const key =
    `agw|${method}|${status}|${client}|${host}|waf:${words}|attack:${attack?.families.join(",") ?? ""}` +
    `|spill:${spill?.families.join(",") ?? ""}`;
  const aggKey = boundedAggKey(`${key.toLowerCase()}|p${path.length}:${path}`);
  const time = agwTime(f);

  return {
    timestamp: time,
    description,
    severity,
    mitre,
    aggKey,
    sources: [AGW_ACCESS_SOURCE],
    ...(client ? { srcIp: client } : {}),
    message: detail(f, target, words),
    sourceRecordId: `record:${index}`,
    canonical: createCanonicalEvent({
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
      producer: { importer: "azure-app-gateway", parserVersion: "1", mappingVersion: "azure-app-gateway-v1" },
    }),
  };
}
