// Container name guessing in Azure Storage data-plane logs (#4160).
//
// A caller with a stolen SAS or key does not know the container names, so it tries many. Each request
// fails and is Info, so nothing reaches the forensic timeline. This pass counts, per caller address,
// account, credential type, requester and credential, the DIFFERENT container names the service said do
// not exist (`ContainerNotFound`) or are not valid, and gives one Medium row (T1619) when 10 or more of
// them fall within 60 seconds. The row covers only the requests of such fast parts.
//
// Not counted: anonymous requests and Azure's own calls (`TrustedAccess…`), refused requests, a missing
// blob, a 404 with another status text, a blob of the root container, a name that any record of the same
// import shows to exist, and requests with no readable time. Azure logs an invalid name as
// `OutOfRangeInput`, which has other causes too, so the name itself must break the naming rule.
//
// "Possible": a tool that checks many containers before it creates them elsewhere looks the same.
// Bounded: see GUESS_LIMITS; a passed limit is stated in a row. Pure.

import { createHash } from "node:crypto";
import type { SiemEvent } from "./siemImport.js";
import { cleanIp, normalizeTime, oneLine } from "./siemImport.js";
import { getCI, isObject, str } from "./siemFieldPick.js";
import { boundedAggKey, boundedTextTo, stripNoteBrackets } from "./aggKey.js";
import { containerObjectFromUri, maskSas, normalizeMechanism, stripPort } from "./azureStorageLogRecord.js";

type Row = Record<string, unknown>;

export const GUESS_MIN_NAMES = 10;
export const GUESS_WINDOW_MS = 60_000;
export const GUESS_LIMITS = {
  groups: 2_000,
  requests: 20_000, // per group
  known: 100_000, // containers shown to exist
};
const SAMPLE_NAMES = 10;
const NAME_CHARS = 63; // the longest valid container name
const SOURCE = "Azure Storage Logs";
const CREDENTIALS = new Set(["sas", "account-key", "oauth", "kerberos"]);
const OTHER_SERVICE_RE = /^[a-z]+:\/\/[^/]*\.(?:file|queue|table)\./i;
const CONTAINER_OP_RE = /^listblobs|container/i;
const VALID_NAME_RE = /^(?=.{3,63}$)[a-z0-9]+(?:-[a-z0-9]+)*$/;
const SYSTEM_NAME_RE = /^\$(?:root|web|logs|blobchangefeed)$/;

interface Try {
  time: number;
  name: string;
}

interface Group {
  ip: string;
  account: string;
  mechanism: string;
  requester: string;
  key: string;
  tries: Try[];
}

export interface StorageNameGuess {
  /** Every record of the import, also one the case already holds: does it show that a name exists? */
  observe(rec: Row): void;
  /** A record that is new to the case. Both take the normalized shape (azureStorageLogRecord.ts). */
  add(rec: Row): void;
  rows(): SiemEvent[];
}

/** Attacker-controlled text for a description: one line, no SAS signature, no note brackets. */
const clean = (text: string): string => {
  const flat = oneLine(text).replace(/[\u0000-\u001f\u007f]/g, " ");
  return stripNoteBrackets(maskSas(flat)).trim();
};

function decoded(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    return text; // not a valid escape: the name as it was sent
  }
}

/** The blob container a request names, else "". A one-part path is a root-container blob unless the
 *  operation is on a container. */
function containerOf(rec: Row): string {
  const uri = str(getCI(rec, "uri")).trim();
  if (OTHER_SERVICE_RE.test(uri)) return "";
  const { container, object } = containerObjectFromUri(uri);
  if (!object && !CONTAINER_OP_RE.test(str(getCI(rec, "operationName")).trim())) return "";
  return boundedTextTo(decoded(container), 200);
}

function accountOf(rec: Row): string {
  const props = getCI(rec, "properties");
  const account = isObject(props) ? str(getCI(props, "accountName")) : "";
  return clean(account).toLowerCase().slice(0, 64);
}

const nameKey = (account: string, name: string): string => `${account}/${name}`;

function isMissingOrInvalid(status: string, name: string): boolean {
  if (/^containernotfound$/i.test(status)) return true;
  if (!/^(?:outofrangeinput|invalidresourcename)$/i.test(status)) return false;
  return !VALID_NAME_RE.test(name) && !SYSTEM_NAME_RE.test(name);
}

/** The caller and the name of one failed try, else null. */
function tryOf(rec: Row): { group: Omit<Group, "tries">; tried: Try } | null {
  const name = containerOf(rec);
  if (!name || !isMissingOrInvalid(str(getCI(rec, "statusText")).trim(), name)) return null;
  const raw = getCI(rec, "identity");
  const identity = isObject(raw) ? raw : {};
  const type = str(getCI(identity, "type")).trim();
  const mechanism = normalizeMechanism(type);
  // "TrustedAccessSas" normalizes to "sas", so Azure's own calls are read from the raw type.
  if (/^trustedaccess/i.test(type) || !CREDENTIALS.has(mechanism)) return null;
  const time = Date.parse(normalizeTime(str(getCI(rec, "time"))));
  if (!Number.isFinite(time)) return null;
  const who = getCI(identity, "requester");
  const requester = isObject(who)
    ? str(getCI(who, "upn")).trim() ||
      str(getCI(who, "uniqueName")).trim() ||
      str(getCI(who, "objectId")).trim()
    : "";
  const ip = cleanIp(stripPort(str(getCI(rec, "callerIpAddress")))) || "";
  const account = accountOf(rec);
  const credential = str(getCI(identity, "tokenHash")).trim();
  // A digest, so the credential fingerprint never reaches a row's key.
  const key = createHash("sha256")
    .update(JSON.stringify([ip, account, mechanism, requester.toLowerCase(), credential]))
    .digest("hex");
  return {
    group: { ip, account, mechanism, requester: clean(requester).slice(0, 120), key },
    tried: { time, name },
  };
}

/** The tries inside any window that holds enough different names, and the most names in one window. */
function fastPart(tries: Try[]): { covered: Try[]; best: number } {
  const sorted = [...tries].sort((a, b) => a.time - b.time);
  const inWindow = new Map<string, number>();
  const covered: Try[] = [];
  let best = 0;
  let next = 0; // the first try not covered yet
  for (let lo = 0, hi = 0; hi < sorted.length; hi++) {
    inWindow.set(sorted[hi].name, (inWindow.get(sorted[hi].name) ?? 0) + 1);
    for (; sorted[hi].time - sorted[lo].time > GUESS_WINDOW_MS; lo++) {
      const left = (inWindow.get(sorted[lo].name) ?? 1) - 1;
      if (left) inWindow.set(sorted[lo].name, left);
      else inWindow.delete(sorted[lo].name);
    }
    if (inWindow.size < GUESS_MIN_NAMES) continue;
    best = Math.max(best, inWindow.size);
    for (next = Math.max(next, lo); next <= hi; next++) covered.push(sorted[next]);
  }
  return { covered, best };
}

function guessRow(g: Group, covered: Try[], best: number, knownMax: number | null): Omit<SiemEvent, "id"> {
  const names = [...new Set(covered.map((t) => t.name))];
  const sample = names.slice(0, SAMPLE_NAMES).map((n) => clean(n).slice(0, NAME_CHARS));
  const first = new Date(covered[0].time).toISOString();
  const last = new Date(covered[covered.length - 1].time).toISOString();
  const more = names.length - sample.length;
  const description =
    `Possible storage container name guessing: ${names.length} different container name(s) that do not ` +
    `exist or are not valid, in ${covered.length} request(s), by ${g.mechanism}` +
    `${g.requester ? ` (${g.requester})` : ""} from ${g.ip || "an unrecorded caller"} on ` +
    `${g.account || "(account not recorded)"} — ${best} within 60 s, ${first} → ${last}` +
    (knownMax !== null
      ? ` (only the first ${knownMax} existing containers were remembered, so a name here can exist)`
      : "") +
    `; names: ${sample.join(", ")}${more > 0 ? ` (+${more} more)` : ""}`;
  return {
    timestamp: first,
    ...(last > first ? { endTimestamp: last } : {}),
    description: boundedTextTo(description, 1500),
    severity: "Medium",
    mitreTechniques: ["T1619"],
    count: covered.length,
    sources: [SOURCE],
    ...(g.ip ? { srcIp: g.ip } : {}),
    aggKey: boundedAggKey(`azure-storage-name-guess|${g.key}`),
  };
}

export function createStorageNameGuess(limits = GUESS_LIMITS): StorageNameGuess {
  const groups = new Map<string, Group>();
  const known = new Set<string>();
  let knownFull = false;
  let overflow = 0;
  return {
    observe(rec) {
      const status = Number(getCI(rec, "statusCode"));
      const exists =
        (status >= 200 && status < 300) ||
        /^containeralreadyexists$/i.test(str(getCI(rec, "statusText")).trim());
      const name = exists ? containerOf(rec) : "";
      if (!name) return;
      const key = nameKey(accountOf(rec), name);
      if (known.has(key)) return;
      if (known.size < limits.known) known.add(key);
      else knownFull = true;
    },
    add(rec) {
      const found = tryOf(rec);
      if (!found) return;
      const g = groups.get(found.group.key) ?? { ...found.group, tries: [] };
      if (g.tries.length >= limits.requests) return void overflow++;
      if (!g.tries.length && groups.size >= limits.groups) return void overflow++;
      g.tries.push(found.tried);
      groups.set(g.key, g);
    },
    rows() {
      const out = [...groups.values()].flatMap((g) => {
        const { covered, best } = fastPart(g.tries.filter((t) => !known.has(nameKey(g.account, t.name))));
        return covered.length ? [guessRow(g, covered, best, knownFull ? limits.known : null)] : [];
      });
      const rows: SiemEvent[] = out.map((row, i) => ({ id: `azure-storage-name-guess-${i + 1}`, ...row }));
      if (!overflow) return rows;
      return [
        ...rows,
        {
          id: "azure-storage-name-guess-overflow",
          timestamp: "",
          description:
            `Storage container name guessing: ${overflow} request(s) past the limits (${limits.groups} ` +
            `callers, ${limits.requests} requests for one caller) were not checked`,
          severity: "Low",
          mitreTechniques: [],
          sources: [SOURCE],
        },
      ];
    },
  };
}
