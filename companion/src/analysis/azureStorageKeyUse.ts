// Account-key operations per storage account, counted from every record of an import (#4155).
//
// The storage key listing row (azureStorageKeyToRead.ts) says how many reads, writes and deletes the
// account key signed after a key was listed. Rows cannot answer that: they are capped per import,
// repeated operations fold into one row at the first one's time, and writes and deletes are Info, so
// they leave the forensic timeline. This counts the records themselves, before any row cap, and puts
// the numbers on one Low row per account. The class is Azure's own category (StorageRead / StorageWrite
// / StorageDelete), which normalizeStorageRecord fills from the operation when a row has none.
//
// Bounded: ACCOUNTS_MAX accounts, STORAGE_KEY_BUCKETS_MAX time buckets each (the width doubles when they
// run out). Pure.

import type { SiemEvent } from "./siemImport.js";
import { normalizeTime, oneLine } from "./siemImport.js";
import { getCI, isObject, str } from "./siemFieldPick.js";
import { boundedAggKey } from "./aggKey.js";
import { createCanonicalEvent } from "./canonicalEvent.js";
import { STORAGE_KEY_BUCKETS_MAX, type StorageKeyUseBlock } from "./canonicalStorageKeyUse.js";
import { normalizeMechanism } from "./azureStorageLogRecord.js";

type Row = Record<string, unknown>;
type Counts = [reads: number, writes: number, deletes: number];

export const STORAGE_KEY_ACCOUNTS_MAX = 1_000;
const SOURCE = "Azure Storage Logs";
const CLASS: Record<string, 0 | 1 | 2> = { storageread: 0, storagewrite: 1, storagedelete: 2 };

interface Tally {
  account: string;
  width: number;
  buckets: Map<number, Counts>;
  total: Counts;
  undated: number;
  from: number;
  to: number;
  first: number;
  last: number;
}

/** Doubles the width until the buckets fit. */
function widen(t: Tally): void {
  while (t.buckets.size > STORAGE_KEY_BUCKETS_MAX) {
    const wider = new Map<number, Counts>();
    for (const [index, c] of t.buckets) {
      const at = Math.floor(index / 2);
      const have = wider.get(at) ?? [0, 0, 0];
      wider.set(at, [have[0] + c[0], have[1] + c[1], have[2] + c[2]]);
    }
    t.buckets = wider;
    t.width *= 2;
  }
}

function count(t: Tally, cls: 0 | 1 | 2, time: number): void {
  t.total[cls]++;
  if (!Number.isFinite(time)) return void t.undated++;
  t.first = Math.min(t.first, time);
  t.last = Math.max(t.last, time);
  const index = Math.floor(time / t.width);
  const bucket = t.buckets.get(index) ?? [0, 0, 0];
  bucket[cls]++;
  t.buckets.set(index, bucket);
  widen(t);
}

const iso = (ms: number): string => (Number.isFinite(ms) ? new Date(ms).toISOString() : "");

function blockOf(t: Tally): StorageKeyUseBlock {
  return {
    account: t.account,
    width: t.width,
    buckets: [...t.buckets].sort((a, b) => a[0] - b[0]).map(([i, c]) => [i, ...c]),
    undated: t.undated,
    ...(Number.isFinite(t.from) ? { from: t.from, to: t.to } : {}),
  };
}

function useRow(t: Tally, n: number): SiemEvent {
  const [reads, writes, deletes] = t.total;
  const timestamp = iso(t.first);
  return {
    id: `azure-storage-key-use-${n}`,
    timestamp,
    ...(t.last > t.first ? { endTimestamp: iso(t.last) } : {}),
    description:
      `Storage account-key use on ${t.account}: ${reads} read(s), ${writes} write(s) and ${deletes} ` +
      `delete(s) signed with the account key` +
      (timestamp ? `, ${timestamp} → ${iso(t.last)}` : "") +
      (t.undated ? ` (${t.undated} with no readable time)` : ""),
    severity: "Low",
    mitreTechniques: [],
    count: reads + writes + deletes,
    sources: [SOURCE],
    aggKey: boundedAggKey(`azure-storage-key-use|${t.account}`),
    canonical: createCanonicalEvent({
      event: { category: "cloud", type: "storage-key-use", outcome: "success" },
      cloud: { provider: "azure", resource: t.account },
      storageKeyUse: blockOf(t),
      time: { observed: timestamp, normalized: timestamp },
      evidence: { rawRecords: [{ source: "azure-storage-log", locator: `account-key-use:${t.account}` }] },
      producer: {
        importer: "azure-storage-key-use",
        parserVersion: "1",
        mappingVersion: "azure-storage-key-use-v1",
        ruleVersions: ["azure-storage-key-use-v1"],
      },
    }),
  };
}

export interface StorageKeyUse {
  /** One record in the normalized shape (azureStorageLogRecord.ts). */
  add(rec: Row): void;
  rows(): SiemEvent[];
}

export function createStorageKeyUse(): StorageKeyUse {
  const tallies = new Map<string, Tally>();
  let overflow = 0;
  const tallyOf = (account: string): Tally | undefined => {
    const have = tallies.get(account);
    if (have || tallies.size >= STORAGE_KEY_ACCOUNTS_MAX) return have;
    const t: Tally = {
      account,
      width: 1,
      buckets: new Map(),
      total: [0, 0, 0],
      undated: 0,
      from: Infinity,
      to: -Infinity,
      first: Infinity,
      last: -Infinity,
    };
    tallies.set(account, t);
    return t;
  };
  return {
    add(rec) {
      const cls = CLASS[str(getCI(rec, "category")).trim().toLowerCase()];
      const props = getCI(rec, "properties");
      const account = oneLine(isObject(props) ? str(getCI(props, "accountName")) : "")
        .trim()
        .toLowerCase();
      if (cls === undefined || !account) return;
      const identity = getCI(rec, "identity");
      const mechanism = normalizeMechanism(str(isObject(identity) ? getCI(identity, "type") : ""));
      const status = Number(getCI(rec, "statusCode"));
      const counted = mechanism === "account-key" && status >= 200 && status < 300;
      const t = tallyOf(account.slice(0, 64));
      if (!t) return void (overflow += counted ? 1 : 0);
      const time = Date.parse(normalizeTime(str(getCI(rec, "time"))));
      if (Number.isFinite(time)) {
        t.from = Math.min(t.from, time);
        t.to = Math.max(t.to, time);
      }
      if (counted) count(t, cls, time);
    },
    rows() {
      const used = [...tallies.values()].filter((t) => t.total.some((n) => n > 0));
      const out = used.map((t, i) => useRow(t, i + 1));
      if (overflow)
        out.push({
          id: "azure-storage-key-use-overflow",
          timestamp: "",
          description: `Storage account-key use: ${overflow} operation(s) on accounts past the first ${STORAGE_KEY_ACCOUNTS_MAX} were not counted`,
          severity: "Low",
          mitreTechniques: [],
          sources: [SOURCE],
        });
      return out;
    },
  };
}
