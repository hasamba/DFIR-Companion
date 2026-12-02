import { createHmac, timingSafeEqual } from "node:crypto";
import type { CaseStore } from "../storage/caseStore.js";
import {
  isVirtualCustodyEvent,
  SENT_PATH_PREFIX,
  toCaseRelative,
  type CustodyStore,
  type CustodyRecord,
  type CustodyChainBreak,
  type CustodyChainHead,
} from "./custody.js";
import { getAppVersion } from "../version.js";

/** Filename the manifest ships under, inside an export and in the case's reports dir. */
export const CUSTODY_MANIFEST_FILENAME = "custody-manifest.json";

export interface CustodyManifestArtifact {
  /** Relative to the case dir when the artifact lives inside it, absolute otherwise. */
  path: string;
  /** Hash from the most recent record for this artifact — what it was last known to be. */
  sha256: string;
  /** SHA-1 from the same record (version 2 manifests; absent when the record had none). */
  sha1?: string;
  /**
   * `false` when the case holds no bytes for it: every event is a receipt (#2111), or the bytes were
   * sent out and never stored — a `sent:` SO-CRATES upload (#3256).
   */
  stored?: false;
  /** Every custody event for this artifact, in log order. */
  chain: CustodyRecord[];
}

export interface CustodyManifestSignature {
  algorithm: "HMAC-SHA256";
  value: string;
}

export interface CustodyManifest {
  /** 1: SHA-256 only. 2 (#2111): adds sha1 and receipt-only artifacts. Both verify. */
  version: 1 | 2;
  caseId: string;
  generatedAt: string;
  generatedBy: string;
  chain: CustodyChainHead & { breaks: CustodyChainBreak[] };
  artifacts: CustodyManifestArtifact[];
  signature: CustodyManifestSignature;
}

/**
 * Deterministic JSON: object keys sorted at every depth, arrays left in order. A signature over
 * plain JSON.stringify would depend on key insertion order, so a manifest that had merely been
 * parsed and re-serialized somewhere along the way could fail to verify while being untouched.
 */
function canonicalize(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalize(v)}`).join(",")}}`;
}

function sign(unsigned: Omit<CustodyManifest, "signature">, secret: Buffer): string {
  return createHmac("sha256", secret).update(canonicalize(unsigned), "utf8").digest("hex");
}

/**
 * Build the signed chain-of-custody manifest for a case: every artifact with its full chain, plus
 * where the log currently ends, HMAC'd with this installation's instance secret (#231).
 *
 * The signature is what makes tampering detectable without external PKI — an HSM-backed signature is
 * a deployment concern and deliberately out of scope. It covers the chain head as well as the
 * records, which is the point: verifyChain alone cannot see lines lopped off the end of the log,
 * because what remains is still a valid chain. The manifest pins the length and the final hash.
 */
export async function buildCustodyManifest(
  cases: CaseStore,
  custody: CustodyStore,
  caseId: string,
  secret: Buffer,
): Promise<CustodyManifest> {
  // One read under the append lock, so the signed head describes exactly the records listed (#3181).
  const { records, head, breaks } = await custody.snapshot(caseId);
  return assembleCustodyManifest({ caseId, records, head, breaks, caseDir: cases.caseDir(caseId), secret });
}

/**
 * Build and sign a manifest from records supplied by the caller, rather than read from the store.
 *
 * Split out for the redacted export (#362 follow-up), which must publish a manifest describing the
 * REDACTED appendix it ships — the same records, with paths and hostnames tokenized. Handing the
 * store's real records to an external party is exactly what that export exists to prevent.
 *
 * `caseDir` is optional because a redacted path is a token, not a location: there is nothing to make
 * it relative to, and the token is published as-is.
 */
export function assembleCustodyManifest(input: {
  caseId: string;
  records: readonly CustodyRecord[];
  head: CustodyChainHead;
  breaks: CustodyChainBreak[];
  caseDir?: string;
  secret: Buffer;
}): CustodyManifest {
  // Insertion order = first-seen order, so artifacts appear as they entered the case.
  const byArtifact = new Map<string, CustodyRecord[]>();
  for (const record of input.records) {
    const existing = byArtifact.get(record.artifactPath);
    if (existing) existing.push(record);
    else byArtifact.set(record.artifactPath, [record]);
  }

  const artifacts: CustodyManifestArtifact[] = [...byArtifact].map(([artifactPath, chain]) => ({
    path: (input.caseDir ? toCaseRelative(input.caseDir, artifactPath) : null) ?? artifactPath,
    sha256: chain[chain.length - 1].sha256,
    ...(chain[chain.length - 1].sha1 ? { sha1: chain[chain.length - 1].sha1 } : {}),
    ...(artifactPath.startsWith(SENT_PATH_PREFIX) || chain.every((r) => isVirtualCustodyEvent(r.event))
      ? { stored: false as const }
      : {}),
    chain,
  }));

  const unsigned: Omit<CustodyManifest, "signature"> = {
    version: 2,
    caseId: input.caseId,
    generatedAt: new Date().toISOString(),
    generatedBy: getAppVersion(),
    chain: { ...input.head, breaks: input.breaks },
    artifacts,
  };
  return { ...unsigned, signature: { algorithm: "HMAC-SHA256", value: sign(unsigned, input.secret) } };
}

/**
 * Recompute the manifest's HMAC and compare. False means the manifest was altered after signing, or
 * was signed by a different installation — the two are indistinguishable from the manifest alone,
 * which is the expected property of a shared-secret signature.
 */
export function verifyCustodyManifest(manifest: CustodyManifest, secret: Buffer): boolean {
  const { signature, ...unsigned } = manifest;
  // A version this build does not know cannot be vouched for, even with a matching signature.
  if (unsigned.version !== 1 && unsigned.version !== 2) return false;
  if (!signature || signature.algorithm !== "HMAC-SHA256" || typeof signature.value !== "string")
    return false;
  const expected = Buffer.from(sign(unsigned, secret), "hex");
  const actual = Buffer.from(signature.value, "hex");
  // Lengths differ on a malformed signature, where timingSafeEqual throws rather than returning false.
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}
