import { ASSET_TYPES, isAssetType, type AssetType } from "../analysis/assetGraph.js";

/**
 * Input validation for the asset-override write routes (#3795). Kept out of analysisGraph.ts so
 * the route file stays small. Ids are capped like MAX_IOC_ID_LENGTH in iocProvenanceChainOne.ts;
 * asset ids look like `host:<fqdn>`, `account:<domain\user>` or `manual:<uuid>`, so 512 is
 * generous. Display names are capped at 256 (an FQDN is at most 253). There is deliberately no
 * existence check: a dangling id is inert in applyAssetOverrides, and auto-derived ids can vanish
 * and reappear across re-synthesis.
 */
export const MAX_ASSET_OVERRIDE_ID_CHARS = 512;
export const MAX_ASSET_NAME_CHARS = 256;

export type InputResult<T> = { ok: true; value: T } | { ok: false; error: string };

/** An error message when an id is longer than MAX_ASSET_OVERRIDE_ID_CHARS, else null. */
function idTooLong(value: string, field: string): string | null {
  return value.length > MAX_ASSET_OVERRIDE_ID_CHARS
    ? `${field} is longer than ${MAX_ASSET_OVERRIDE_ID_CHARS} characters`
    : null;
}

/** The first over-long id among `[value, field]` pairs, as an error message, else null. */
export function firstIdTooLong(...pairs: ReadonlyArray<readonly [string, string]>): string | null {
  for (const [value, field] of pairs) {
    const err = idTooLong(value, field);
    if (err) return err;
  }
  return null;
}

/** A display name: trimmed, may be empty (the caller decides), at most MAX_ASSET_NAME_CHARS. */
export function readAssetName(raw: unknown): InputResult<string> {
  const value = typeof raw === "string" ? raw.trim() : "";
  if (value.length > MAX_ASSET_NAME_CHARS) {
    return { ok: false, error: `name is longer than ${MAX_ASSET_NAME_CHARS} characters` };
  }
  return { ok: true, value };
}

/** An asset type; absent means "host" (the dashboard default). */
export function readAssetType(raw: unknown): InputResult<AssetType> {
  if (raw === undefined || raw === null) return { ok: true, value: "host" };
  const value = typeof raw === "string" ? raw.trim() : raw;
  if (!isAssetType(value)) return { ok: false, error: `type must be one of ${ASSET_TYPES.join(", ")}` };
  return { ok: true, value };
}
