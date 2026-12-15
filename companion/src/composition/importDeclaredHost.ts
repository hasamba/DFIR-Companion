import type { ImportBase } from "../routes/context.js";

// The Windows-log importers' option for an analyst-declared host (#1496); undefined when none.
export function declaredHost(
  base: ImportBase,
): { hostFallback: string; hostFallbackBasis: "analyst" } | undefined {
  return base.assetHost ? { hostFallback: base.assetHost, hostFallbackBasis: "analyst" } : undefined;
}
