// The host a KAPE / EZ Tools import lands its hostless rows on (#3610): the analyst's declared host,
// else the KAPE output folder's machine name when the case already knows that machine. The pure
// rules are analysis/kapeHost.ts; this module reads the case's known hosts and hands the result to
// the KAPE importer. Kept out of importIngest.ts, which is at its size ceiling.

import { assetHostFromDropRelpath } from "../analysis/assetHost.js";
import { loadDuplicateCheckHostNames, loadHostAliasIndex } from "../analysis/hostScopeLoad.js";
import type { HostAliasIndex } from "../analysis/hostAlias.js";
import { kapeFolderHostCandidate, matchKnownHost, type KapeHost } from "../analysis/kapeHost.js";
import type { InvestigationState } from "../analysis/stateTypes.js";
import { getServerLogger } from "../logging/serverLogger.js";
import type { ImportBase, ImportHostInput } from "../routes/context.js";
import type { AppOptions } from "../server.js";

type KapeHostStores = Pick<
  AppOptions,
  "stateStore" | "superTimelineStore" | "assetOverridesStore" | "velociraptorClientStore"
>;

/** The ImportBase host fields an ingestStreamed caller's host input stands for. */
export function importHostFields(input?: ImportHostInput): Pick<ImportBase, "assetHost" | "kapeFolderHost"> {
  if (!input) return {};
  if (typeof input === "string") return input ? { assetHost: input } : {};
  return {
    ...(input.declared ? { assetHost: input.declared } : {}),
    ...(input.kapeFolderHost ? { kapeFolderHost: input.kapeFolderHost } : {}),
  };
}

/**
 * A drop-folder file's host input: the host its relpath declares (`asset=<HOST>/`, a Velociraptor
 * client folder), and the KAPE folder candidate for when it declares none. Only the KAPE importer
 * reads the candidate.
 */
export function dropImportHost(relpath: string): ImportHostInput | undefined {
  const declared = assetHostFromDropRelpath(relpath);
  if (declared) return declared;
  const kapeFolderHost = kapeFolderHostCandidate(relpath);
  return kapeFolderHost ? { kapeFolderHost } : undefined;
}

/** Every host name the case knows, from any evidence: forensic and super-timeline hosts, the fleet. */
async function knownCaseHosts(
  stores: KapeHostStores,
  caseId: string,
): Promise<{ names: string[]; index: HostAliasIndex }> {
  const index = await loadHostAliasIndex(
    {
      ...(stores.assetOverridesStore ? { assetOverrides: stores.assetOverridesStore } : {}),
      ...(stores.velociraptorClientStore ? { fleet: stores.velociraptorClientStore } : {}),
    },
    caseId,
  );
  const state = stores.stateStore;
  const seen = state
    ? await loadDuplicateCheckHostNames(
        { state, ...(stores.superTimelineStore ? { superTimeline: stores.superTimelineStore } : {}) },
        caseId,
        index,
      )
    : [];
  return { names: [...new Set([...seen, ...index.canonicalOf.keys()])], index };
}

/** The host for this KAPE import, or undefined to leave its rows as the file has them. */
export async function resolveKapeHost(
  stores: KapeHostStores,
  caseId: string,
  base: Pick<ImportBase, "assetHost" | "kapeFolderHost" | "label">,
): Promise<KapeHost | undefined> {
  if (base.assetHost) return { host: base.assetHost, basis: "declared" };
  if (!base.kapeFolderHost) return undefined;
  try {
    const known = await knownCaseHosts(stores, caseId);
    const host = matchKnownHost(base.kapeFolderHost, known.names, known.index);
    return host ? { host, basis: "folder" } : undefined;
  } catch (err) {
    // No host is the safe answer: the rows import exactly as the file has them.
    getServerLogger().warn(`KAPE folder host lookup failed for ${base.label}: ${String(err)}`, { caseId });
    return undefined;
  }
}

type KapeImporter = (
  caseId: string,
  text: string,
  opts: ImportBase & { kapeHost?: KapeHost },
) => Promise<InvestigationState>;

/** The KAPE import with its host resolved first. */
export async function importKapeOnHost(
  importKape: KapeImporter,
  stores: KapeHostStores,
  caseId: string,
  text: string,
  base: ImportBase,
): Promise<InvestigationState> {
  const kapeHost = await resolveKapeHost(stores, caseId, base);
  return importKape(caseId, text, { ...base, ...(kapeHost ? { kapeHost } : {}) });
}
