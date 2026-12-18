import type { InvestigationState } from "../analysis/stateTypes.js";
import type { scoreIocsFromState } from "../analysis/iocRiskScore.js";
import { scoreIocsFromStateYielding } from "../analysis/iocRiskYielding.js";
import { trackedWork } from "../analysis/pendingWork.js";

/** The full-fidelity context GET /cases/:id/ioc-risk scores with (#63). */
export type IocRiskInputs = NonNullable<Parameters<typeof scoreIocsFromState>[1]>;

/** The stores each input comes from (AppOptions' fields of the same names). */
interface IocRiskStores {
  kevStore?: { loadCatalog(): Promise<NonNullable<IocRiskInputs["kevCatalog"]>> };
  nsrlStore?: { load(): Promise<NonNullable<IocRiskInputs["nsrlHashes"]>> };
  iocWhitelistStore?: { loadForMatching(): Promise<NonNullable<IocRiskInputs["whitelistRules"]>> };
}

/**
 * The KEV catalog, the NSRL known-good set and the IOC-whitelist rules, each from its store when
 * wired, so whitelisted and NSRL hits read as `benign`. A store that is not wired adds nothing.
 */
export async function loadIocRiskInputs(options: IocRiskStores): Promise<IocRiskInputs> {
  const kevCatalog = options.kevStore ? await options.kevStore.loadCatalog() : undefined;
  const nsrlHashes = options.nsrlStore ? await options.nsrlStore.load() : new Set<string>();
  // A damaged whitelist file reads as no rules here (#3857): it is one input to the score, not a reason to fail it.
  const whitelistRules = options.iocWhitelistStore ? await options.iocWhitelistStore.loadForMatching() : [];
  return { kevCatalog, nsrlHashes, whitelistRules };
}

/**
 * GET /cases/:id/ioc-risk's scoring: in slices (#3664), and tracked, so a client that leaves
 * mid-scoring keeps its heavy-read slot until the scoring ends, as when it was one block.
 */
export async function scoreIocRiskTracked(
  state: InvestigationState,
  options: IocRiskStores,
): ReturnType<typeof scoreIocsFromStateYielding> {
  const inputs = await loadIocRiskInputs(options);
  return trackedWork(() => scoreIocsFromStateYielding(state, inputs));
}
