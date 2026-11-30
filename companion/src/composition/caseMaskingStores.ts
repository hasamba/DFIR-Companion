/**
 * The per-case stores the AI request masker reads, built ONE way for the server and the standalone
 * synthesis CLIs (#3150). `npm run synthesize` and `npm run deep-pass` built their pipeline without
 * them: no client list (so a fleet FQDN was never known whole), no saved masking map (so tokens were
 * not stable across calls), no asset overrides and no Watson roster or hunt-profile names.
 */
import { dirname, join } from "node:path";
import { HuntProfileNames } from "../analysis/huntMaskNames.js";
import { HuntClientLinkStore } from "../analysis/huntClientLink.js";
import { ClientProfileStore } from "../analysis/clientProfileStore.js";
import { AssetOverridesStore } from "../analysis/assetOverrides.js";
import { AnonMapStore } from "../analysis/anonMap.js";
import { WatsonChatStore } from "../analysis/ai/watson/chatStore.js";
import { WatsonRosterNames } from "../analysis/ai/watson/rosterNames.js";
import type { CaseStore } from "../storage/caseStore.js";

export type MaskNames = { readonly hosts: readonly string[]; readonly usernames: readonly string[] };
type NamesSource = { load(caseId: string): Promise<MaskNames> };

export interface CaseMaskingStores {
  assetOverridesStore: AssetOverridesStore;
  anonMapStore: AnonMapStore;
  rawNamesStore: NamesSource;
}

// Names masked on top of the case's own (#3114: `reanalyze --reset` keeps masking what the pre-reset
// state knew). No extra names → the source is returned as is.
function withExtraNames(inner: NamesSource, extra: MaskNames | undefined): NamesSource {
  if (!extra || (extra.hosts.length === 0 && extra.usernames.length === 0)) return inner;
  return {
    async load(caseId) {
      const base = await inner.load(caseId);
      return {
        hosts: [...new Set([...base.hosts, ...extra.hosts])],
        usernames: [...new Set([...base.usernames, ...extra.usernames])],
      };
    },
  };
}

/** The masker's per-case stores. The client list is global, so the caller passes it on its own. */
export function caseMaskingStores(store: CaseStore, extraRawNames?: MaskNames): CaseMaskingStores {
  return {
    assetOverridesStore: new AssetOverridesStore(store),
    anonMapStore: new AnonMapStore(store), // #2657
    // H3: Watson's roster, plus the linked client profile's name and domains in a hunt case (#2670).
    rawNamesStore: withExtraNames(
      new HuntProfileNames(
        new WatsonRosterNames(new WatsonChatStore(store)),
        new HuntClientLinkStore(store),
        new ClientProfileStore(join(dirname(store.casesRoot), "client-profiles")),
      ),
      extraRawNames,
    ),
  };
}
