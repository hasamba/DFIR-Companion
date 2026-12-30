// The values "known to this case" for the hunt library review (#4388): the same sources the AI
// masker reads. It reads the forensic timeline and IOCs, never the super-timeline.
import { dirname, join } from "node:path";
import { asAnalystEntities, CustomEntitiesStore } from "../analysis/anonEntities.js";
import { DiscoveredEntitiesStore } from "../analysis/anonDiscovered.js";
import { deriveKnownEntities } from "../analysis/anonymize.js";
import { ClientProfileStore } from "../analysis/clientProfileStore.js";
import { HuntClientLinkStore } from "../analysis/huntClientLink.js";
import { huntKnownValues, type HuntKnownValues } from "../analysis/huntLibraryClientValues.js";
import { HuntProfileNames } from "../analysis/huntMaskNames.js";
import { WatsonChatStore } from "../analysis/ai/watson/chatStore.js";
import { WatsonRosterNames } from "../analysis/ai/watson/rosterNames.js";
import type { StateStore } from "../analysis/stateStore.js";
import type { CaseStore } from "../storage/caseStore.js";

export async function huntCaseKnownValues(
  store: CaseStore,
  stateStore: StateStore,
  caseId: string,
): Promise<HuntKnownValues> {
  const profiles = new ClientProfileStore(join(dirname(store.casesRoot), "client-profiles"));
  const roster = new HuntProfileNames(
    new WatsonRosterNames(new WatsonChatStore(store)),
    new HuntClientLinkStore(store),
    profiles,
  );
  const state = await stateStore.load(caseId);
  const names = await roster.load(caseId);
  const custom = await new CustomEntitiesStore(store).load(caseId);
  const discovered = await new DiscoveredEntitiesStore(store).load(caseId);
  const suppressed = new Set(discovered.suppressed.map((value) => value.toLowerCase()));
  const values = huntKnownValues({
    known: deriveKnownEntities(state),
    custom: [...asAnalystEntities(custom), ...discovered.discovered],
    extraHosts: names.hosts,
    extraUsers: names.usernames,
    caseId,
  });
  return { ...values, terms: values.terms.filter((term) => !suppressed.has(term.value.toLowerCase())) };
}
