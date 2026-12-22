// The MFA-skip rows for one M365 import (#4011), shared by the whole-file, streamed and Defender
// hunting paths. Run once per import, AFTER its sign-in observations were appended to the store. An
// import that states a named location reads the whole store, so sign-ins uploaded earlier are
// judged against it; any other import reads only the window around its own sign-ins.

import type { ImportContext } from "./importContext.js";
import { getServerLogger } from "../../logging/serverLogger.js";
import type { SiemEvent } from "../siemImport.js";
import { aggregateEvents } from "../eventAggregate.js";
import {
  AUTH_OBSERVATION_QUERY_MAX,
  type AuthObservationCursor,
  type StoredAuthObservation,
} from "../authObservationStore.js";
import { mergeNamedLocations, type NamedLocationRecord } from "../namedLocations.js";
import {
  MFA_SKIP_ROWS_MAX,
  MFA_SKIP_WINDOW_HOURS,
  mfaSkipRowsFor,
  mfaSkips,
} from "../namedLocationMfaSkip.js";
import { isMfaBlock } from "../signInObservation.js";
import type { FatigueSpan } from "../mfaFatigue.js";

const PAGE = 5_000;
const EVERYTHING = { since: "1970-01-01T00:00:00.000Z", until: "9999-01-01T00:00:00.000Z" };

const relevant = (o: StoredAuthObservation): boolean =>
  o.importer === "m365" && (o.outcome === "success" || isMfaBlock(o));

async function read(
  ctx: ImportContext,
  caseId: string,
  range: { since: string; until: string },
): Promise<{ observations: StoredAuthObservation[]; truncated: boolean } | null> {
  const store = ctx.opts.authObservationStore;
  if (!store) return null;
  const out: StoredAuthObservation[] = [];
  let seen = 0;
  let after: AuthObservationCursor | undefined;
  for (;;) {
    const page = await store.queryPage(caseId, { ...range, after, limit: PAGE });
    // UAL logon copies (#4010) are never read here, so they do not count against the cap.
    seen += page.observations.filter((o) => o.importer !== "m365-ual").length;
    out.push(...page.observations.filter(relevant));
    if (!page.next) return { observations: out, truncated: false };
    if (seen >= AUTH_OBSERVATION_QUERY_MAX) {
      getServerLogger().warn(
        `[import] ${caseId}: MFA-skip check read only the first ${seen} stored sign-ins`,
        {
          caseId,
        },
      );
      return { observations: out, truncated: true };
    }
    after = page.next;
  }
}

export interface MfaSkipInput {
  own: ReadonlyArray<Omit<StoredAuthObservation, "importBatch">>;
  /** The named locations this import states. */
  stated: readonly NamedLocationRecord[];
  /** This import's evidence-time span; null when it carries no sign-in. */
  span: FatigueSpan | null;
}

export async function mfaSkipRows(
  ctx: ImportContext,
  caseId: string,
  idPrefix: string,
  input: MfaSkipInput,
): Promise<{ events: SiemEvent[]; truncated: boolean }> {
  const none = { events: [], truncated: false };
  if (!input.span && !input.stated.length) return none;
  const held = (await ctx.opts.stateStore.loadOverviewWithoutIocs(caseId)).namedLocations;
  const ledger = mergeNamedLocations(held, input.stated);
  if (!ledger.some((r) => r.after?.trusted)) return none;
  const windowMs = MFA_SKIP_WINDOW_HOURS * 3_600_000;
  const range =
    input.stated.length || !input.span
      ? EVERYTHING
      : {
          since: new Date(Date.parse(input.span.earliest) - windowMs).toISOString(),
          until: new Date(Date.parse(input.span.latest) + windowMs).toISOString(),
        };
  const stored = await read(ctx, caseId, range);
  const observations =
    stored?.observations ??
    input.own.filter((o) => o.importer === "m365").map((o) => ({ ...o, importBatch: idPrefix }));
  const rows = mfaSkipRowsFor(mfaSkips(observations, ledger));
  const events = rows.length ? aggregateEvents(rows, { maxEvents: MFA_SKIP_ROWS_MAX }).events : [];
  return { events, truncated: stored?.truncated ?? false };
}
