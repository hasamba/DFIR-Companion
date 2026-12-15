// #3548: the full (non-slim) report projection of the viewed case, kept per exact read revision.
//
// The analysis panels that read it (asset graph, evidence graph, lateral paths, phases, beacon
// candidates, anomalies, IOC sources, adversary hints, host ranking, D3FEND, mitigations) each used to
// load the whole case on every open: the coalescer (stateLoadGate.ts) shares only loads in flight
// together. The geo map loaded it directly. On a 20,000-event case that was 2.5-5 s per panel, every
// time, with nothing changed in between.
//
// THE RULES are reportLiteCache.ts's (#2057), which this reuses as is: a hit needs the case's read
// revision at the request to equal the stored one; a miss is stored only when the revision did not
// move while it ran; one case is kept, dropped after REPORT_LITE_IDLE_MS idle and when the case is
// deleted. No revision, no keeping. A cached projection is never older than the case.
//
// MEMORY. A miss reads the raw state through the case-open panels' shared reader
// (routes/caseOpenState.ts, handed in by composition), which already holds the viewed case. The
// projection reuses the raw state's row objects (only rows it shifts or strips are new): measured on a
// 20,000-event case, keeping it next to the raw state added nothing measurable. The bound: after a
// write, until a panel asks again (or REPORT_LITE_IDLE_MS passes), the kept projection still pins the
// previous generation's rows while the shared reader holds the new one — at most one extra
// whole-case copy, for one case, the same way the slim cache keeps its previous result.
//
// NO PERMIT WHILE WAITING. The projection's own coalescer runs under an unbounded limiter. The raw
// read takes its whole-case permit inside the shared reader; holding a second permit around it while
// that read waits in another request's queue could deadlock two cases at the two-permit limit.
//
// ABORT. Each caller's signal ends only its own wait. A shared miss reads the raw state under the
// cohort's joined signal, so once every caller has left, a raw read still queued is dropped as well.
//
// Inside a read-only preview (storage/readOnlyScope.ts) StateStore.load reads the preview's in-memory
// overlay, so nothing here is used there: the plain path, exactly as before.
//
// The result is shared by every caller and must not be modified (CLAUDE.md §5;
// tests/reports/filteredStateImmutable.test.ts).

import { resolve } from "node:path";
import type { InvestigationState } from "../analysis/stateTypes.js";
import type { CaseStateReader } from "../analysis/hostScopeLoad.js";
import { LoadLimiter, beforeWholeCaseBuild } from "../analysis/wholeCaseLoadLimit.js";
import { onCaseForgotten } from "../storage/caseKeyedState.js";
import { isReadOnlyScope } from "../storage/readOnlyScope.js";
import type { StateStore } from "../analysis/stateStore.js";
import { loadFilteredState, type FilteredStateSources } from "./filteredState.js";
import { CaseLoadCoalescer } from "./stateLoadGate.js";
import { ReportLiteCache, caseReadRevision, revisionLikelyCurrent } from "./reportLiteCache.js";

/** The projection itself is not a whole-case load; only the raw read inside it takes a permit. */
const projectionLimiter = new LoadLimiter(Number.MAX_SAFE_INTEGER);

type Sources = FilteredStateSources & { state: Pick<StateStore, "load" | "databasePath"> };

export class FullFilteredStates {
  private readonly plain = new CaseLoadCoalescer<InvestigationState>();
  private readonly kept: ReportLiteCache<InvestigationState>;

  /** `src` is read per request (a late binding); `shared` is the case-open panels' reader, if wired. */
  constructor(
    private readonly src: () => Sources,
    private readonly shared?: CaseStateReader,
  ) {
    this.kept = new ReportLiteCache<InvestigationState>((caseId) => {
      const { cases, state } = this.src();
      return caseReadRevision(cases, state.databasePath(caseId), caseId);
    }, new CaseLoadCoalescer<InvestigationState>(projectionLimiter));
    if (shared) forgetOnDelete(src().cases.casesRoot, this.kept);
  }

  private get sharing(): CaseStateReader | undefined {
    return isReadOnlyScope() ? undefined : this.shared;
  }

  /** The full filtered state (filteredState.ts) of `caseId`. */
  load(caseId: string, signal?: AbortSignal): Promise<InvestigationState> {
    const shared = this.sharing;
    // #3625: a projection build waits for the warm-read guard first (analysis/wholeCaseLoadLimit.ts).
    if (!shared) {
      const read = async () => {
        await beforeWholeCaseBuild();
        return loadFilteredState(this.src(), caseId);
      };
      return this.plain.load(caseId, read, signal);
    }
    return this.kept.load(
      caseId,
      async (joined) => {
        await beforeWholeCaseBuild();
        const raw = { load: (id: string) => shared.load(id, { signal: joined }) };
        return loadFilteredState({ ...this.src(), state: raw }, caseId);
      },
      signal,
    );
  }

  /** The kept projection's revision for `caseId` while likely current, else null (#3625, a gate hint). */
  keptRevision(caseId: string): string | null {
    const held = this.sharing ? this.kept.heldRevision(caseId) : null;
    return revisionLikelyCurrent(held, this.src().state.databasePath(caseId)) ? held : null;
  }

  /** The unfiltered state, as StateStore.load(caseId) returns it (the geo map's own projection). */
  raw(caseId: string, signal?: AbortSignal): Promise<InvestigationState> {
    const shared = this.sharing;
    return shared ? shared.load(caseId, { signal }) : this.src().state.load(caseId);
  }
}

/** A deleted case's kept projection is released at once (as routes/caseOpenState.ts does). */
function forgetOnDelete(casesRoot: string, cache: ReportLiteCache<InvestigationState>): void {
  const ref = new WeakRef(cache);
  const root = resolve(casesRoot);
  const stop = onCaseForgotten((forgotten, caseId) => {
    const live = ref.deref();
    if (!live) return stop();
    if (forgotten === root) live.forget(caseId);
  });
}
