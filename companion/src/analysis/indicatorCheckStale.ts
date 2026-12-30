// Has the case changed since the kept result (#4385)? The cheap answers are given at once; a digest
// is taken behind the answer, so the panel opens without waiting for it.

import type { CheckDeps } from "./indicatorCheckRun.js";
import { forensicGate, forensicSnapshot, sameGate } from "./indicatorCheckStamp.js";
import type { ForensicSeen, IndicatorCheckRecord } from "./indicatorCheckStore.js";
import { CaseKeyedMap } from "../storage/caseKeyedState.js";
import { logLine } from "../logging/serverLogger.js";

export interface Staleness {
  stale: boolean;
  /** A digest is being taken; ask again. */
  verifying?: true;
}

export interface ChangeLookHost {
  casesRoot(): string;
  mayWrite(caseId: string): Promise<boolean>;
  /** Keep what was seen with the result, unless a newer check has replaced it. */
  keep(caseId: string, runId: string, seen: ForensicSeen): Promise<void>;
}

interface Verdict {
  runId: string;
  seen: ForensicSeen;
}

export class ChangeLook {
  private readonly verdicts: CaseKeyedMap<Verdict>;
  private readonly looking = new Set<string>();

  constructor(private readonly host: ChangeLookHost) {
    this.verdicts = new CaseKeyedMap<Verdict>(() => host.casesRoot());
  }

  async of(deps: CheckDeps, caseId: string, record: IndicatorCheckRecord): Promise<Staleness> {
    const { id, superVersion } = record.run;
    const superNow = (await deps.superTimelineStore?.meta(caseId))?.version ?? "";
    if (superNow !== superVersion) return { stale: true };
    const held = this.verdicts.get(caseId);
    const seen = held?.runId === id ? held.seen : record.run.forensic;
    // Once seen changed, it stays so for this result: the case did change since the check.
    if (seen.changed) return { stale: true };
    if (sameGate(await forensicGate(deps.stateStore, caseId), seen)) return { stale: false };
    this.start(deps, caseId, record);
    return { stale: false, verifying: true };
  }

  private start(deps: CheckDeps, caseId: string, record: IndicatorCheckRecord): void {
    const key = `${caseId}\n${record.run.id}`;
    if (this.looking.has(key)) return;
    this.looking.add(key);
    void this.look(deps, caseId, record)
      .catch((err: unknown) => logLine(`[indicator-check] ${caseId}: ${(err as Error).message}`))
      .finally(() => this.looking.delete(key));
  }

  private async look(deps: CheckDeps, caseId: string, record: IndicatorCheckRecord): Promise<void> {
    const { id, forensic } = record.run;
    try {
      const mayWrite = await this.host.mayWrite(caseId);
      const now = await forensicSnapshot(deps.stateStore, caseId, mayWrite);
      const seen = { digest: forensic.digest, ...now.gate, changed: now.digest !== forensic.digest };
      this.verdicts.set(caseId, { runId: id, seen });
      if (mayWrite) await this.host.keep(caseId, id, seen);
    } catch (err) {
      // Rows that cannot be read are not known to be the checked ones.
      this.verdicts.set(caseId, { runId: id, seen: { ...forensic, changed: true } });
      throw err;
    }
  }
}
