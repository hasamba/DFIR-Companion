import { join } from "node:path";
import { z } from "zod";
import type { CaseStore } from "../storage/caseStore.js";
import { readStateJson } from "../storage/stateFileCorrupt.js";
import type { Severity } from "./stateTypes.js";
import { replaceStateFile, isPlainObject } from "../storage/lenientRows.js";

// Per-case forensic-timeline severity cut (2026-07-03). `minSeverity` undefined = defer to the
// global DFIR_FORENSIC_MIN_SEVERITY (resolved by resolveForensicMinSeverity). A machine/analyst
// preference — deliberately NOT in SNAPSHOT_STATE_FILES. state/forensic-gate.json via atomicWrite.
export interface ForensicGateControl {
  minSeverity?: Severity;
}

const schema = z
  .object({ minSeverity: z.enum(["Critical", "High", "Medium", "Low", "Info"]).optional().catch(undefined) })
  .catch({});

const FILE = "forensic-gate.json";
const CONSEQUENCE = "Restore it from a backup; until then this case's forensic severity cut cannot be read.";

export class ForensicGateControlStore {
  constructor(private readonly cases: CaseStore) {}

  private path(caseId: string): string {
    return join(this.cases.stateDir(caseId), FILE);
  }

  async load(caseId: string): Promise<ForensicGateControl> {
    const raw = await readStateJson(this.path(caseId), { caseId, file: FILE, consequence: CONSEQUENCE });
    return raw === undefined ? {} : schema.parse(raw);
  }

  async set(caseId: string, patch: ForensicGateControl): Promise<ForensicGateControl> {
    const next: ForensicGateControl = {
      ...(await this.load(caseId)),
      ...("minSeverity" in patch ? { minSeverity: patch.minSeverity } : {}),
    };
    await replaceStateFile(this.path(caseId), JSON.stringify(next, null, 2), isPlainObject);
    return next;
  }
}
