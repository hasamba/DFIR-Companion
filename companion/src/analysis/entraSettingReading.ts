import type { Severity } from "./stateTypes.js";

/** What one Entra setting change establishes, before the importer renders it as a row. */
export interface SettingReading {
  property: string;
  /** The completed change, and the same words for an attempt ("attempted to …"). */
  verb: string;
  infinitive: string;
  words: string;
  severity: Severity;
  mitre: string[];
  /** What makes this change different from another one of the same property. */
  delta: string;
}
