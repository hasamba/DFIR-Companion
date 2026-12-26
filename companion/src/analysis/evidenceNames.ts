// Which names of a row can say what evidence it is. One rule for the refutation gate, the collection
// inventory and the gap hints: never a computer name, a transcript's file name, a scan template's
// name (#4202) or a typed hunt title (#4208).
import { BUTTON_ARTIFACTS } from "./collectDirectiveResolve.js";
import { PSTRANSCRIPT_SOURCE } from "./collectionTimeRows.js";
import type { ForensicEvent } from "./stateTypes.js";
import { evidenceOfArtifactName } from "./veloTempArtifactName.js";
import { NUCLEI_SOURCE } from "./vendorGrade.js";

// Importers whose `artifactName` is not a kind of evidence: a transcript's is its file name, which
// holds the computer name, and a Nuclei row's is the name of the scan template that hit.
const NAME_IS_NOT_EVIDENCE: ReadonlySet<string> = new Set([PSTRANSCRIPT_SOURCE, NUCLEI_SOURCE]);

// Rows the one-computer button stored before #4208 carry only its title as a name.
const STORED_BUTTON_NAMES: ReadonlySet<string> = new Set(BUTTON_ARTIFACTS.map((a) => a.replace(/\./g, "_")));

/** Whether a row comes from an importer whose names and text are not telemetry. */
export function hasNonEvidenceName(e: ForensicEvent): boolean {
  return e.sources?.some((s) => NAME_IS_NOT_EVIDENCE.has(s)) ?? false;
}

/**
 * The artifact name of a row as evidence, or null when the name says nothing about which evidence it
 * is. A Companion hunt or collection counts only as the whole artifact it collected. ANY transcript
 * or scan label drops the name: a merged row keeps one row's name and every row's label.
 */
export function evidenceArtifactName(e: ForensicEvent): string | null {
  if (!e.artifactName || hasNonEvidenceName(e)) return null;
  return evidenceOfArtifactName(e.artifactName, STORED_BUTTON_NAMES);
}

/** The names of a row that can say which evidence it is. */
export function evidenceNames(e: ForensicEvent): string[] {
  const name = evidenceArtifactName(e);
  return [...(e.sources ?? []), ...(name ? [name] : [])];
}
