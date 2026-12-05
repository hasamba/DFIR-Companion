// The YAML of the temporary CLIENT artifact a hunt or single-host collection registers, and the small
// sanitizers its launch programs use. Moved out of velociraptorApi.ts (#3334) to keep that file within
// its size cap; the registry (tempArtifactRegistry.ts) stores exactly the YAML built here.
import { unsafeVqlCharProblem } from "../../analysis/vqlStatements.js";

// Sanitize free text (e.g. an event label with a `\\.\C:\…` path) for embedding in BOTH a YAML
// double-quoted scalar and a VQL single-quoted string: collapse to one ASCII line and strip
// backslashes and quotes (YAML treats `\` as an escape and a stray quote terminates the literal).
// For descriptions only — artifact parameter VALUES must arrive byte for byte; see vqlParamValue.
export function oneLine(s: string, max = 200): string {
  return String(s || "")
    .replace(/[\r\n]+/g, " ")
    .replace(/[^\x20-\x7E]/g, "")
    .replace(/[\\'"]/g, "")
    .slice(0, max);
}

// Sanitize Velociraptor client labels for embedding in a single-quoted VQL string list: keep only a
// safe charset (so no quote/backslash can break out of the literal), drop empties, cap the count.
export function sanitizeLabels(labels?: string[]): string[] {
  if (!Array.isArray(labels)) return [];
  return labels
    .map((l) =>
      String(l ?? "")
        .replace(/[^A-Za-z0-9._\- ]/g, "")
        .trim(),
    )
    .filter(Boolean)
    .slice(0, 50);
}

// Constrain a free-text OS to the three Velociraptor client OS values, else undefined (no filter).
export function normalizeOs(os?: string): "windows" | "linux" | "darwin" | undefined {
  const v = String(os ?? "")
    .trim()
    .toLowerCase();
  return v === "windows" || v === "linux" || v === "darwin" ? v : undefined;
}

// A CLIENT artifact (YAML) with one source per pivot statement — collected by the hunt on every endpoint.
export function buildHuntArtifact(
  name: string,
  statements: string[],
  sources: string[],
  description: string,
): string {
  // The artifact is embedded in a raw '''…''' literal on the server: a ''' would end it (G2).
  if (statements.some((q) => q.includes("'''")))
    throw new Error("the VQL may not contain ''' (a triple-quoted string)");
  const unsafe = unsafeVqlCharProblem(statements.join("\n")); // a YAML line break the indent misses (I-1)
  if (unsafe) throw new Error(unsafe);
  const blocks = statements
    .map(
      (q, i) =>
        `  - name: ${sources[i]}\n    query: |\n${q
          .split(/\r?\n/)
          .map((l) => "      " + l)
          .join("\n")}`,
    )
    .join("\n");
  return `name: ${name}\ndescription: "${oneLine(description)}"\ntype: CLIENT\nsources:\n${blocks}\n`;
}
