// Finding the IRIS case a push or an import names. IRIS (v2.4 and v3) stores the name it was given as
// `#<case id> - <name>`, and answers with that. Comparing it with the plain name never matched, so
// every re-push made one more case (#4376).

import type { IrisCaseRef, IrisRow } from "./irisApi.js";

/** The case search answers `name` on v2.4 and `case_name` on v3. */
const storedName = (row: IrisRow): string => String(row.case_name ?? row.name ?? "");

/** The name without the prefix IRIS adds. Only the case's OWN number is taken off. */
function plainName(row: IrisRow): string {
  const name = storedName(row);
  const prefix = `#${row.case_id} - `;
  return name.startsWith(prefix) ? name.slice(prefix.length) : name;
}

const same = (a: string, b: string): boolean => a.trim().toLowerCase() === b.trim().toLowerCase();

/**
 * The case with exactly this name, typed with or without the IRIS prefix — never an unrelated case
 * from the search results. When several have the name, the newest one (the case the last
 * push made), with the others listed.
 */
export function matchCaseByName(rows: readonly IrisRow[], name: string): IrisCaseRef | null {
  const matches = rows
    .filter((r) => same(storedName(r), name) || same(plainName(r), name))
    .filter((r) => Number.isSafeInteger(Number(r.case_id)) && Number(r.case_id) > 0)
    .sort((a, b) => Number(b.case_id) - Number(a.case_id));
  const [first, ...others] = matches;
  if (!first) return null;
  return {
    caseId: Number(first.case_id),
    caseName: storedName(first),
    ...(others.length ? { sameName: others.map((r) => Number(r.case_id)) } : {}),
  };
}
