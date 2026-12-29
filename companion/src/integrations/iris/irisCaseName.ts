// Finding the IRIS case a push or an import names. IRIS (v2.4 and v3) stores the name it was given as
// `#<case id> - <name>`, and answers with that. Comparing it with the plain name never matched, so
// every re-push made one more case (#4376).

import type { IrisCaseRef, IrisRow } from "./irisApi.js";
import { IrisApiError } from "./irisTransport.js";

/** The case search answers `name` on v2.4 and `case_name` on v3. */
const storedName = (row: IrisRow): string => String(row.case_name ?? row.name ?? "");

/** The name without the prefix IRIS adds. Only the case's OWN number is taken off. */
function plainName(row: IrisRow): string {
  const name = storedName(row);
  const prefix = `#${row.case_id} - `;
  return name.startsWith(prefix) ? name.slice(prefix.length) : name;
}

const same = (a: string, b: string): boolean => a.trim().toLowerCase() === b.trim().toLowerCase();

/** The customer a case belongs to: flat on v3, inside `client` on v2.4. */
function customerOf(row: IrisRow): number {
  const client = row.client as IrisRow | null | undefined;
  return Number(row.case_customer_id ?? client?.customer_id);
}

/**
 * The case with exactly this name — never an unrelated case from the search results. When several
 * have the name, the newest one (the case the last push made), with the others listed.
 *
 * A push gives the customer it writes for. A case of another customer with the same name is then not
 * a match: writing there would show one client's evidence to another. When only such a case exists the
 * push stops, unless the name holds the case number (`#12 - ACME`), which can mean one case only.
 */
export function matchCaseByName(
  rows: readonly IrisRow[],
  name: string,
  customerId?: number,
): IrisCaseRef | null {
  const cases = rows.filter((r) => Number.isSafeInteger(Number(r.case_id)) && Number(r.case_id) > 0);
  const numbered = cases.find((r) => plainName(r) !== storedName(r) && same(storedName(r), name));
  if (numbered) return { caseId: Number(numbered.case_id), caseName: storedName(numbered) };

  const matches = cases
    .filter((r) => same(plainName(r), name))
    .sort((a, b) => Number(b.case_id) - Number(a.case_id));
  const allowed = customerId === undefined ? matches : matches.filter((r) => customerOf(r) === customerId);
  const [first, ...others] = allowed;
  if (!first) {
    const foreign = matches[0];
    if (!foreign) return null;
    throw new IrisApiError(
      `IRIS case "${storedName(foreign)}" belongs to another customer than the one set for this IRIS server. ` +
        `Nothing was sent. Enter "${storedName(foreign)}" as the case name to use that case, or enter a new name.`,
      200,
      "api",
    );
  }
  return {
    caseId: Number(first.case_id),
    caseName: storedName(first),
    ...(others.length ? { sameName: others.map((r) => Number(r.case_id)) } : {}),
  };
}
