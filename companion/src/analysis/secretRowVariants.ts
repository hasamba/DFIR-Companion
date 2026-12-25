// Which web request row a written-out key belongs to (#4146).
//
// Web rows are grouped by client, page and answer, and the query string is dropped. Two requests with two
// different keys were then one row, which showed the first key only: the analyst never learned that a
// second key must be changed too. A row is now also told apart by the key it carries.
//
// BOUNDED, because the client writes the query: one client on one page gets SECRET_ROWS_MAX rows of its
// own, in file order, and every further key shares one row that says so. Sign-in tokens and passwords are
// not told apart (secretSpillRules.ts): a web app may put a new token in each address. Pure but for the
// counts one import holds.

export const SECRET_ROWS_MAX = 5;

export interface SecretSpill {
  families: string[];
  keys: string[];
}

export interface SecretRow {
  /** The part of the row's key that names the secret: hex and family names only. */
  segment: string;
  /** What the row says when further keys share it, else "". */
  words: string;
}

/** `base`: the row's key without the secret, path included. */
export type SecretRows = (base: string, spill: SecretSpill | null) => SecretRow;

const SHARED_WORDS =
  `more than ${SECRET_ROWS_MAX} different keys from this client on this page: ` +
  "this row holds the further ones, the log names each";

/** Without an import's counts: told apart by the family alone. */
export const secretFamilyRow: SecretRows = (_base, spill) => ({
  segment: spill?.families.join(",") ?? "",
  words: "",
});

/** One import's counts. */
export function createSecretRows(): SecretRows {
  const seen = new Map<string, Set<string>>();
  return (base, spill) => {
    const family = secretFamilyRow(base, spill);
    if (!spill?.keys.length) return family;
    const id = spill.keys.join("+");
    const known = seen.get(base) ?? new Set<string>();
    seen.set(base, known);
    if (known.has(id)) return { ...family, segment: `${family.segment}:${id}` };
    if (known.size >= SECRET_ROWS_MAX) return { segment: "more", words: SHARED_WORDS };
    known.add(id);
    return { ...family, segment: `${family.segment}:${id}` };
  };
}
