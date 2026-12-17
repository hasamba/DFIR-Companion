/**
 * The import note's clause for groups the DFIR_MAX_EVENTS cap cut (#3727). Those rows reach neither
 * timeline — only the stored file holds them — so the clause says where to look and how to keep them.
 * Empty when nothing was cut.
 */
export function overCapNote(parsed: { groups: number; kept: number }): string {
  const over = parsed.groups - parsed.kept;
  return over > 0 ? `, ${over} group(s) over the cap (raise DFIR_MAX_EVENTS or search the raw file)` : "";
}
