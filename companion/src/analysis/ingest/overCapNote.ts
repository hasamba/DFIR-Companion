import type { ImportDebugRecorder } from "../importDebug.js";

/**
 * The import note's clause for groups the DFIR_MAX_EVENTS cap cut (#3727). Those rows reach neither
 * timeline — only the stored file holds them — so the clause says where to look and how to keep them.
 * Empty when nothing was cut.
 *
 * It also brings the recorder's own count up to this number: the last-import line and the activity log
 * read the recorder (cutAtLimitFromDebug), and not every parser reports its cuts there.
 */
export function overCapNote(parsed: { groups: number; kept: number }, debug?: ImportDebugRecorder): string {
  const over = parsed.groups - parsed.kept;
  const missing = debug ? over - (debug.summary().omitted.over_event_cap ?? 0) : 0;
  if (missing > 0) debug?.omitted("over_event_cap", missing);
  return over > 0 ? `, ${over} group(s) over the cap (raise DFIR_MAX_EVENTS or search the raw file)` : "";
}
