// An application that reads many mailboxes and file stores (graphAppWideRead.ts), shortly after a new
// secret or certificate was added to it: High. Both rows are weak alone — an administrator adds a
// credential, a backup service reads mailboxes — and together they are how a stolen admin session is
// turned into an app that takes the data.
//
// The two halves come from different logs (Entra audit, Graph requests), usually separate uploads, so
// this is a merge-chain pass over blocks the importers stamp, never over description text, as the
// new-credential sign-in is (entraAppCredentialSignIn.ts, #4008). Only raises.
//
// The credential must come before the app's FIRST wide read in the upload. An app that read this way
// already, a backup service whose secret is changed on schedule, stays as it is: raising it would give a
// High for every routine change. The credential itself is graded by the audit import in both cases.

import type { EntraAppReadBlock, EntraCredentialAddBlock } from "./canonicalEntra.js";
import { appendDerivedNote } from "./derivedNote.js";
import { worstSeverity, type ForensicEvent } from "./stateTypes.js";

/** The registered note name (derivedNoteNames.ts). */
export const APP_CREDENTIAL_READ_MARKER = "[new credential read:";
const WINDOW_MS = 24 * 60 * 60 * 1000;

interface Add {
  time: number;
  block: EntraCredentialAddBlock;
}

const isForApp = (add: EntraCredentialAddBlock, read: EntraAppReadBlock): boolean =>
  (!!read.spId && add.subjectId === read.spId) ||
  (!!read.appId && (add.appId === read.appId || add.subjectId === read.appId));

function reason({ time, block }: Add): string {
  const name = block.keyName ? ` "${block.keyName.slice(0, 40)}"` : "";
  const by = block.by ? ` by ${block.by.slice(0, 80)}` : "";
  return `within 24 hours after a credential was added to this application (${new Date(time).toISOString()}, key ${block.keyId.slice(0, 8)}${name}${by})`;
}

/** The merge-chain pass: raise each app's wide read that follows a credential add the case holds. */
export function raiseAppCredentialReads(events: readonly ForensicEvent[]): ForensicEvent[] {
  const adds: Add[] = events.flatMap((e) => {
    const block = e.canonical?.entraCredentialAdd;
    const time = Date.parse(e.timestamp);
    return block && Number.isFinite(time) ? [{ time, block }] : [];
  });
  if (!adds.length) return [...events];
  return events.map((e) => {
    const read = e.canonical?.entraAppRead;
    if (!e.canonical || !read || read.raised) return e;
    const start = Date.parse(e.timestamp);
    const add = adds
      .filter((a) => a.time <= start && start - a.time <= WINDOW_MS && isForApp(a.block, read))
      .sort((a, b) => b.time - a.time)[0];
    if (!add) return e;
    return {
      ...e,
      severity: worstSeverity(e.severity, "High"),
      mitreTechniques: [...new Set([...(e.mitreTechniques ?? []), "T1098.001"])],
      description: appendDerivedNote(e.description, APP_CREDENTIAL_READ_MARKER, reason(add)),
      canonical: { ...e.canonical, entraAppRead: { ...read, raised: true } },
    };
  });
}
