import { createHash } from "node:crypto";
import { boundedTextTo, stripNoteBrackets } from "./aggKey.js";
import { DESCRIPTION_BASE_MAX } from "./derivedNote.js";
import { oneLine, type MappedEvent } from "./siemImport.js";

// Rows of a Defender export that read the same but are not the same (#4109).
//
// A row's text names the file and the actor, not the command line or the folder. The super-timeline
// knows a row by its time, text and host, so two commands one server started at one recorded time
// became one row there even when the import kept them apart. So did two ports of one address tested at
// one recorded time (#4156). Such rows, and only they, say what tells them apart: a text changed on every row would double each one when a case imports its export again.
//
// EVERY row of such a group is marked, not all but the first, so the text does not depend on the
// order an export lists its rows in.

const SHOWN_MAX = 240;
const DIGEST = 16;

const textKey = (r: MappedEvent): string => `${r.timestamp}\u001f${r.description}\u001f${r.asset ?? ""}`;

/** The value on one line without note brackets; a digest of the original when that changed or cut it. */
function shown(value: string): string {
  const line = oneLine(stripNoteBrackets(value));
  if (line === value && line.length <= SHOWN_MAX) return line;
  const digest = createHash("sha256").update(value).digest("hex").slice(0, DIGEST);
  return `${line.slice(0, SHOWN_MAX - DIGEST - 1)}#${digest}`;
}

interface Differs {
  command: boolean;
  path: boolean;
  port: boolean;
}

function differencesIn(group: readonly MappedEvent[]): Differs {
  const [first, ...rest] = group;
  return {
    command: rest.some((r) => (r.commandLine ?? "") !== (first.commandLine ?? "")),
    path: rest.some((r) => (r.path ?? "") !== (first.path ?? "")),
    port: rest.some((r) => r.port !== first.port),
  };
}

function marked(row: MappedEvent, differs: Differs): MappedEvent {
  const marks = [
    differs.command && row.commandLine ? ` [command: ${shown(row.commandLine)}]` : "",
    differs.path && row.path ? ` [path: ${shown(row.path)}]` : "",
    differs.port && row.port ? ` [port: ${row.port}]` : "",
  ].join("");
  if (!marks) return row;
  // Bounded where a later note clips its base text, so no note can cut the mark off.
  return { ...row, description: boundedTextTo(`${row.description}${marks}`, DESCRIPTION_BASE_MAX) };
}

/** The rows, with the command, path or port added to each one that would otherwise read like another. */
export function tellApart(rows: readonly MappedEvent[]): MappedEvent[] {
  const groups = new Map<string, MappedEvent[]>();
  for (const r of rows) {
    const key = textKey(r);
    const group = groups.get(key);
    if (group) group.push(r);
    else groups.set(key, [r]);
  }
  const differs = new Map<string, Differs>();
  for (const [key, group] of groups) {
    if (group.length < 2) continue;
    const d = differencesIn(group);
    if (d.command || d.path || d.port) differs.set(key, d);
  }
  if (!differs.size) return [...rows];
  return rows.map((r) => {
    const d = differs.get(textKey(r));
    return d ? marked(r, d) : r;
  });
}
