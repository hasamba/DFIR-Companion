// Event 800, "Pipeline execution details", of the older "Windows PowerShell" log (#4252).
//
// Its three elements have no names: the command line, the engine's context, and the details, which have
// the form of a 4103 `Payload`. The mapper reads fields by name, so the row showed no command, had no
// grade, and every command of one account was one counted row. Here the first and the third element get
// the two field names the mapper already renders, folds on and grades.
//
//   - The command line and the details are graded as TWO texts, never joined: a rule can match across
//     the join (#908). Both are needed. In a script the command line can be only the first line of a
//     here-string (`Add-Type -TypeDefinition @"`), and the evidence is in the details.
//   - One string that holds all elements is not read: a command can hold the words that separate them.
//     A record with only its rendered message keeps the label made from that message. Pure.

import { createHash } from "node:crypto";
import { isPowerShellChannel, PIPELINE_EID, unnamedElement } from "./psAccount.js";
import type { WinEventDef } from "./winEventTables.js";

type Row = Record<string, unknown>;

export interface PipelineRecord {
  /** The event data with `CommandLine` and `Payload` added; the same object when nothing was read. */
  data: Row;
  /** The command line, or "". The details are `data.Payload`. */
  commandLine: string;
  /** Set only when an element was read. */
  def?: WinEventDef;
}

const PIPELINE_DEF: WinEventDef = { label: "Pipeline execution details", severity: "Info" };
// The engine starts its context with these two lines, before any value a command can choose.
const DETAIL_PART = /^\s*DetailSequence=(\d+)\s+DetailTotal=(\d+)\s/;
const DIGEST = 16; // hex characters, as in aggKey.ts

/** The command and the details of an 800 record. Any other record comes back as it is. */
export function readPipelineRecord(channel: string, eid: number, data: Row): PipelineRecord {
  const none = { data, commandLine: "" };
  if (eid !== PIPELINE_EID || !isPowerShellChannel(channel)) return none;
  const element = (position: number): string => unnamedElement(data, position)?.value.trim() ?? "";
  const context = element(2);
  if (!context) return none; // a lone element can be the whole record in one string
  const [commandLine, details] = [element(1), element(3)];
  if (!commandLine && !details) return none;
  const part = DETAIL_PART.exec(`${context}\n`);
  return {
    data: {
      ...data,
      ...(commandLine ? { CommandLine: commandLine } : {}),
      ...(details ? { Payload: details } : {}),
      // Long details fill several records. 4104's names for the same fact, which its readers know.
      ...(part ? { MessageNumber: part[1], MessageTotal: part[2] } : {}),
    },
    commandLine,
    def: PIPELINE_DEF,
  };
}

/**
 * What the fold key needs beside the row's text: a digest of the command, when the text holds only its
 * start. Without it two long commands that differ near the end are one row. `command` is on one line,
 * as the text shows it.
 */
export function pipelineFoldKey(command: string, subject: string): string {
  if (!command || subject.includes(command)) return "";
  return `|cmd=${createHash("sha256").update(command).digest("hex").slice(0, DIGEST)}`;
}
