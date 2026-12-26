// The grade of a logged PowerShell script that names a security setting (#4163): High only when the
// script also writes one (scriptSettingWrite.ts). Every other rule on the record counts as before.
//
// Windows cuts a long script into several 4104 records, and the write can be in another one than the
// name. So a cut script is judged over ALL its parts. mapWindows grades such a part as it always did, and
// an import that sees every record lowers the row at the end, when each part is there and none of them,
// and no place where two parts meet, holds a write. A caller without this ledger keeps the High.

import { firstStr, getCI, isObject, str, windowsEventDataRaw } from "./siemFieldPick.js";
import type { MappedEvent } from "./siemImport.js";
import { writesSetting } from "./scriptSettingWrite.js";
import { worstSeverity, type Severity } from "./stateTypes.js";
import { scriptBlockGrades, type ScriptSignal } from "./tradecraftRules.js";

type Row = Record<string, unknown>;

/** Windows cuts one event at about 32,000 characters: a longer text may not be whole. */
const WHOLE_TEXT_MAX = 30_000;
/** A cut can fall inside a word, so the text around it is read once more, joined. */
const SEAM = 80;
/** Cut scripts followed in one import. The parts of any further one keep their grade. */
const BLOCKS_MAX = 50_000;

interface Grade {
  severity: Severity;
  mitre: string[];
}

// The grade a part gets when its whole script turns out to hold no write, kept beside the record so
// that the part is not graded twice.
const gradeWithoutWrite = new WeakMap<object, Grade>();

function raised(base: Grade, signal: ScriptSignal | null): Grade {
  if (!signal) return base;
  const bySignal = signal.weight === "strong" ? "High" : signal.weight === "weak" ? "Medium" : base.severity;
  return {
    severity: worstSeverity(base.severity, bySignal),
    mitre: [...new Set([...base.mitre, ...signal.mitre])],
  };
}

const fieldOf = (data: Row, key: string): string => str(getCI(data, key)).trim();

// "Creating Scriptblock text (2 of 5):". Some sources keep only this line, not the two number fields.
const PART_HEADER = /\(\d+\s+of\s+(\d+)\)/i;
// scriptBlockFragments.ts joined the parts of a Velociraptor export, and may have cut the result.
const JOINED_NOTE = /\[reassembled from [^\]\n]{1,40} script-block parts\]\s*$/;

/** False for one part of a cut script. A record that says nothing about parts is a whole one. */
function isWhole(record: Row, data: Row): boolean {
  const [total, number] = [fieldOf(data, "MessageTotal"), fieldOf(data, "MessageNumber")];
  if (![total, number].every((n) => n === "" || n === "1")) return false;
  if (JOINED_NOTE.test(str(getCI(data, "ScriptBlockText")).slice(-SEAM))) return false;
  const stated = total ? undefined : PART_HEADER.exec(firstStr(record, ["message", "Message"]))?.[1];
  return stated === undefined || Number(stated) === 1;
}

/** `base` raised by what the logged script (4104) or pipeline (4103) of a Windows record holds. */
export function gradeLoggedScript(record: Row, data: Row, text: string, base: Grade): Grade {
  const { signal, withoutSettings } = scriptBlockGrades(text);
  const grade = raised(base, signal);
  if (signal === withoutSettings) return grade; // no setting rule matched
  const lower = raised(base, withoutSettings);
  if (!isWhole(record, data)) {
    gradeWithoutWrite.set(record, lower);
    return grade;
  }
  return text.length > WHOLE_TEXT_MAX || writesSetting(text) ? grade : lower;
}

interface Block {
  total: number;
  /** The first and last characters of each part, by its number. */
  parts: Map<number, { head: string; tail: string }>;
  /** A part holds a write, or the parts do not fit together. */
  keep: boolean;
}

/** A row that is lowered when its whole script holds no write. */
export interface HeldPart {
  block: string;
  lower: Grade;
}

export interface ScriptPartsLedger {
  /** Note one Windows record and its row. The answer is set for a row whose grade can still change. */
  note(record: Row, row: MappedEvent): HeldPart | undefined;
  /** The row with its final grade, once every record of the import was noted. */
  settle(row: MappedEvent, held: HeldPart): MappedEvent;
}

function notePart(block: Block, total: number, number: number, text: string): void {
  const [head, tail] = [text.slice(0, SEAM), text.slice(-SEAM)];
  const known = block.parts.get(number);
  const fits =
    total === block.total &&
    Number.isInteger(number) &&
    number >= 1 &&
    number <= total &&
    text.length <= WHOLE_TEXT_MAX &&
    (!known || (known.head === head && known.tail === tail));
  if (!known) block.parts.set(number, { head, tail });
  if (!fits || (!block.keep && writesSetting(text))) block.keep = true;
}

function holdsNoWrite(block: Block | undefined): boolean {
  if (!block || block.keep || block.parts.size !== block.total) return false;
  for (let n = 1; n < block.total; n += 1) {
    const [before, after] = [block.parts.get(n), block.parts.get(n + 1)];
    if (!before || !after) return false;
    // The XML reader drops the spaces at the ends of a part, so a cut may hide one.
    if (writesSetting(before.tail + after.head) || writesSetting(`${before.tail} ${after.head}`))
      return false;
  }
  return true;
}

export function createScriptPartsLedger(): ScriptPartsLedger {
  const blocks = new Map<string, Block>();
  const verdicts = new Map<string, boolean>();
  return {
    note(record, row) {
      if (!row.canonical) return undefined; // not a Windows record
      const data = windowsEventDataRaw(record);
      if (!isObject(data)) return undefined;
      const id = fieldOf(data, "ScriptBlockId").toLowerCase();
      if (!id || isWhole(record, data)) return undefined;
      const key = `${(row.asset ?? "").toLowerCase()}|${id}`;
      const total = Number(fieldOf(data, "MessageTotal"));
      const block = blocks.get(key) ?? { total, parts: new Map(), keep: false };
      if (!blocks.has(key)) {
        if (blocks.size >= BLOCKS_MAX) return undefined;
        blocks.set(key, block);
      }
      notePart(block, total, Number(fieldOf(data, "MessageNumber")), str(getCI(data, "ScriptBlockText")));
      const lower = gradeWithoutWrite.get(record);
      return lower ? { block: key, lower } : undefined;
    },
    settle(row, held) {
      const clean = verdicts.get(held.block) ?? holdsNoWrite(blocks.get(held.block));
      verdicts.set(held.block, clean);
      return clean ? { ...row, severity: held.lower.severity, mitre: [...held.lower.mitre] } : row;
    },
  };
}

/** The same for an import that holds every record: `rows[i]` was mapped from `records[i]`. */
export function settleScriptParts(records: readonly Row[], rows: readonly MappedEvent[]): MappedEvent[] {
  const ledger = createScriptPartsLedger();
  const held = rows.map((row, i) => ledger.note(records[i], row));
  return rows.map((row, i) => {
    const part = held[i];
    return part ? ledger.settle(row, part) : row;
  });
}
