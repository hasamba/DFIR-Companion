// A stored process row drops the program's path from the start of its command line, because another field
// of the row holds it (stripImagePrefix, renderCommandLine.ts): "CommandLine=… -u svc:<password>" with
// "NewProcessName=C:\...\curl.exe". A password that is known only by the program in front of it was
// readable in such a row (#4256). Here the name stands in its place while those passes run.
//
// PURE — no I/O.

const DROPPED = /\b(Parent)?CommandLine=…(?=[ \t])/g;
const FIELD_VALUE = "=([^\\n]{1,400}?)(?= - \\w+=| @ | …|$)";
const OWN_IMAGE = new RegExp(`\\b(?:NewProcessName|Image)${FIELD_VALUE}`, "g");
const PARENT_IMAGE = new RegExp(`\\bParent(?:Image|ProcessName)${FIELD_VALUE}`, "g");
const PROGRAM = /^[\w.-]{1,40}$/;

/** The program name in the last such field of `line`, or "". */
function programIn(line: string, field: RegExp): string {
  let name = "";
  for (const m of line.matchAll(field)) name = m[1].trim().split(/[\\/]/).pop() || name;
  const bare = name.replace(/\.exe$/i, "");
  return PROGRAM.test(bare) ? bare : "";
}

function nameLine(line: string, mark: string): string {
  if (!line.includes("CommandLine=…")) return line;
  const own = programIn(line, OWN_IMAGE);
  const parent = programIn(line, PARENT_IMAGE);
  return line.replace(DROPPED, (m, isParent?: string) => {
    const name = isParent ? parent : own;
    return name ? `${m}${mark}${name}` : m;
  });
}

// A private-use character that the text does not hold, so only what was put in is taken out.
const MARKS = Array.from({ length: 32 }, (_v, i) => String.fromCharCode(0xe010 + i));

/** `pass` over `text` with the dropped program names in place; they are not in the result. */
export function withProgramNames(text: string, pass: (named: string) => string): string {
  const mark = text.includes("CommandLine=…") ? MARKS.find((m) => !text.includes(m)) : undefined;
  if (mark === undefined) return pass(text);
  const named = text
    .split("\n")
    .map((line) => nameLine(line, mark))
    .join("\n");
  return pass(named).replace(new RegExp(`${mark}[\\w.-]{1,40}`, "g"), "");
}
