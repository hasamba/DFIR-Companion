import { describe, expect, it } from "vitest";
import { streamReferences, type StreamReference } from "../../src/analysis/downloadExecution.js";

// #3879: the stream-reference regex backtracked super-linearly on a long run of file-name
// characters with no `.ext:` after it — a shellcode byte array in a PowerShell command line
// took seconds per row. The rewrite must find exactly what the old pattern found.

const LEGACY_STREAM_REF =
  /(?:^|[\s"'=,(])((?:[A-Za-z]:\\|\\\\|\.{1,2}\\)?[^\s"'<>|:*?]*?[^\s"'<>|:*?\\]+\.[A-Za-z0-9]{1,8}):([A-Za-z0-9_$.\-{}]{1,255})(?=[\s"',)]|$)/g;

function legacyStreamReferences(text: string): StreamReference[] {
  const out: StreamReference[] = [];
  LEGACY_STREAM_REF.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = LEGACY_STREAM_REF.exec(text)) && out.length < 4) {
    const file = m[1];
    const stream = m[2].replace(/[.,;]+$/, "");
    if (!stream || /^[A-Za-z]$/.test(file)) continue;
    out.push({ file, stream, absolute: /^(?:[A-Za-z]:\\|\\\\)/.test(file) });
  }
  return out;
}

function timed(input: string): { ms: number; refs: StreamReference[] } {
  const start = performance.now();
  const refs = streamReferences(input);
  return { ms: performance.now() - start, refs };
}

const byteArrayLine = (n: number): string =>
  "powershell -nop -w hidden -c [Byte[]]$buf=@(" +
  Array.from({ length: n }, (_, i) => `0x${(i % 256).toString(16).padStart(2, "0")}`).join(",") +
  ");$p=[System.Runtime.InteropServices.Marshal]::AllocHGlobal($buf.Length)";

describe("streamReferences stays linear on long command lines (#3879)", () => {
  it.each([
    ["900-element shellcode byte array", byteArrayLine(900)],
    ["comma-separated single characters", "a,".repeat(2048)],
    ["alternating = and (", "=(".repeat(2048)],
    ["drive path then a long comma run", "C:\\" + "x,".repeat(2046)],
  ])("%s finishes fast and finds nothing", (_label, input) => {
    const { ms, refs } = timed(input);
    expect(refs).toEqual([]);
    expect(ms).toBeLessThan(200);
  });

  it("a long line of real references is still bounded and fast", () => {
    const { ms, refs } = timed(",a.txt:s".repeat(682));
    expect(refs).toHaveLength(4);
    expect(ms).toBeLessThan(200);
  });
});

describe("streamReferences matches the legacy pattern exactly (#3879)", () => {
  it.each([
    "rundll32 C:\\Users\\x\\notes.txt:payload.dll,Entry",
    "wscript notes.txt:run.js",
    'type "notes.txt:payload.dll" > x.exe',
    "\\\\srv\\share\\a.txt:s",
    "..\\a.b.txt:x",
    "=.xx:a",
    "C:\\a.txt",
    "a.b.c.exe:zone.identifier",
    "cmd /c C:\\Windows\\System32\\cmd.exe",
    ".\\x\\.y.z:q",
  ])("curated input %s", (input) => {
    expect(streamReferences(input)).toEqual(legacyStreamReferences(input));
  });

  it("seeded random inputs give identical results", () => {
    const alphabet = [..." \"'=,(<>|:*?\\.", ..."aZx9_$-{}", ")", "C:\\", "\\\\", ".txt", ":s"];
    let seed = 0x3879;
    const rand = (n: number): number => {
      seed = (seed * 1103515245 + 12345) >>> 0;
      return seed % n;
    };
    for (let i = 0; i < 4000; i++) {
      const len = 1 + rand(24);
      let s = "";
      for (let j = 0; j < len; j++) s += alphabet[rand(alphabet.length)];
      expect(streamReferences(s), JSON.stringify(s)).toEqual(legacyStreamReferences(s));
    }
  });
});
