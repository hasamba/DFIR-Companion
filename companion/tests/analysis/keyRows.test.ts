import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { CaseStore } from "../../src/storage/caseStore.js";
import { AnonControlStore, type AnonControl } from "../../src/analysis/anonControl.js";
import { caseMasker, maskRequest } from "../../src/analysis/ai/maskRequest.js";
import type { ProviderCallContext } from "../../src/analysis/ai/providerCallContext.js";
import { keyRowMasker, keyRowValues } from "../../src/analysis/keyRows.js";
import { parseSiemExport } from "../../src/analysis/siemImport.js";
import type { ForensicEvent } from "../../src/analysis/stateTypes.js";
import {
  at,
  BEGIN_LINE,
  END_LINE,
  keyLine,
  printedKey,
  row,
  rowsOf,
  stateWith,
} from "../helpers/keyRowFixtures.js";

// #4277: a key printed to a log arrives one row per line; no body row holds the BEGIN line.

describe("keyRowValues", () => {
  it("takes every full line and the short last line of a key", () => {
    const key = printedKey();
    expect(keyRowValues(rowsOf(key.lines, "k")).sort()).toEqual([...key.full, key.last].sort());
  });

  it("takes both keys when the BEGIN and END rows of two keys were folded into one row each", () => {
    const one = printedKey();
    const two = printedKey();
    const events = [
      row("b", BEGIN_LINE, 0, { endTimestamp: at(300), count: 2 }),
      ...rowsOf([...one.full, one.last], "a", 1),
      ...rowsOf([...two.full, two.last], "c", 301),
      row("e", END_LINE, 6, { endTimestamp: at(306), count: 2 }),
    ];
    expect(keyRowValues(events).sort()).toEqual([...one.full, one.last, ...two.full, two.last].sort());
  });

  it("reads OpenSSH and PGP widths, padded lines and PuTTY files", () => {
    const openssh = printedKey(3, 70);
    const pgp = printedKey(3, 76);
    expect(keyRowValues(rowsOf(openssh.lines, "o"))).toEqual(expect.arrayContaining([...openssh.full]));
    expect(keyRowValues(rowsOf(pgp.lines, "p"))).toEqual(expect.arrayContaining([...pgp.full]));
    const padded = `${keyLine(62)}==`;
    expect(keyRowValues(rowsOf([BEGIN_LINE, padded, END_LINE], "q"))).toEqual([padded]);
    const full = keyLine(64);
    const last = keyLine(20);
    const putty = ["Private-Lines: 2", full, last, `Private-MAC: ${"ab12".repeat(16)}`];
    expect(keyRowValues(rowsOf(putty, "t")).sort()).toEqual([full, last].sort());
  });

  it("leaves a certificate printed before the key, and lines without a first line", () => {
    const cert = printedKey();
    const key = printedKey();
    const events = [...rowsOf(cert.full, "c", 0), ...rowsOf(key.lines, "k", 120)];
    const values = keyRowValues(events);
    for (const line of cert.full) expect(values).not.toContain(line);
    expect(keyRowValues(rowsOf(cert.full, "x"))).toEqual([]);
  });

  it("leaves rows of another host inside the time window, and rows more than a minute later", () => {
    const key = printedKey();
    const other = keyLine(64);
    const late = keyLine(64);
    const events = [
      ...rowsOf(key.lines, "k"),
      row("o", other, 2, { asset: "host-b", description: `Elastic: ${other} @ host-b` }),
      row("l", late, 90),
    ];
    const values = keyRowValues(events);
    expect(values).not.toContain(other);
    expect(values).not.toContain(late);
  });

  it("groups rows with no host, and undated rows, only with their own kind", () => {
    const key = printedKey();
    const hostless = rowsOf(key.lines, "n", 0, { asset: undefined });
    expect(keyRowValues(hostless)).toContain(key.full[0]);
    expect(keyRowValues([hostless[0], ...rowsOf(key.full, "h", 1)])).toEqual([]);
    const undated = rowsOf(key.lines, "u", 0, { timestamp: "" });
    expect(keyRowValues(undated)).toContain(key.full[0]);
    expect(keyRowValues([undated[0], ...rowsOf(key.full, "d", 1)])).toEqual([]);
  });

  it("leaves hex hashes, ordinary words of the same program and a last line under 16 characters", () => {
    const key = printedKey(3, 64, 12);
    const hex = "ab".repeat(32);
    const events = [...rowsOf(key.lines, "k"), row("h", hex, 2), row("w", "done", 3)];
    const values = keyRowValues(events);
    expect(values).not.toContain(hex);
    expect(values).not.toContain("done");
    expect(values).not.toContain(key.last);
  });

  it("takes a short line only from the program that printed the full lines", () => {
    const key = printedKey();
    const stray = keyLine(32);
    const events = [
      ...rowsOf(key.lines, "k"),
      row("s", stray, 2, { description: `sshd: session ${stray} @ host-a` }),
    ];
    expect(keyRowValues(events)).not.toContain(stray);
  });

  it.each([
    ["CERTIFICATE", "a certificate"],
    ["PUBLIC KEY", "a public key"],
  ])("takes nothing after the first line of %s", (mark) => {
    const dashes = "-".repeat(5);
    const lines = [
      `${dashes}BEGIN ${mark}${dashes}`,
      keyLine(64),
      keyLine(64),
      `${dashes}END ${mark}${dashes}`,
    ];
    expect(keyRowValues(rowsOf(lines, "p"))).toEqual([]);
  });

  it("is no first line when the whole key stands on one row", () => {
    const line = keyLine(64);
    const events = [row("a", `${BEGIN_LINE}\\n${keyLine(64)}\\n${END_LINE}`), row("b", line, 1)];
    expect(keyRowValues(events)).toEqual([]);
  });

  it("hides a value glued to other text", () => {
    const key = printedKey();
    const hide = keyRowMasker(rowsOf(key.lines, "k"))!;
    expect(hide(`/x/${key.full[0]}`)).toBe("/x/[REDACTED_SECRET]");
    expect(hide(`${key.full[1]}${key.full[2]}`)).toBe("[REDACTED_SECRET][REDACTED_SECRET]");
  });
});

async function maskingCtx(over: Partial<AnonControl> = {}): Promise<ProviderCallContext> {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-key-rows-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const anonStore = new AnonControlStore(cases);
  await anonStore.save("c1", { ...(await anonStore.load("c1")), enabled: true, ...over });
  return {
    log: { debug: () => {}, info: () => {}, warn: () => {}, error: () => {} } as never,
    opts: { anonStore },
  };
}

function imported(lines: readonly string[]): ForensicEvent[] {
  const ndjson = lines
    .map((message, i) =>
      JSON.stringify({ "@timestamp": at(i), message, host: { name: "host-a" }, agent: { type: "filebeat" } }),
    )
    .join("\n");
  return parseSiemExport(ndjson).events as ForensicEvent[];
}

const promptOf = (events: readonly ForensicEvent[]): string =>
  events.map((e) => `[${e.timestamp}] ${e.description}`).join("\n");

describe("the masked request (#4277)", () => {
  it("hides every line of a shipped key, keeps the state, and does not bring the lines back", async () => {
    const key = printedKey();
    const events = imported(key.lines);
    const before = JSON.stringify(events);
    const out = await maskRequest(await maskingCtx(), "c1", stateWith(events), {
      userPrompt: promptOf(events.slice(1)), // one prompt with both marks already hides the block
    });
    for (const line of [...key.full, key.last]) {
      expect(out.plainPrompt).toContain(line);
      expect(out.maskedPrompt).not.toContain(line);
      expect(out.anon!.restore(out.maskedPrompt)).not.toContain(line);
    }
    expect(JSON.stringify(out.anon!.pairs())).not.toContain(key.full[0]);
    expect(JSON.stringify(out.anon!.discoveries())).not.toContain(key.full[0]);
    expect(JSON.stringify(events)).toBe(before);
  });

  it("hides lines that only the passed rows hold", async () => {
    const key = printedKey();
    const [begin, ...rest] = rowsOf(key.lines, "k");
    const m = await caseMasker(
      await maskingCtx(),
      "c1",
      stateWith([begin]),
      undefined,
      undefined,
      undefined,
      rest,
    );
    expect(m.mask(promptOf(rest))).not.toContain(key.full[0]);
  });

  it.each([{ enabled: false }, { redactSecrets: false }])("changes nothing with %o", async (off) => {
    const key = printedKey();
    const events = rowsOf(key.lines, "k");
    const out = await maskRequest(await maskingCtx(off), "c1", stateWith(events), {
      userPrompt: promptOf(events),
    });
    for (const line of key.full) expect(out.maskedPrompt).toContain(line);
  });
});

// #4291: a promoted row has no BEGIN row beside it, so its own shape has to say what it is.

const PROMOTED = { promotedAt: at(3600) };

async function masked(text: string, over: Partial<ForensicEvent>): Promise<string> {
  const events = [row("a", text, 0, over)];
  const m = await caseMasker(await maskingCtx(), "c1", stateWith(events));
  return m.mask(promptOf(events));
}

/** Text of exactly this width from a repeated part. */
const cut = (part: string, width: number): string => part.repeat(width).slice(0, width);
const utf16 = (text: string): string => Buffer.from(text, "utf16le").toString("base64");

describe("a promoted row (#4291)", () => {
  /** A line the word check leaves alone: its pieces are one or two characters. */
  const mixed = (width: number): string => cut("aB3+xY7/qR9k", width);
  /** A line the word check reads as words. */
  const wordy = (width: number): string => `${cut("Synthetic/Fixed/Key/Line/", width - 4)}Zz12`;

  it("hides a lone key line at each width", async () => {
    for (const width of [64, 70, 76]) {
      expect(await masked(mixed(width), PROMOTED)).not.toContain(mixed(width));
      expect(await masked(mixed(width), {})).toContain(mixed(width));
    }
  });

  it.each([
    ["a mixed", mixed(32)],
    ["a word-shaped", wordy(32)],
    ["a word-shaped 16", wordy(16)],
  ])("hides %s short line right before its END mark (#4368)", async (_name, last) => {
    expect(await masked(`${last} ${END_LINE}`, PROMOTED)).not.toContain(last);
    expect(await masked(`${last} ${END_LINE}`, {})).toContain(last);
  });

  it.each([
    ["a written line break", "\\n", END_LINE],
    ["a JSON line break written twice", "\\\\r\\\\n", END_LINE],
    ["a syslog line break", "#012", END_LINE],
    ["an indented END mark", `\n${" ".repeat(12)}`, END_LINE],
    ["a PuTTY key's MAC line", "\n", `Private-MAC: ${"0f".repeat(20)}`],
  ])("hides a word-shaped last line before %s (#4368)", async (_name, gap, mark) => {
    expect(await masked(`${wordy(32)}${gap}${mark}`, PROMOTED)).not.toContain(wordy(32));
  });

  it.each(["\\n", "\\r\\n", "`n", "#012", "#015#012"])(
    "hides a full and a last line between written line breaks %s (#4368)",
    async (br) => {
      const out = await masked(["chunk 2: ", mixed(64), wordy(32), END_LINE].join(br), PROMOTED);
      expect(out).not.toContain(mixed(64));
      expect(out).not.toContain(wordy(32));
    },
  );

  it("leaves a word that does not stand right before the END mark (#4368)", async () => {
    const word = "KeyMaterialDetection2024";
    const text = `rule ${word} matched ${END_LINE}`;
    expect(await masked(text, PROMOTED)).toContain(word);
  });

  it.each([
    ["a SHA-256 in hex", "ab12".repeat(16)],
    ["a SHA-384 integrity value", `integrity sha384-${keyLine(64)}`],
    ["a Unix path", `open /${cut("opt/WebServer2/Modules/AuthHandlers/", 63)}`],
    ["a long name", cut("GetRemoteComputerInformation2FromServer", 70)],
    ["encoded PowerShell of 64", `powershell.exe -nop -enc ${utf16("Get-Process lsass | fl *")}`],
    ["encoded PowerShell of 76", `powershell.exe -nop -enc ${utf16("Get-Process lsass | fl * ;#1")}`],
  ])("sends %s as it does for a row that was not promoted", async (_name, text) => {
    expect(await masked(text, PROMOTED)).toBe(await masked(text, {}));
  });
});
