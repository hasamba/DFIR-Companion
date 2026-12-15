import { describe, it, expect } from "vitest";
import { wordRunBefore } from "../../src/analysis/wordRunBefore.js";
import {
  NETBIOS_ACCT,
  freshQualifier,
  replaceNetbiosAccounts,
  type NetbiosMatch,
} from "../../src/analysis/anonUsernames.js";
import { localStartAfterCard } from "../../src/analysis/anonCardEdges.js";

// #3651: the anonymizer's DOMAIN\user scan read the word before each match with
// `/[\p{L}\p{N}]+$/u` over a 256-unit slice that starts no earlier than the previous match. It now
// uses #3619's backward walk with a lower bound. The output must stay byte-identical.

function lcg(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s / 2 ** 32;
  };
}

const ASTRAL = "\u{1D400}"; // MATHEMATICAL BOLD CAPITAL A — a letter outside the BMP

// Verbatim copies of the code before #3651: the old back-read and the scan that used it.
const OLD_WORD_BEFORE = /[\p{L}\p{N}]+$/u;
const OLD_LOCAL_BEFORE = /(?<![\w.%+@-])[A-Za-z0-9._%+-]{2,}@$/;
const OLD_QUALIFIER_TAIL = /(?<![\\/:.\w-])\p{L}[\p{L}\p{N}.-]{1,14}$/u;

function oldWordStart(text: string, at: number, floor: number): number {
  const run = OLD_WORD_BEFORE.exec(text.slice(Math.max(floor, at - 256), at))?.[0].length ?? 0;
  return at - run;
}

function oldReplaceNetbiosAccounts(text: string, mint: (m: NetbiosMatch) => string): string {
  let out = "";
  let last = 0;
  for (const m of text.matchAll(NETBIOS_ACCT)) {
    const start = oldWordStart(text, m.index, last);
    const read = OLD_LOCAL_BEFORE.exec(text.slice(Math.max(last, start - 256), start))?.[0] ?? "";
    const from = start - read.length;
    const local = read.slice(localStartAfterCard(text, from) - from);
    const account = text.slice(start, m.index + m[0].length);
    const slash = account.lastIndexOf("\\");
    const end = m.index + m[0].length;
    const hit = {
      account,
      qualifier: account.slice(0, slash),
      user: account.slice(slash + 1),
      after: text[end] ?? "",
    };
    out += text.slice(last, start - local.length) + mint({ ...hit, local: local.slice(0, -1) });
    last = end;
  }
  return out + text.slice(last);
}

function oldFreshQualifierText(before: string): string | null {
  const m = OLD_QUALIFIER_TAIL.exec(before);
  return m ? before.slice(oldWordStart(before, m.index, 0)) : null;
}

// A mint that prints every field, so any change in what the scan read shows in the output.
const mint = ({ account, qualifier, user, local, after }: NetbiosMatch): string =>
  `[${account}|${qualifier}|${user}|${local}|${after}]`;

const PARTS = [
  "a",
  "Z",
  "é",
  "Ü",
  ASTRAL,
  "\uD835", // a lone high surrogate
  "\uDC00", // a lone low surrogate
  "1",
  "٣",
  " ",
  "\\",
  "-",
  "_",
  "\u{1F642}",
  ".",
  "CORP\\jdoe",
  "élan\\bob",
  "x@",
  "DC-01\\svc$",
  "\\\\",
];

function randomText(r: () => number, maxLen: number): string {
  let text = "";
  const len = Math.floor(r() * maxLen);
  for (let k = 0; k < len; k++) text += PARTS[Math.floor(r() * PARTS.length)];
  return text;
}

describe("anonymizer word-before read (#3651)", () => {
  it("wordRunBefore with a lower bound equals the old regex read from that bound", () => {
    const reference = (text: string, end: number, floor: number): string =>
      OLD_WORD_BEFORE.exec(text.slice(Math.max(floor, end - 256), end))?.[0] ?? "";
    const r = lcg(3651);
    for (let n = 0; n < 6000; n++) {
      const text = randomText(r, n % 10 === 0 ? 400 : 60);
      const end = Math.floor(r() * (text.length + 1));
      const floor = Math.floor(r() * (end + 1));
      expect(wordRunBefore(text, end, floor)).toBe(reference(text, end, floor));
    }
  });

  it("stops at the lower bound, even inside a run or between a surrogate pair", () => {
    expect(wordRunBefore("élanbob", 7, 4)).toBe("bob");
    expect(wordRunBefore(`x${ASTRAL}bc`, 5, 2)).toBe("bc"); // the bound cuts the pair: the low half ends it
    expect(wordRunBefore(`x${ASTRAL}bc`, 5, 1)).toBe(`${ASTRAL}bc`);
    expect(wordRunBefore("abc", 3)).toBe("abc"); // no bound: as before
  });

  it("replaceNetbiosAccounts and freshQualifier read what the old code read", () => {
    const r = lcg(36510);
    for (let n = 0; n < 4000; n++) {
      const text = randomText(r, n % 8 === 0 ? 300 : 40);
      expect(replaceNetbiosAccounts(text, mint)).toBe(oldReplaceNetbiosAccounts(text, mint));
      expect(freshQualifier(text)?.qualifier ?? null).toBe(oldFreshQualifierText(text));
    }
  });

  it("does not read a qualifier back across the previous account", () => {
    const back = "CORP\\jdoeélan\\bob and ÜNÏ\\alice";
    expect(replaceNetbiosAccounts(back, mint)).toMatchInlineSnapshot(
      `"CORP\\[jdoeélan\\bob|jdoeélan|bob|| ] and [ÜNÏ\\alice|ÜNÏ|alice||]"`,
    );
    const long = `${"é".repeat(300)}CORP\\jdoe x@élan\\bob`;
    const got = replaceNetbiosAccounts(long, mint);
    expect(got).toBe(oldReplaceNetbiosAccounts(long, mint));
    expect(got.length).toBeGreaterThan(300);
  });
});
