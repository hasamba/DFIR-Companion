// GUARDRAIL: a value in a line that a real tool prints never reaches the AI in clear, and comes back whole.
//
// anonymizerFuzz.test.ts glues values to each other. This one puts typed values where tools put them
// (command lines, registry, event text, syslog, web log, JSON, CSV, XML, URL, config files; see
// anonCarriers.ts) and states the laws of masking:
//   leak        no recognisable part of a value is readable in the masked text, also after decoding it
//   restore     restore(apply(x)) is x, byte for byte; a redacted secret is the only difference
//   again       the same text masks the same way, and masked text masked again still restores
//   tokens      one value has one token, and two values never share one
//   cut         cutting a description with the product's own caps, then masking, leaks no fragment
//
// anonymizer-structured-open.json lists what fails TODAY as "law|carrier|type". It may only shrink: a new
// failure fails, and so does a listed one that no longer happens. A line there is a value going to the
// AI provider (or an answer the analyst cannot read back); do not add one to make a change pass.
//
// Deterministic: fixed seed, no clock. A failure prints the input and the output.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { boundedDescription } from "../../src/analysis/aggKey.js";
import { promptDescription } from "../../src/analysis/ai/promptDescription.js";
import { createAnonymizer } from "../../src/analysis/anonymize.js";
import { SECRET_PLACEHOLDER } from "../../src/analysis/anonSecrets.js";
import { capAtWord } from "../../src/analysis/wordSafeCap.js";
import { POLICY, seededRandom } from "./anonymizerFuzzCases.js";
import {
  CARRIERS,
  ENCODERS,
  SECRET_TYPES,
  VALUES,
  decoded,
  generateLines,
  knownFromCase,
  render,
  type Line,
  type ValueType,
} from "./anonCarriers.js";

const OPEN = new Set(
  JSON.parse(readFileSync(new URL("./anonymizer-structured-open.json", import.meta.url), "utf8")) as string[],
);
const KNOWN = knownFromCase();
const LINES = generateLines(seededRandom(20270101));
const fresh = () => createAnonymizer(POLICY, KNOWN);
const readable = (text: string) => decoded(text).toLowerCase();

/** The first failure of each "law|carrier|type", with its input and output. */
type Failures = Map<string, string>;
const note = (found: Failures, key: string, detail: string) => {
  if (!found.has(key)) found.set(key, detail);
};

/** Holds the failures of one law against the ledger, both ways. */
function againstLedger(law: string, found: Failures) {
  expect([...found].filter(([key]) => !OPEN.has(key)).map(([key, detail]) => `${key}\n${detail}`)).toEqual(
    [],
  );
  expect([...OPEN].filter((key) => key.startsWith(`${law}|`) && !found.has(key))).toEqual([]);
}

/** The entries of one law. */
const only = (all: Failures, prefix: string): Failures =>
  new Map([...all].filter(([key]) => key.startsWith(prefix)));

const types = (line: Line) => [...new Set(line.placed.map((p) => p.type))].sort().join("+");
const secrets = (line: Line) => line.placed.filter((p) => SECRET_TYPES.has(p.type));

function checkLeakAndRestore(line: Line, leaks: Failures, restores: Failures) {
  const anon = fresh();
  const out = anon.apply(line.text);
  for (const { type, value } of line.placed)
    for (const part of value.parts)
      if (readable(out).includes(part.toLowerCase()))
        note(leaks, `leak|${line.carrier.id}|${type}`, `${part}\n  in  ${line.text}\n  out ${out}`);
  // A redacted secret is one-way: putting it back must give the input again, and nothing else differs.
  let expected = line.text;
  for (const { value } of secrets(line))
    expected = expected.split(ENCODERS[line.carrier.encoding](value.text)).join(SECRET_PLACEHOLDER);
  const back = anon.restore(out);
  if (back !== line.text && back !== expected)
    note(restores, `restore|${line.carrier.id}|${types(line)}`, `  in   ${line.text}\n  back ${back}`);
}

/** The same lines with every identity value written in capitals, as Windows often writes them. */
const upperCased = (line: Line): Line =>
  render(
    line.carrier,
    Object.fromEntries(
      Object.entries(line.carrier.slots).map(([slot, allowed], i) => {
        const placed = line.placed[i];
        const value = SECRET_TYPES.has(placed.type)
          ? placed.value
          : { text: placed.value.text.toUpperCase(), parts: placed.value.parts };
        return [slot, { type: allowed.includes(placed.type) ? placed.type : allowed[0], value }];
      }),
    ),
  );

describe("anonymizer guardrail: values in the lines real tools print", () => {
  it("places every type of every slot of every carrier, with both values", () => {
    const covered = new Set(LINES.flatMap((l) => l.placed.map((p) => `${l.carrier.id} ${p.value.text}`)));
    for (const carrier of CARRIERS)
      for (const type of Object.values<readonly ValueType[]>(carrier.slots).flat())
        for (const value of VALUES[type]) expect(covered).toContain(`${carrier.id} ${value.text}`);
    for (const line of LINES) expect(line.text).not.toMatch(/\{[a-z]+\}/);
  });

  it("has no value part in a carrier's own words, so a leak below is a real one", () => {
    const own = CARRIERS.map((c) => c.template.replace(/\{[a-z]+\}/g, " "));
    const alone = Object.entries(VALUES).flatMap(([type, values]) =>
      // Carriers name the case's own people and machines beside a secret slot; no secret may be there.
      SECRET_TYPES.has(type as ValueType)
        ? values.flatMap((v) => v.parts.filter((p) => own.some((t) => t.includes(p))))
        : [],
    );
    expect(alone).toEqual([]);
  });

  it("leaks nothing and restores exactly, in lower and in capital spelling", () => {
    const leaks: Failures = new Map();
    const restores: Failures = new Map();
    for (const line of [...LINES, ...LINES.map(upperCased)]) checkLeakAndRestore(line, leaks, restores);
    againstLedger("leak", leaks);
    againstLedger("restore", restores);
  }, 60_000);

  it("restores each spelling when one text holds a name in two spellings", () => {
    const found: Failures = new Map();
    for (const type of ["user", "host", "fqdn", "account", "email"] as const) {
      const { text } = VALUES[type][0];
      const line = `first ${text.toLowerCase()} then ${text.toUpperCase()}`;
      const anon = fresh();
      const back = anon.restore(anon.apply(line));
      if (back !== line) note(found, `case|two-spellings|${type}`, `  in   ${line}\n  back ${back}`);
    }
    againstLedger("case", found);
  });

  it("masks the same text the same way, and masked text masked again still restores", () => {
    const found: Failures = new Map();
    for (const line of LINES) {
      const anon = fresh();
      const out = anon.apply(line.text);
      const again = anon.apply(line.text);
      if (again !== out) note(found, `again|${line.carrier.id}|${types(line)}`, `  ${out}\n  ${again}`);
      const back = anon.restore(anon.apply(out));
      if (back !== out) note(found, `again|${line.carrier.id}|${types(line)}`, `  ${out}\n  back ${back}`);
    }
    againstLedger("again", found);
  }, 60_000);

  it("gives one value one token and never gives two values the same one", () => {
    const anon = fresh(); // one case, every line
    for (const line of LINES) anon.apply(line.text);
    const pairs = anon.pairs?.() ?? [];
    expect(pairs.length).toBeGreaterThan(10);
    const tokens = pairs.map((p) => p.token.toUpperCase());
    const values = pairs.map((p) => `${p.category} ${p.value.toLowerCase()}`);
    expect(tokens.filter((t, i) => tokens.indexOf(t) !== i)).toEqual([]);
    expect(values.filter((v, i) => values.indexOf(v) !== i)).toEqual([]);
  }, 60_000);

  it("leaks no fragment of a value through a description cut to length, then masked", () => {
    // boundedDescription is the importers' cap for a shown command. It ends in the middle of a word by
    // design, so a half NAME it leaves is not held here; it must never leave a half PASSWORD.
    const caps = { prompt: promptDescription, command: boundedDescription, title: capAtWord };
    const found: Failures = new Map();
    for (const line of LINES) {
      const whole = readable(fresh().apply(line.text));
      // What identifies a value even partly: its first or last 60%, never less than 5 characters.
      const fragments = line.placed.flatMap(({ type, value }) =>
        value.parts
          .filter((part) => part.length >= 5 && !whole.includes(part.toLowerCase())) // else: "leak" owns it
          .flatMap((part) => {
            const size = Math.max(5, Math.ceil(part.length * 0.6));
            return [part.slice(0, size), part.slice(-size)].map((f) => ({ type, part: f.toLowerCase() }));
          })
          .filter((f) => !whole.includes(f.part)),
      );
      for (const [name, cap] of Object.entries(caps)) {
        const held = fragments.filter((f) => name !== "command" || SECRET_TYPES.has(f.type));
        const seen = new Set<string>();
        for (let max = 60; max < line.text.length; max += 1) {
          const cut = cap(line.text, max);
          if (seen.has(cut)) continue;
          seen.add(cut);
          const out = readable(fresh().apply(cut));
          for (const { type, part } of held)
            if (out.includes(part))
              note(found, `cut-${name}|${line.carrier.id}|${type}`, `max=${max} ${part}\n  cut ${cut}`);
        }
      }
    }
    for (const name of Object.keys(caps)) againstLedger(`cut-${name}`, only(found, `cut-${name}|`));
  }, 60_000);
});
