// GUARDRAIL: each project lint rule reports the defect it was written for and accepts the intended fix.
//
// A rule is a selector over the syntax tree, and a selector that stops matching after a parser update
// or an edit reports nothing and looks healthy. A rule without a case here fails the test.
import { Linter } from "eslint";
import * as parser from "@typescript-eslint/parser";
import { describe, expect, it } from "vitest";
import { browserRules } from "../../eslint-rules/browser.mjs";
import { serverRules } from "../../eslint-rules/server.mjs";

const CASES: Readonly<Record<string, { bad: readonly string[]; good: readonly string[] }>> = {
  "no-bare-fetch": { bad: ["await fetch(url)"], good: ["await guardedFetch(url)"] },
  "no-raw-state-write": {
    bad: ["await writeFile(path, text)", 'openSync(path, "wx")', "await fs.rename(a, b)"],
    good: ["await atomicWrite(path, text)", 'openSync(path, "r")'],
  },
  "no-sync-crypto": { bad: ["scryptSync(p, s, 32)"], good: ["await scrypt(p, s, 32)"] },
  "no-url-pathname-as-path": {
    bad: ['new URL("./a", import.meta.url).pathname'],
    good: ['fileURLToPath(new URL("./a", import.meta.url))'],
  },
  "no-chunk-to-string": {
    bad: ['child.stdout.on("data", (d) => { out += d.toString(); })'],
    good: ['child.stdout.on("data", (d) => { out += d; })'],
  },
  "no-zero-swallowing-default": {
    bad: ["const n = Number(x) || 5"],
    good: ["const n = Number(x) || 0", "const n = Number.isFinite(x) ? x : 5"],
  },
  "no-first-label-split": {
    bad: ['const h = host.split(".")[0]'],
    good: ["const h = shortHostKey(host)", 'const h = name.split("/")[0]'],
  },
  "no-timestamp-text-compare": {
    bad: ["a.timestamp < b.timestamp", "a.createdAt.localeCompare(b.createdAt)"],
    good: ["Date.parse(a.timestamp) < Date.parse(b.timestamp)"],
  },
  "no-truncated-key": {
    bad: [
      "const e = { aggKey: `x|${host}`.slice(0, 400) }",
      "const rowKey = text.toLowerCase().slice(0, 400)",
      'const e = { aggKey: "x|" + `${path}`.slice(0, 400) }',
    ],
    good: ["const e = { aggKey: boundedAggKey(`x|${host}`) }", "const shown = text.slice(0, 400)"],
  },
  "no-unguarded-decode": {
    bad: ["const v = decodeURIComponent(raw)", "try { f(); } catch { v = decodeURIComponent(raw); }"],
    good: ["try { v = decodeURIComponent(raw); } catch { v = raw; }"],
  },
  "no-uncapped-inflate": {
    bad: ["inflateRawSync(data)", "zlib.gunzipSync(data)"],
    good: ["inflateRawSync(data, { maxOutputLength: cap })"],
  },
  "no-unbounded-spread": {
    bad: ["Math.max(...times)", "rows.push(...more)", "rows.push(...file.rows)"],
    good: ["times.reduce((a, b) => (a > b ? a : b), 0)", "rows.push(...[a, b])", "f(...args)"],
  },
  "no-plain-object-map": {
    bad: ["const out: Record<string, number> = {}"],
    good: ["const out = new Map<string, number>()", "const out: Options = {}"],
  },
  "no-raw-read": {
    bad: ["await readFile(path)", "createReadStream(path)", "await fs.readFile(path)"],
    good: ["await readFileNoFollow(path)"],
  },
  "no-unhandled-deferred": {
    bad: ["let r; const p = new Promise((_, reject) => { r = reject; }); return p;"],
    good: [
      "let r; const p = new Promise((_, reject) => { r = reject; }); p.catch(() => {}); return p;",
      "await new Promise((_, reject) => { emitter.once('error', reject); })",
    ],
  },
  "no-secret-in-query": {
    bad: ["const u = `${base}/search?q=1&key=${apiKey}`"],
    good: ["const u = `${base}/search?q=${q}`"],
  },
  "no-silent-catch": {
    bad: [
      "try { await store.load(); } catch {}",
      "try { await store.load(); } catch { return []; }",
      "store.save().catch(() => {})",
      "const a = await store.load().catch(() => null)",
    ],
    good: [
      "try { await store.load(); } catch (err) { log.warn(err); }",
      "try { await store.load(); } catch { /* the list is optional here */ }",
      "store.save().catch((err) => keep(err))",
      "await rm(tmp).catch(() => {})",
      "try { await stat(path); } catch { return false; }",
      "try { root = JSON.parse(stripBom(text).body); } catch { return null; }",
    ],
  },
  "no-case-path-join": { bad: ["join(root, caseId)"], good: ["store.caseDir(caseId)"] },
};

function reported(rule: string, code: string): boolean {
  const messages = new Linter().verify(
    `async function f() { ${code} }`,
    [
      {
        files: ["**/*.ts"],
        languageOptions: { parser },
        plugins: { dfir: { rules: serverRules } },
        rules: { [`dfir/${rule}`]: "error" },
      },
    ],
    { filename: "src/example.ts" },
  );
  const broken = messages.find((m) => m.fatal);
  if (broken) throw new Error(`${code}: ${broken.message}`);
  return messages.length > 0;
}

describe("the project lint rules", () => {
  it("each have a case here", () => {
    expect(Object.keys(CASES).sort()).toEqual(Object.keys(serverRules).sort());
  });

  it.each(Object.entries(CASES))("%s reports the defect and accepts the fix", (rule, { bad, good }) => {
    expect(bad.filter((code) => !reported(rule, code))).toEqual([]);
    expect(good.filter((code) => reported(rule, code))).toEqual([]);
  });
});

describe("the stale-paint rule", () => {
  const messages = (code: string) =>
    new Linter().verify(code, [
      {
        plugins: { dfir: { rules: browserRules } },
        rules: { "dfir/stale-paint": "error" },
      },
    ]).length;
  const load = (then: string) =>
    `function load(caseId) { fetchJson("/cases/" + caseId).then((d) => { ${then} }); }`;

  it("reports an answer drawn without asking which case is on screen, and accepts the check", () => {
    expect(messages(load("el.innerHTML = d.html;"))).toBe(1);
    expect(messages(load("if (caseId !== currentCaseId()) return; el.innerHTML = d.html;"))).toBe(0);
    expect(messages(load("navigator.clipboard.writeText(d.name);"))).toBe(0);
  });
});

describe("the sequenced-load rule", () => {
  const messages = (body: string) =>
    new Linter()
      .verify(`async function load(id) { const seq = ++n; ${body} }`, [
        { plugins: { dfir: { rules: browserRules } }, rules: { "dfir/sequenced-load": "error" } },
      ])
      .map((m) => m.messageId);

  it("reports a later answer drawn without the number, and a failure that changes nothing", () => {
    expect(messages(`const d = await read(id); render(d);`)).toEqual(["unchecked"]);
    expect(messages(`read(id).then((d) => { el.innerHTML = d; });`)).toEqual(["unchecked"]);
    expect(messages(`read(id).catch(() => {});`)).toEqual(["swallowed"]);
    expect(messages(`try { await read(id); } catch { return; }`)).toEqual(["swallowed"]);
    expect(messages(`const r = await read(id); if (!r.ok) return;`)).toEqual(["swallowed"]);
  });

  it("accepts the number compared, directly or through a local check", () => {
    expect(messages(`const d = await read(id); if (seq !== n) return; render(d);`)).toEqual([]);
    expect(
      messages(`const newest = () => seq === n; read(id).then((d) => { if (newest()) render(d); });`),
    ).toEqual([]);
    expect(messages(`read(id).catch(() => { if (seq !== n) return; el.innerHTML = "failed"; });`)).toEqual(
      [],
    );
  });
});
