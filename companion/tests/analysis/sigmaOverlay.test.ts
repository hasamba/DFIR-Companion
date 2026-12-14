import { describe, expect, it } from "vitest";
import { splitSigmaOverlay } from "../../src/analysis/sigmaOverlay.js";

const line = (title: string, id: string, level = "high"): string =>
  `Sigma rule: ${title} [${id}] — level ${level}, status test, SigmaHQ r1, https://example.invalid`;

const msg = (...rules: [string, string, string?][]): string =>
  ["raw record text", ...rules.map(([t, id, lv]) => line(t, id, lv))].join("\n");

// The pre-#3616 implementation, kept as the reference the fast one must agree with.
function reference(description: string, message: string): string {
  const rules = message.split("\n").flatMap((l) => {
    const m = /^Sigma rule: (.*) \[([^\]\s]+)\] — level (\w+)/.exec(l);
    return m ? [{ title: m[1], level: m[3] }] : [];
  });
  const counts = rules.map((_, i) => (i ? ` (+${i} more)` : ""));
  const heads = rules.flatMap((r) =>
    counts.flatMap((more) => [
      `Sigma: ${r.title}${more} - `,
      `Sigma (${r.level}, not graded): ${r.title}${more} - `,
      `Sigma (${r.level}, tag only): ${r.title}${more} - `,
    ]),
  );
  const head = heads.find((h) => description.startsWith(h));
  return head ? description.slice(head.length) : description;
}

describe("splitSigmaOverlay head stripping (#3616)", () => {
  it("strips a single-rule head", () => {
    const r = splitSigmaOverlay("Sigma: Bad Thing - net.exe ran", msg(["Bad Thing", "r1"]));
    expect(r.description).toBe("net.exe ran");
    expect(r.message).toBe("raw record text");
    expect(r.ruleIds).toEqual(["r1"]);
  });

  it("strips a (+N more) head for every N below the rule count", () => {
    const m = msg(["A", "r1"], ["B", "r2"], ["C", "r3"]);
    expect(splitSigmaOverlay("Sigma: A (+2 more) - x", m).description).toBe("x");
    expect(splitSigmaOverlay("Sigma: B (+1 more) - x", m).description).toBe("x");
  });

  it("strips the legacy not-graded and tag-only wordings at the rule's level", () => {
    const m = msg(["A", "r1", "low"], ["B", "r2", "medium"]);
    expect(splitSigmaOverlay("Sigma (low, not graded): A (+1 more) - x", m).description).toBe("x");
    expect(splitSigmaOverlay("Sigma (medium, tag only): B - x", m).description).toBe("x");
    expect(splitSigmaOverlay("Sigma (high, tag only): B - x", m).description).toBe(
      "Sigma (high, tag only): B - x",
    );
  });

  it("leaves a head alone when its count is not one the overlay could have written", () => {
    const m = msg(["A", "r1"], ["B", "r2"]);
    for (const d of ["Sigma: A (+2 more) - x", "Sigma: A (+0 more) - x", "Sigma: A (+01 more) - x"]) {
      expect(splitSigmaOverlay(d, m).description).toBe(d);
    }
  });

  it("leaves a description alone when no rule line backs its head", () => {
    expect(splitSigmaOverlay("Sigma: A - x", "plain").description).toBe("Sigma: A - x");
    expect(splitSigmaOverlay("Sigma: Z - x", msg(["A", "r1"])).description).toBe("Sigma: Z - x");
  });

  it("handles titles that contain ' - ' and '(+1 more)'", () => {
    const m = msg(["A - B", "r1"], ["A", "r2"], ["C (+1 more)", "r3"]);
    expect(splitSigmaOverlay("Sigma: A - B - x", m).description).toBe("x");
    expect(splitSigmaOverlay("Sigma: C (+1 more) (+2 more) - x", m).description).toBe("x");
  });

  it("keeps line order when two titles overlap", () => {
    const d = "Sigma: Alpha - Beta - Base";
    expect(splitSigmaOverlay(d, msg(["Alpha", "r1"], ["Alpha - Beta", "r2"])).description).toBe(
      "Beta - Base",
    );
    expect(splitSigmaOverlay(d, msg(["Alpha - Beta", "r2"], ["Alpha", "r1"])).description).toBe("Base");
  });

  it("strips a head with nothing after it, and counts duplicate rule lines", () => {
    expect(splitSigmaOverlay("Sigma: A - ", msg(["A", "r1"])).description).toBe("");
    const dup = msg(["A", "r1"], ["A", "r1"]);
    expect(splitSigmaOverlay("Sigma: A (+1 more) - x", dup).description).toBe("x");
    expect(splitSigmaOverlay("Sigma: A (+2 more) - x", dup).description).toBe("Sigma: A (+2 more) - x");
  });

  it("does not count note lines or malformed rule lines toward (+N more)", () => {
    const m = [line("A", "r1"), "Sigma note: not graded — x", "Sigma rule: broken"].join("\n");
    const r = splitSigmaOverlay("Sigma: A (+1 more) - x", m);
    expect(r.description).toBe("Sigma: A (+1 more) - x");
    expect(r.lines).toHaveLength(3);
    expect(r.ruleIds).toEqual(["r1"]);
    expect(r.message).toBe("");
  });

  it("agrees with the previous implementation on generated inputs", () => {
    let seed = 3616;
    const rnd = (): number => (seed = (seed * 1103515245 + 12345) % 2 ** 31) / 2 ** 31;
    const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rnd() * xs.length)];
    const atoms = ["a", "b", " - ", " (+1 more)", " (+2 more)", " (+0 more)", " (+01 more)", "x"];
    const title = (): string => Array.from({ length: Math.floor(rnd() * 3) }, () => pick(atoms)).join("");
    for (let i = 0; i < 20000; i++) {
      const rules = Array.from({ length: 1 + Math.floor(rnd() * 4) }, (_, k) => ({
        t: title(),
        lv: pick(["high", "low"]),
        id: `r${k}`,
      }));
      const m = ["raw", ...rules.map((r) => line(r.t, r.id, r.lv))].join("\n");
      const r0 = pick(rules);
      const cnt = Math.floor(rnd() * (rules.length + 1));
      const pre = pick(["Sigma: ", `Sigma (${r0.lv}, not graded): `, `Sigma (${r0.lv}, tag only): `]);
      const d = `${pre}${r0.t}${cnt ? ` (+${cnt} more)` : ""}${pick([" - ", " -", " - - "])}${title()}rest`;
      expect(splitSigmaOverlay(d, m).description).toBe(reference(d, m));
    }
  });

  it("stays fast when a long rejected count follows many duplicate titles", () => {
    const m = Array.from({ length: 5000 }, (_, i) => `Sigma rule: t [r${i}] — level high`).join("\n");
    const d = `Sigma: t (+${"9".repeat(200000)} more) - x`;
    const start = performance.now();
    expect(splitSigmaOverlay(d, m).description).toBe(d);
    expect(performance.now() - start).toBeLessThan(1000);
  });

  it("stays linear on a record stuffed with rule-shaped lines", () => {
    const m = Array.from({ length: 5000 }, (_, i) => `Sigma rule: t${i} [r${i}] — level high`).join("\n");
    const start = performance.now();
    const r = splitSigmaOverlay("Sigma: t4999 (+5000 more) - x", m);
    expect(performance.now() - start).toBeLessThan(1000);
    expect(r.description).toBe("Sigma: t4999 (+5000 more) - x");
    expect(splitSigmaOverlay("Sigma: t4999 (+4999 more) - x", m).description).toBe("x");
  });
});
