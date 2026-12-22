import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import { callsWithin, functionsOf, scriptFromSource } from "../helpers/dashboardAst.js";

// #4012: the "Entra risk" line under a finding and a key-question answer.
const SOURCE = readFileSync(new URL("../../../public/js/dashboard-render.js", import.meta.url), "utf8");

type Html = (item: unknown) => string;

function builder(): Html {
  const start = SOURCE.indexOf("function identityRiskHtml(item)");
  const end = SOURCE.indexOf("// #3620", start);
  if (start === -1 || end === -1) throw new Error("identityRiskHtml not found in dashboard-render.js");
  const esc = (s: unknown) => String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const sandbox: { esc: typeof esc; out?: Html } = { esc };
  runInNewContext(`${SOURCE.slice(start, end)}; out = identityRiskHtml;`, sandbox);
  if (!sandbox.out) throw new Error("identityRiskHtml did not evaluate");
  return sandbox.out;
}

describe("dashboard Entra risk line (#4012)", () => {
  const html = builder();

  it("is empty without a risk line and escapes what it shows", () => {
    expect(html({})).toBe("");
    const out = html({ identityRisk: ["Entra risk: medium, at risk — <b>@example.test"] });
    expect(out).toContain("Entra risk: medium, at risk — &lt;b&gt;@example.test");
    expect(out).not.toContain("<b>");
  });

  it("render() calls it", () => {
    const fns = functionsOf(scriptFromSource("dashboard-render.js", SOURCE));
    const callers = fns.filter((f) => callsWithin(f.node).has("identityRiskHtml"));
    expect(callers.length).toBeGreaterThan(0);
  });
});
