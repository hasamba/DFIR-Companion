// The case-state answer says why clock alignment is off; the page must have a place for it and render()
// must fill it.
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";

const read = (p: string) => readFileSync(new URL(`../../../public/${p}`, import.meta.url), "utf8");

describe("clock alignment notice", () => {
  it("has its element on the page", () => {
    expect(read("dashboard.html")).toContain('id="clockAlignNotice"');
  });

  it("is shown with the server's words and hidden without them", () => {
    const lines = read("js/dashboard-render.js").split(/\r?\n/);
    const at = lines.findIndex((l) => l.includes('getElementById("clockAlignNotice")'));
    const code = `(rawState) => {${lines[at]}\n${lines[at + 1]}}`;
    const el = { textContent: "", style: { display: "none" } };
    const paint = runInNewContext(code, { document: { getElementById: () => el } }) as (s: unknown) => void;
    paint({ clockAlignmentNotice: "Clock alignment is off: x" });
    expect(el).toEqual({ textContent: "Clock alignment is off: x", style: { display: "block" } });
    paint({});
    expect(el.style.display).toBe("none");
  });
});
