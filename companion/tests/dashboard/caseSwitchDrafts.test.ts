// Text the analyst typed in case A must never stand in a field of case B, where a button would send
// it there. js/dashboard-case-drafts.js is the one place that runs on a case switch. The field list
// comes from dashboard.html, so a new field is covered the day it is added.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

const HTML = readFileSync(new URL("../../../public/dashboard.html", import.meta.url), "utf8");
const TYPED = ["text", "search", "email", "url", "tel", "password", "number", "date", "datetime-local"];
const VOID = /^(input|br|img|meta|link|hr|source|col|area|base|embed|param|track|wbr)$/;

interface Field {
  id: string;
  type: string;
  value: string;
  defaultValue: string;
  dataset: Record<string, string>;
  ancestors: string[];
  closest(selector: string): object | null;
}

function field(id: string, type: string, ancestors: string[], defaultValue = ""): Field {
  const closest = (selector: string) => (ancestors.includes(selector.slice(1)) ? {} : null);
  return { id, type, value: defaultValue, defaultValue, dataset: {}, ancestors, closest };
}

/** Every field of the page an analyst can type in, with the ids of the elements around it. */
function pageFields(): Field[] {
  const markup = HTML.replace(/<!--[\s\S]*?-->|<script[\s\S]*?<\/script>|<style[\s\S]*?<\/style>/g, "");
  const out: Field[] = [];
  const open: { tag: string; id: string }[] = [];
  for (const m of markup.matchAll(/<(\/?)([a-zA-Z][\w-]*)((?:"[^"]*"|'[^']*'|[^'">])*)>/g)) {
    const [, closing, rawTag, attrs] = m;
    const tag = rawTag.toLowerCase();
    if (closing) {
      const at = open.map((o) => o.tag).lastIndexOf(tag);
      if (at >= 0) open.length = at;
      continue;
    }
    const attr = (name: string) => new RegExp(`(?:^|\\s)${name}="([^"]*)"`).exec(attrs)?.[1];
    const id = attr("id") ?? "";
    const type = tag === "textarea" ? "textarea" : (attr("type") ?? "text");
    if (tag === "textarea" || (tag === "input" && TYPED.includes(type)))
      out.push(field(id, type, open.map((o) => o.id).filter(Boolean), attr("value") ?? ""));
    if (!VOID.test(tag) && !attrs.endsWith("/")) open.push({ tag, id });
  }
  return out;
}

interface Drafts {
  enter(caseId: string): void;
  GLOBAL_AREAS: Record<string, string>;
  GLOBAL_FIELDS: Record<string, string>;
  OWNED_ELSEWHERE: Record<string, string>;
  KEPT_PER_CASE: string[];
}

function load(fields: Field[]) {
  const byId = new Map<string, unknown>(fields.map((f) => [f.id, f]));
  const other = () => ({ style: {} as Record<string, string> });
  const document = {
    querySelectorAll: () => fields,
    getElementById: (id: string) => {
      if (!byId.has(id)) byId.set(id, other());
      return byId.get(id);
    },
  };
  const api = loadDashboardModule<{ DfirCaseDrafts: Drafts }>("dashboard-case-drafts.js", [], { document });
  return { drafts: api.DfirCaseDrafts, el: (id: string) => document.getElementById(id) as Field };
}

const isGlobal = (d: Drafts, f: Field) =>
  f.id.startsWith("env-") ||
  f.id in d.GLOBAL_FIELDS ||
  f.id in d.OWNED_ELSEWHERE ||
  f.ancestors.some((a) => a in d.GLOBAL_AREAS);

describe("typed text and a case switch", () => {
  const ids = new Set(pageFields().map((f) => f.id));

  it("leaves no field of the next case holding the last case's text", () => {
    const fields = pageFields();
    expect(fields.length).toBeGreaterThan(150);
    const { drafts } = load(fields);
    drafts.enter("case-a");
    for (const f of fields) f.value = `alpha ${f.id}`;
    drafts.enter("case-b");
    const carried = fields.filter((f) => !isGlobal(drafts, f) && f.value.startsWith("alpha"));
    expect(carried.map((f) => f.id)).toEqual([]);
  });

  it("puts a field back to its markup default, not to nothing", () => {
    const fields = pageFields();
    const { drafts, el } = load(fields);
    drafts.enter("case-a");
    el("confFilter").value = "70";
    drafts.enter("case-b");
    expect(el("confFilter").value).toBe("0");
  });

  it.each([
    ["narrativeEditWrap", "narrativeView", "narrativeText"],
    ["attackPathEditWrap", "attackerPath", "attackPathText"],
  ])(
    "closes an open %s on a switch and opens it again, unsaved text and all, on the return",
    (wrap, view, text) => {
      const { drafts, el } = load(pageFields());
      const shown = (id: string) => (el(id) as unknown as { style: { display?: string } }).style;
      drafts.enter("case-a");
      shown(view).display = "none";
      el(text).value = "alpha, half written";
      el(text).dataset.base = "alpha as opened";

      drafts.enter("case-b");
      expect([shown(wrap).display, shown(view).display, el(text).value]).toEqual(["none", "", ""]);
      el(text).dataset.base = "bravo as opened";

      drafts.enter("case-a");
      expect([shown(wrap).display, shown(view).display]).toEqual(["", "none"]);
      expect([el(text).value, el(text).dataset.base]).toEqual(["alpha, half written", "alpha as opened"]);
    },
  );

  it("leaves global fields, and the notebook's own box, as they are", () => {
    const fields = pageFields();
    const { drafts } = load(fields);
    drafts.enter("case-a");
    for (const f of fields) f.value = "alpha";
    drafts.enter("case-b");
    const global = fields.filter((f) => isGlobal(drafts, f));
    expect(global.length).toBeGreaterThan(20);
    expect(global.filter((f) => f.value !== "alpha").map((f) => f.id)).toEqual([]);
  });

  it("brings a kept draft back on a return, and only to its own case", () => {
    const fields = pageFields();
    const { drafts, el } = load(fields);
    drafts.enter("case-a");
    el("hypTitle").value = "alpha theory";
    el("mergeSearch").value = "alpha search";
    drafts.enter("case-b");
    el("hypTitle").value = "bravo theory";
    drafts.enter("case-a");
    expect(el("hypTitle").value).toBe("alpha theory");
    expect(el("mergeSearch").value).toBe("");
    drafts.enter("case-b");
    expect(el("hypTitle").value).toBe("bravo theory");
  });

  it("keeps what is typed when the same case is opened again", () => {
    const fields = pageFields();
    const { drafts, el } = load(fields);
    drafts.enter("case-a");
    el("hypTitle").value = "alpha theory";
    drafts.enter("case-a");
    expect(el("hypTitle").value).toBe("alpha theory");
  });

  it("closes an editor opened on the last case's text", () => {
    const fields = pageFields();
    const { drafts, el } = load(fields);
    drafts.enter("case-a");
    drafts.enter("case-b");
    for (const id of ["narrativeEditWrap", "attackPathEditWrap"])
      expect((el(id) as unknown as { style: { display: string } }).style.display).toBe("none");
  });

  it("never keeps a password", () => {
    const { drafts } = load(pageFields());
    const types = new Map(pageFields().map((f) => [f.id, f.type]));
    expect(drafts.KEPT_PER_CASE.filter((id) => types.get(id) === "password")).toEqual([]);
  });

  it("names only fields and areas the page still has, each exception with a reason", () => {
    const { drafts } = load(pageFields());
    const named = [
      ...drafts.KEPT_PER_CASE,
      ...Object.keys({ ...drafts.GLOBAL_FIELDS, ...drafts.OWNED_ELSEWHERE }),
    ];
    expect(named.filter((id) => !ids.has(id))).toEqual([]);
    expect(Object.keys(drafts.GLOBAL_AREAS).filter((id) => !HTML.includes(`id="${id}"`))).toEqual([]);
    const reasons = [drafts.GLOBAL_AREAS, drafts.GLOBAL_FIELDS, drafts.OWNED_ELSEWHERE].flatMap(
      Object.values,
    );
    expect(reasons.filter((r) => r.length < 10)).toEqual([]);
  });

  it("is called by the case load before anything names the new case, and the page loads it", () => {
    const src = readFileSync(
      new URL("../../../public/js/dashboard-case-connect.js", import.meta.url),
      "utf8",
    );
    const load = src.slice(src.indexOf("function proceedConnect("));
    const call = load.indexOf("DfirCaseDrafts.enter(caseId)");
    expect(call).toBeGreaterThan(0);
    expect(call).toBeLessThan(load.indexOf("activeCaseId = caseId"));
    expect(call).toBeLessThan(load.indexOf("commitLoadedCase"));
    expect(HTML).toContain('src="/js/dashboard-case-drafts.js"');
    // The server serves scripts from a fixed list: a tag alone is a 404.
    const served = readFileSync(new URL("../../src/http/staticAssets.ts", import.meta.url), "utf8");
    expect(served).toContain('"/js/dashboard-case-drafts.js"');
  });
});
