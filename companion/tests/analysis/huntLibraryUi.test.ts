import { afterEach, describe, expect, it, vi } from "vitest";
import { readFile } from "node:fs/promises";
import { renderLibrary, importSummary } from "../../../public/js/hunt-library.js";
import { renderReview, rewrittenPreview, needsCheck } from "../../../public/js/hunt-library-review.js";

const hostile = '<img src=x onerror=alert(1)>"';

const mark = (over: object) => ({
  where: "query",
  start: 10,
  end: 21,
  text: "ACME-DC01",
  kind: "host",
  reason: "value of host.name",
  client: true,
  canBeVariable: true,
  canReplaceWhole: false,
  preticked: true,
  suggestedName: "host",
  ...over,
});

const review = {
  hunt: { name: hostile, query: 'host.name="ACME-DC01"', dataset: "forensic" },
  marks: [mark({})],
  variables: [{ name: "old", value: hostile, client: false }],
  tooManyMarks: false,
  reviewedHash: "h",
};

describe("hunt library screens (#4388)", () => {
  it("escapes every stored value in the list", () => {
    const html = renderLibrary([
      {
        id: hostile,
        name: hostile,
        description: hostile,
        query: hostile,
        dataset: "super",
        variables: [{ name: "v", default: hostile }],
      },
    ]);
    expect(html).not.toContain("<img");
    expect(html).toContain("&lt;img");
    expect(renderLibrary([])).toContain("No library hunts yet");
  });

  it("escapes every value in the review, and highlights the marked literal", () => {
    const html = renderReview(
      {
        ...review,
        hunt: { ...review.hunt, query: `host.name="${hostile}"` },
        marks: [mark({ text: hostile, end: 10 + hostile.length + 2, reason: hostile })],
      },
      { name: hostile, description: hostile },
    );
    expect(html).not.toContain("<img");
    expect(html).toContain("<mark>");
  });

  it("shows the resulting text for the ticked values", () => {
    expect(rewrittenPreview(review.hunt.query, review.marks, [{ start: 10, varName: "host" }])).toBe(
      "host.name=$host",
    );
    expect(rewrittenPreview(review.hunt.query, review.marks, [])).toBe(review.hunt.query);
  });

  it("asks for the check box only while a client value stays in the text", () => {
    expect(needsCheck([mark({})], [{ start: 10, varName: "host" }])).toBe(false);
    expect(needsCheck([mark({})], [])).toBe(true);
    expect(needsCheck([mark({ where: "name" })], [{ start: 10, varName: "host" }])).toBe(true);
    expect(needsCheck([mark({ client: false })], [])).toBe(false);
    expect(needsCheck([mark({ where: "variable" })], [])).toBe(false);
  });

  it("summarises an import, with the reason of each refusal", () => {
    expect(
      importSummary({
        added: ["a"],
        renamed: [{ from: "b", to: "b (2)" }],
        skipped: ["c"],
        rejected: [{ name: "d", reason: "query: bad" }],
      }),
    ).toBe(
      '1 added, 1 renamed, 1 already there, 1 rejected.\n"b" added as "b (2)".\nRejected "d": query: bad',
    );
  });

  it("is wired into the Hunt Workbench", async () => {
    const root = new URL("../../../public/", import.meta.url);
    const page = await readFile(new URL("dashboard.html", root), "utf8");
    expect(page).toContain('<script type="module" src="/js/hunt-library.js"></script>');
    for (const id of ["hqToLibrary", "hqLibraryList", "hqLibraryImport", "hqReview"]) {
      expect(page).toContain(`id="${id}"`);
    }
  });
});

class El {
  value = "";
  textContent = "";
  innerHTML = "";
  open = false;
  nonce = "";
  events: string[] = [];
  listeners = new Map<string, ((event: unknown) => unknown)[]>();
  inputs: El[] = [];
  dataset: Record<string, string> = {};
  addEventListener(type: string, listener: (event: unknown) => unknown): void {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), listener]);
  }
  dispatchEvent(event: { type: string }): boolean {
    this.events.push(event.type);
    return true;
  }
  async fire(type: string, target: unknown = this): Promise<void> {
    for (const listener of this.listeners.get(type) ?? []) await listener({ target, type });
  }
  querySelectorAll(): El[] {
    return this.inputs;
  }
  click(): void {
    this.events.push("click");
  }
}

afterEach(() => vi.unstubAllGlobals());

describe("running a library hunt", () => {
  async function mount() {
    const elements = new Map<string, El>();
    const el = (id: string) => elements.get(id) ?? elements.set(id, new El()).get(id)!;
    el("caseId").value = "c1";
    el("hqSaved").value = "saved-1";
    vi.stubGlobal("document", { readyState: "complete", getElementById: el });
    vi.stubGlobal(
      "Event",
      class {
        constructor(readonly type: string) {}
      },
    );
    vi.stubGlobal("fetch", async () => ({
      ok: true,
      status: 200,
      json: async () => [
        {
          id: "e1",
          name: "lib",
          description: "",
          dataset: "super",
          query: "user.name=$user and process.pid>$min",
          variables: [
            { name: "min", default: 5 },
            { name: "user", default: null },
          ],
        },
      ],
    }));
    vi.resetModules();
    await import("../../../public/js/hunt-library.js");
    await new Promise((resolve) => setImmediate(resolve));
    const row = new El();
    row.dataset.hqEntry = "e1";
    const input = new El();
    input.dataset.hqVar = "user";
    row.inputs = [input];
    const press = () =>
      el("hqLibraryList").fire("click", {
        closest: (selector: string) => (selector === "[data-hq-entry]" ? row : { dataset: { hqLib: "run" } }),
      });
    return { el, input, press };
  }

  it("fills the editor, leaves no saved hunt selected, and runs", async () => {
    const { el, input, press } = await mount();
    input.value = "007";
    await press();
    expect(el("hqSaved").value).toBe("");
    expect(el("hqSaved").events).toEqual(["change"]);
    expect(el("hqQuery").value).toBe("user.name=$user and process.pid>$min");
    expect(el("hqDataset").value).toBe("super");
    expect(el("hqParameters").value).toBe("min=5, user=007");
    expect(el("hqRun").events).toEqual(["click"]);
  });

  it("refuses a run with an empty variable and names it", async () => {
    const { el, press } = await mount();
    await press();
    expect(el("hqRun").events).toEqual([]);
    expect(el("hqLibraryStatus").textContent).toBe("Enter a value for $user.");
  });
});
