// A graph's PNG button has nothing to save until the graph is drawn, and its handler is bound only then:
// so it is disabled from the start, on while a graph is on screen, and off again when the graph goes.
import { readdirSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";

const PUBLIC = fileURLToPath(new URL("../../../public/", import.meta.url));

afterEach(() => vi.unstubAllGlobals());

const chain = (): unknown => new Proxy(() => chain(), { get: () => chain() });

describe("graph PNG export buttons", () => {
  it("are disabled in the page before any graph is loaded", () => {
    const ids = readdirSync(`${PUBLIC}js`)
      .filter((f) => f.endsWith(".js"))
      .flatMap((f) => [
        ...readFileSync(`${PUBLIC}js/${f}`, "utf8").matchAll(
          /exportBtn: document\.getElementById\("(\w+)"\)/g,
        ),
      ])
      .map((m) => m[1]);
    expect(ids.length).toBeGreaterThan(3);
    const html = readFileSync(`${PUBLIC}dashboard.html`, "utf8");
    const enabled = ids.filter((id) => !new RegExp(`<button[^>]* id="${id}"[^>]* disabled>`).test(html));
    expect(enabled).toEqual([]);
  });

  it("are on only while a graph is drawn", async () => {
    vi.stubGlobal("cytoscape", () => chain());
    const { createGraphView } = (await import("../../../public/js/graph-view.js")) as unknown as {
      createGraphView: (options: unknown) => { render(): void; destroy(): void };
    };
    const exportBtn = { disabled: false, addEventListener: () => {} };
    let elements: unknown[] = [{ data: { id: "a" } }];
    const view = createGraphView({
      container: { offsetWidth: 100 },
      defaults: { layout: "cose" },
      buildElements: () => elements,
      controls: { exportBtn },
    });
    expect(exportBtn.disabled).toBe(true);
    view.render();
    expect(exportBtn.disabled).toBe(false);
    view.destroy();
    expect(exportBtn.disabled).toBe(true);
    elements = [];
    view.render();
    expect(exportBtn.disabled).toBe(true);
  });
});
