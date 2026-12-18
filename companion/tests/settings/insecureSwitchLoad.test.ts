import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

/**
 * #3809: the "Skip TLS verify" switches offer only "", "true" and "false", but the server reads
 * every DFIR_*_INSECURE below with isEnvFlag (composition/env.ts): 1 / true / yes / on, any case,
 * mean on. The product's own TLS hint tells the analyst to set `=1`. Without a load mapping a
 * stored `1` loads as no selection, so Settings showed "default (false)" while verification was off.
 */

const INSECURE_KEYS = [
  "DFIR_MISP_INSECURE",
  "DFIR_YETI_INSECURE",
  "DFIR_OPENCTI_INSECURE",
  "DFIR_NOTION_INSECURE",
  "DFIR_CLICKUP_INSECURE",
  "DFIR_NOTIFY_INSECURE",
  "DFIR_CLOUD_INSECURE",
];

interface Field {
  id: string;
  value: string;
  tagName: string;
  textContent: string;
  style: Record<string, string>;
  dispatchEvent: () => void;
  addEventListener: () => void;
}

const plain = (id: string): Field => ({
  id,
  value: "",
  tagName: "SELECT",
  textContent: "",
  style: {},
  dispatchEvent: () => {},
  addEventListener: () => {},
});

/** Like the browser's select: a value it has no option for leaves it on no option at all. */
function tlsSwitch(key: string): Field & { selected: () => string | null } {
  let current: string | null = "";
  return {
    ...plain(`env-${key}`),
    get value() {
      return current ?? "";
    },
    set value(v: string) {
      current = ["", "true", "false"].includes(v) ? v : null;
    },
    selected: () => current,
  };
}

async function loadThenSave(
  key: string,
  loaded: Record<string, string>,
  edit: (f: Field) => void = () => {},
) {
  const field = tlsSwitch(key);
  const posts: Array<Record<string, unknown>> = [];
  const byId = new Map<string, Field>([
    [field.id, field],
    ["settingsSaveMsg", plain("settingsSaveMsg")],
    ["settingsInvestigator", plain("settingsInvestigator")],
  ]);
  const api = loadDashboardModule<{ fetchEnvSettings(): Promise<void>; saveSettings(): Promise<boolean> }>(
    "dashboard-env-settings.js",
    ["dashboard-env-empty-lines.js"],
    {
      localStorage: { getItem: () => null, setItem: () => {}, removeItem: () => {} },
      SECTION_DEFS: [],
      SECTIONS_VIS_KEY: "dfir.sections",
      applySectionsVis: () => {},
      setTimeout: () => 0,
      Event: class {},
      document: {
        getElementById: (id: string) => byId.get(id) ?? null,
        querySelectorAll: (selector: string) => (selector === "[id^='env-']" ? [field] : []),
        createElement: () => plain("created"),
      },
      fetch: async (url: string, init?: { method?: string; body?: string }) => {
        if (url === "/settings/env" && init?.method === "POST") {
          posts.push(JSON.parse(init.body ?? "{}"));
          return { ok: true, json: async () => ({ ok: true }) };
        }
        if (url === "/settings/env") return { ok: true, json: async () => ({ env: loaded }) };
        if (url === "/settings/reload") return { ok: true, json: async () => ({ applied: [], rebuilt: [] }) };
        return { ok: true, json: async () => ({}) };
      },
    },
  );
  await api.fetchEnvSettings();
  const shown = field.selected();
  edit(field);
  await api.saveSettings();
  return { shown, posts };
}

const STORED_CASES: Array<[string, string]> = [
  ["1", "true"],
  ["yes", "true"],
  ["ON", "true"],
  [" True ", "true"],
  ["true", "true"],
  ["0", "false"],
  ["no", "false"],
  ["false", "false"],
];

describe("Skip TLS verify switches — load and save (#3809)", () => {
  describe.each(INSECURE_KEYS)("%s", (key) => {
    it.each(STORED_CASES)(
      "a stored %j shows as %j and an unchanged save keeps the line",
      async (stored, expected) => {
        const { shown, posts } = await loadThenSave(key, { [key]: stored });
        expect(shown).toBe(expected);
        expect(posts).toEqual([]);
      },
    );

    it("an absent key shows the default and saves nothing", async () => {
      const { shown, posts } = await loadThenSave(key, {});
      expect(shown).toBe("");
      expect(posts).toEqual([]);
    });

    it("a stored 1 set back to the default is removed", async () => {
      const { posts } = await loadThenSave(key, { [key]: "1" }, (f) => (f.value = ""));
      expect(posts).toEqual([{ updates: {}, unset: [key] }]);
    });
  });

  it("every Skip TLS verify select in the dashboard is covered by this mapping", () => {
    const html = readFileSync(
      fileURLToPath(new URL("../../../public/dashboard.html", import.meta.url)),
      "utf8",
    );
    const selects = [...html.matchAll(/<select id="env-(DFIR_[A-Z_]+_INSECURE)"/g)].map((m) => m[1]);
    expect(selects.sort()).toEqual([...INSECURE_KEYS].sort());
  });
});
