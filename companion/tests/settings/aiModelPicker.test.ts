import { readFile } from "node:fs/promises";
import { describe, expect, it } from "vitest";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

const MODEL_FIELDS = [
  ["DFIR_VISION_MODEL", "vision"],
  ["DFIR_AI_SYNTH_MODEL", "synthesis"],
  ["DFIR_AI_VELO_MODEL", "velociraptor"],
  ["DFIR_AI_SECOND_OPINION_MODEL", "second-opinion"],
  ["DFIR_AI_SYNTH_FALLBACK_MODEL", "synthesis-fallback"],
  ["DFIR_AI_WATSON_MODEL", "watson"],
] as const;

describe("Settings AI model pickers", () => {
  it("gives every AI role a visible model dropdown plus custom-ID input", async () => {
    const html = await readFile(new URL("../../../public/dashboard.html", import.meta.url), "utf8");

    for (const [key, role] of MODEL_FIELDS) {
      const field = html.match(new RegExp(`<input[^>]+id="env-${key}"[^>]*>`))?.[0] ?? "";
      const picker = html.match(new RegExp(`<select[^>]+id="ai-model-picker-${role}"[^>]*>`))?.[0] ?? "";
      const alignedControls = html.match(
        new RegExp(
          `<div[^>]+><select[^>]+id="ai-model-picker-${role}"[\\s\\S]*?</select>[\\s\\S]*?<input[^>]+id="env-${key}"[^>]*>[\\s\\S]*?<button[^>]+id="load-ai-models-${role}"[\\s\\S]*?</button></div>`,
        ),
      )?.[0];
      expect(field, `${key} has no custom-ID input`).not.toBe("");
      expect(picker, `${key} has no visible model dropdown`).not.toBe("");
      expect(alignedControls, `${key} model controls are not aligned in one row`).toBeDefined();
    }
  });

  it("shows the fallback synthesis provider and model in Essential mode", async () => {
    const html = await readFile(new URL("../../../public/dashboard.html", import.meta.url), "utf8");
    for (const id of ["env-DFIR_AI_SYNTH_FALLBACK_PROVIDER", "ai-model-picker-synthesis-fallback"]) {
      const field =
        html.match(
          new RegExp(`<div class="sfield"[^>]*>(?:(?!<div class="sfield)[\\s\\S])*?id="${id}"`),
        )?.[0] ?? "";
      expect(field, `${id} is not in an Essential field`).toMatch(/^<div class="sfield" data-essential/);
    }
  });

  it("loads provider models from the server without saving the settings first", async () => {
    const js = await readFile(
      new URL("../../../public/js/dashboard-env-settings.js", import.meta.url),
      "utf8",
    );

    expect(js).toContain('fetch("/settings/ai-models"');
    expect(js).toContain("apiKey");
    expect(js).toContain("baseUrl");
    expect(js).toContain('addEventListener("change"');
  });

  it("loads a provider change into the dropdown and copies a selection to the saved field", async () => {
    type Listener = () => void | Promise<void>;
    interface FakeElement {
      value: string;
      textContent: string;
      dataset: Record<string, string>;
      children: FakeElement[];
      style: { display: string };
      addEventListener(type: string, listener: Listener): void;
      focus(): void;
      replaceChildren(...children: FakeElement[]): void;
    }

    const elements = new Map<string, FakeElement>();
    const listeners = new Map<string, Listener[]>();
    const element = (id: string): FakeElement => {
      let current = elements.get(id);
      if (current) return current;
      current = {
        value: "",
        textContent: "",
        dataset: {},
        children: [],
        style: { display: "" },
        addEventListener(type, listener) {
          const key = `${id}:${type}`;
          listeners.set(key, [...(listeners.get(key) ?? []), listener]);
        },
        focus() {},
        replaceChildren(...children) {
          this.children = children;
        },
      };
      elements.set(id, current);
      return current;
    };
    const requests: Array<{ url: string; init?: RequestInit }> = [];
    let modelCatalogAvailable = true;
    const fetchStub = async (url: string, init?: RequestInit) => {
      requests.push({ url, init });
      if (url === "/settings/env") {
        return {
          ok: true,
          json: async () => ({ env: { DFIR_VISION_PROVIDER: "openai" } }),
        };
      }
      if (!modelCatalogAvailable) {
        return {
          ok: false,
          json: async () => ({ error: "Provider model list returned HTTP 401" }),
        };
      }
      return {
        ok: true,
        json: async () => ({ models: ["gpt-4o", "gpt-4o-mini"] }),
      };
    };
    const api = loadDashboardModule<{ initEnvSettings(): void; fetchEnvSettings(): Promise<void> }>(
      "dashboard-env-settings.js",
      ["dashboard-ai-picker-resolve.js"],
      {
        document: {
          getElementById: element,
          createElement: () => element(`created-${elements.size}`),
        },
        fetch: fetchStub,
        URL,
      },
    );
    api.initEnvSettings();
    await api.fetchEnvSettings();

    const modelRequest = requests.find((request) => {
      if (request.url !== "/settings/ai-models") return false;
      return JSON.parse(String(request.init?.body)).role === "vision";
    });
    expect(modelRequest).toBeDefined();
    expect(JSON.parse(String(modelRequest?.init?.body))).toMatchObject({
      provider: "openai",
      role: "vision",
    });
    expect(element("ai-model-picker-vision").children.map((option) => option.value)).toEqual([
      "",
      "gpt-4o",
      "gpt-4o-mini",
      "__custom__",
    ]);
    element("ai-model-picker-vision").value = "gpt-4o-mini";
    await listeners.get("ai-model-picker-vision:change")?.[0]?.();
    expect(element("env-DFIR_VISION_MODEL").value).toBe("gpt-4o-mini");
    expect(element("env-DFIR_VISION_MODEL").style.display).toBe("none");

    element("ai-model-picker-vision").value = "__custom__";
    await listeners.get("ai-model-picker-vision:change")?.[0]?.();
    expect(element("env-DFIR_VISION_MODEL").style.display).toBe("");
    expect(element("env-DFIR_VISION_MODEL").value).toBe("gpt-4o-mini");

    modelCatalogAvailable = false;
    await listeners.get("env-DFIR_VISION_PROVIDER:change")?.[0]?.();
    expect(element("ai-model-picker-vision").style.display).toBe("none");
    expect(element("env-DFIR_VISION_MODEL").style.display).toBe("");
    expect(element("ai-model-status-vision").textContent).toContain(
      "Could not load models: Provider model list returned HTTP 401",
    );

    // A typed provider key is sent when the role's own key box is blank; a typed role key wins.
    const lastKey = () => {
      const bodies = requests.filter((r) => r.url === "/settings/ai-models");
      return JSON.parse(String(bodies[bodies.length - 1]?.init?.body)).apiKey;
    };
    element("env-DFIR_AI_KEY_OPENAI").value = "typed-openai-key";
    await listeners.get("env-DFIR_VISION_PROVIDER:change")?.[0]?.();
    expect(lastKey()).toBe("typed-openai-key");
    element("env-DFIR_VISION_KEY").value = "typed-role-key";
    await listeners.get("env-DFIR_VISION_PROVIDER:change")?.[0]?.();
    expect(lastKey()).toBe("typed-role-key");

    // The provider base URL follows the same order.
    const lastUrl = () => {
      const bodies = requests.filter((r) => r.url === "/settings/ai-models");
      return JSON.parse(String(bodies[bodies.length - 1]?.init?.body)).baseUrl;
    };
    element("env-DFIR_AI_BASE_URL_OPENAI").value = "https://openai-proxy.example.com/v1";
    await listeners.get("env-DFIR_VISION_PROVIDER:change")?.[0]?.();
    expect(lastUrl()).toBe("https://openai-proxy.example.com/v1");
    element("env-DFIR_VISION_BASE_URL").value = "https://role.example.com/v1";
    await listeners.get("env-DFIR_VISION_PROVIDER:change")?.[0]?.();
    expect(lastUrl()).toBe("https://role.example.com/v1");
  });
});
