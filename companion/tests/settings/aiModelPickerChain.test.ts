// #3132: the Settings model picker previews the server's key / base-URL chain (aiEnv.ts), so a
// typed key never goes to another vendor's model list and a cleared base URL or a hosted address
// set for another provider is not sent in place of what the saved role will use.
import { describe, expect, it } from "vitest";
import { isOperatorNetworkHost } from "../../src/providers/urlValidation.js";
import { loadDashboardModule } from "../helpers/dashboardModule.js";

type Listener = () => void | Promise<void>;
interface FakeElement {
  value: string;
  textContent: string;
  type: string;
  tagName: string;
  placeholder: string;
  dataset: Record<string, string>;
  children: FakeElement[];
  style: Record<string, string>;
  addEventListener(type: string, listener: Listener): void;
  dispatchEvent(): void;
  focus(): void;
  replaceChildren(...children: FakeElement[]): void;
}

interface Picker {
  role: string;
  elementKey?: string;
  providerId: string;
  modelId: string;
  keyId: string;
  baseUrlId: string;
  envBaseUrlKey?: string;
  fallbackProviderId?: string;
  fallbackKeyId?: string;
  fallbackBaseUrlId?: string;
}

interface Api {
  initEnvSettings(): void;
  fetchEnvSettings(): Promise<void>;
  wireAiModelPicker(picker: Picker): void;
  aiPickerOperatorHost(host: string): boolean;
}

/** The Settings form in a fake DOM, loaded with `saved` as the .env values. */
async function settingsForm(saved: Record<string, string>) {
  const elements = new Map<string, FakeElement>();
  const listeners = new Map<string, Listener[]>();
  const element = (id: string): FakeElement => {
    const existing = elements.get(id);
    if (existing) return existing;
    const created: FakeElement = {
      value: "",
      textContent: "",
      type: /_KEY(_|$)/.test(id) || id === "wizKey" || id === "wizSynthKey" ? "password" : "text",
      tagName: id.endsWith("_PROVIDER") ? "SELECT" : "INPUT",
      placeholder: "",
      dataset: {},
      children: [],
      style: {},
      addEventListener(type, listener) {
        const key = `${id}:${type}`;
        listeners.set(key, [...(listeners.get(key) ?? []), listener]);
      },
      dispatchEvent() {},
      focus() {},
      replaceChildren(...children) {
        this.children = children;
      },
    };
    elements.set(id, created);
    return created;
  };
  const bodies: Array<Record<string, unknown>> = [];
  const fetchStub = async (url: string, init?: RequestInit) => {
    if (url === "/settings/env") return { ok: true, json: async () => ({ env: saved }) };
    if (url === "/settings/ai-models") bodies.push(JSON.parse(String(init?.body)));
    return { ok: true, json: async () => ({ models: [] }) };
  };
  const api = loadDashboardModule<Api>("dashboard-env-settings.js", ["dashboard-ai-picker-resolve.js"], {
    document: { getElementById: element, createElement: () => element(`created-${elements.size}`) },
    fetch: fetchStub,
    URL,
    Event: class {
      constructor(readonly type: string) {}
    },
  });
  api.initEnvSettings();
  await api.fetchEnvSettings();
  /** Set form values, refresh one picker as a provider change does, and return its request body. */
  const request = async (role: string, values: Record<string, string>, providerId?: string) => {
    for (const [id, value] of Object.entries(values)) element(id).value = value;
    const trigger = providerId ?? `env-${role}`;
    const before = bodies.length;
    for (const listener of listeners.get(`${trigger}:change`) ?? []) await listener();
    const mine = bodies.slice(before);
    return mine[mine.length - 1];
  };
  return { api, element, request };
}

const SYNTH = "env-DFIR_AI_SYNTH_PROVIDER";

describe("#3132 model picker key and base URL follow the server chain", () => {
  it("does not send the screenshot model's typed key to a role on another provider", async () => {
    const form = await settingsForm({
      DFIR_VISION_PROVIDER: "openrouter",
      DFIR_AI_SYNTH_PROVIDER: "openrouter",
    });
    const body = await form.request(
      "synthesis",
      { "env-DFIR_VISION_KEY": "typed-openrouter-key", [SYNTH]: "gemini" },
      SYNTH,
    );
    expect(body).toMatchObject({ provider: "gemini", role: "synthesis", apiKey: "" });
  });

  it("sends the screenshot model's typed key to a role on the same provider", async () => {
    const form = await settingsForm({ DFIR_VISION_PROVIDER: "openrouter", DFIR_AI_SYNTH_PROVIDER: "gemini" });
    const body = await form.request(
      "synthesis",
      { "env-DFIR_VISION_KEY": "typed-openrouter-key", [SYNTH]: "openrouter" },
      SYNTH,
    );
    expect(body).toMatchObject({ provider: "openrouter", apiKey: "typed-openrouter-key" });
  });

  it("a cleared saved base URL borrows a local screenshot URL on another provider", async () => {
    const form = await settingsForm({
      DFIR_VISION_PROVIDER: "litellm",
      DFIR_VISION_BASE_URL: "http://192.168.1.5:4000/v1",
      DFIR_AI_SYNTH_PROVIDER: "openrouter",
      DFIR_AI_SYNTH_BASE_URL: "https://saved.example/v1",
    });
    const body = await form.request("synthesis", { "env-DFIR_AI_SYNTH_BASE_URL": "" }, SYNTH);
    expect(body.baseUrl).toBe("http://192.168.1.5:4000/v1");
  });

  it("a cleared saved base URL with a hosted screenshot URL on another provider sends blank", async () => {
    const form = await settingsForm({
      DFIR_VISION_PROVIDER: "openrouter",
      DFIR_VISION_BASE_URL: "https://hosted-proxy.example/v1",
      DFIR_AI_SYNTH_PROVIDER: "gemini",
      DFIR_AI_SYNTH_BASE_URL: "https://saved.example/v1",
    });
    const body = await form.request("synthesis", { "env-DFIR_AI_SYNTH_BASE_URL": "" }, SYNTH);
    expect("baseUrl" in body).toBe(true);
    expect(body.baseUrl).toBe("");
  });

  it("never sends a hosted screenshot URL to a role on another provider", async () => {
    const form = await settingsForm({
      DFIR_VISION_PROVIDER: "openrouter",
      DFIR_VISION_BASE_URL: "https://hosted-proxy.example/v1",
      DFIR_AI_SYNTH_PROVIDER: "openrouter",
    });
    const body = await form.request(
      "synthesis",
      { "env-DFIR_VISION_KEY": "typed-openrouter-key", [SYNTH]: "gemini" },
      SYNTH,
    );
    expect("baseUrl" in body).toBe(false);
    expect(body.apiKey).toBe("");
  });

  it("azure and bedrock never borrow another provider's local URL, but same-provider still does", async () => {
    const saved = { DFIR_VISION_PROVIDER: "litellm", DFIR_VISION_BASE_URL: "http://127.0.0.1:4000" };
    for (const provider of ["azure", "bedrock"]) {
      const form = await settingsForm(saved);
      const body = await form.request("synthesis", { [SYNTH]: provider }, SYNTH);
      expect("baseUrl" in body, provider).toBe(false);
    }
    const form = await settingsForm({
      DFIR_VISION_PROVIDER: "azure",
      DFIR_VISION_BASE_URL: "https://res.example/v1",
    });
    const body = await form.request("synthesis", { [SYNTH]: "azure" }, SYNTH);
    expect(body.baseUrl).toBe("https://res.example/v1");
  });

  it("Watson with its own provider uses the screenshot fields, not synthesis's", async () => {
    const form = await settingsForm({ DFIR_VISION_PROVIDER: "gemini", DFIR_AI_SYNTH_PROVIDER: "openrouter" });
    const watson = "env-DFIR_AI_WATSON_PROVIDER";
    const own = await form.request(
      "watson",
      {
        "env-DFIR_AI_SYNTH_KEY": "typed-synth-key",
        "env-DFIR_VISION_KEY": "typed-gemini-key",
        [watson]: "gemini",
      },
      watson,
    );
    expect(own).toMatchObject({ provider: "gemini", apiKey: "typed-gemini-key" });
    // A blank Watson provider runs on synthesis's and sends what synthesis sends.
    const inherited = await form.request("watson", { [watson]: "" }, watson);
    expect(inherited).toMatchObject({ provider: "openrouter", apiKey: "typed-synth-key" });
  });

  it("the setup wizard's synthesis picker applies the same rule to the wizard's own fields", async () => {
    const form = await settingsForm({});
    form.api.wireAiModelPicker({
      role: "synthesis",
      elementKey: "wizard-synthesis",
      providerId: "wizSynthProvider",
      modelId: "wizSynthModel",
      keyId: "wizSynthKey",
      baseUrlId: "wizSynthBaseUrl",
      envBaseUrlKey: "DFIR_AI_SYNTH_BASE_URL",
      fallbackProviderId: "wizProvider",
      fallbackKeyId: "wizKey",
      fallbackBaseUrlId: "wizBaseUrl",
    });
    const values = {
      wizProvider: "openrouter",
      wizKey: "typed-wiz-key",
      wizBaseUrl: "https://hosted.example/v1",
    };
    const other = await form.request(
      "synthesis",
      { ...values, wizSynthProvider: "gemini" },
      "wizSynthProvider",
    );
    expect(other.apiKey).toBe("");
    expect("baseUrl" in other).toBe(false);
    const same = await form.request("synthesis", { wizSynthProvider: "openrouter" }, "wizSynthProvider");
    expect(same).toMatchObject({ apiKey: "typed-wiz-key", baseUrl: "https://hosted.example/v1" });
  });

  it("the browser host check matches the server's isOperatorNetworkHost", async () => {
    const { api } = await settingsForm({});
    const hosts = [
      "localhost",
      "127.0.0.1",
      "127.4.5.6",
      "0.0.0.0",
      "::1",
      "[::1]",
      "10.1.2.3",
      "172.16.0.1",
      "172.31.255.1",
      "172.32.0.1",
      "192.168.1.5",
      "192.169.1.5",
      "100.64.0.1",
      "100.127.0.1",
      "100.128.0.1",
      "169.254.1.1",
      "fc00::1",
      "fd12::1",
      "fe80::1",
      "[fe80::1]",
      "8.8.8.8",
      "api.openai.com",
      "999.1.1.1",
      "localhost:4000",
      "192.168.1.5:4000",
    ];
    for (const host of hosts) {
      expect(api.aiPickerOperatorHost(host), host).toBe(isOperatorNetworkHost(host));
    }
    expect(api.aiPickerOperatorHost("192.168.1.5")).toBe(true);
    expect(api.aiPickerOperatorHost("8.8.8.8")).toBe(false);
  });
});
