import { describe, it, expect } from "vitest";
import { readFile } from "node:fs/promises";

import {
  validateEnvUpdates,
  RELOADABLE_ENV_PREFIXES,
  LIVE_FROM_ENV_PREFIXES,
} from "../../src/settings/envManager.js";

/**
 * The Settings modal and POST /settings/env share an implicit contract: every field the modal lets
 * the analyst TYPE INTO must be on the server's writable allowlist. When the allowlist landed (#240)
 * it was never reconciled against the 250-odd `env-*` fields the modal renders, so 49 of them were
 * rejected — and because Save posted every field at once, the 400 killed the whole save. Changing a
 * single Timesketch URL failed with a wall of unrelated key names.
 *
 * These tests pin both halves of the contract so adding a Settings field without allowlisting its
 * key (or allowlisting a key that must stay read-only) fails here instead of in the analyst's face.
 */

const FIELD_TAG = /<(input|select|textarea)\b[^>]*\bid="env-([A-Za-z0-9_]+)"[^>]*>/g;

interface EnvField {
  key: string;
  readOnly: boolean;
}

async function dashboardHtml(): Promise<string> {
  return readFile(new URL("../../../public/dashboard.html", import.meta.url), "utf8");
}

function settingsPane(html: string, id: string): string {
  const start = html.indexOf(`id="stab-${id}"`);
  const end = html.indexOf('<div class="stab-pane"', start + 1);
  return html.slice(start, end < 0 ? undefined : end);
}

async function envFields(): Promise<EnvField[]> {
  const html = await dashboardHtml();
  const out: EnvField[] = [];
  for (const m of html.matchAll(FIELD_TAG)) {
    out.push({ key: m[2], readOnly: /\breadonly\b/i.test(m[0]) || /\bdisabled\b/i.test(m[0]) });
  }
  return out;
}

function documentedEnvKeys(example: string): Set<string> {
  return new Set([...example.matchAll(/^#?\s*(DFIR_[A-Z0-9_]+)=/gm)].map((m) => m[1]));
}

describe("Settings modal group placement", () => {
  it("labels the vision model and places synthesis grouping after every model", async () => {
    const ai = settingsPane(await dashboardHtml(), "ai");
    const visionHeading = ai.indexOf('<div class="settings-group-head" data-essential>Screenshot model');
    const visionProvider = ai.indexOf('id="env-DFIR_VISION_PROVIDER"');
    const secondOpinion = ai.indexOf('id="env-DFIR_AI_SECOND_OPINION_BASE_URL"');
    const synthesisGrouping = ai.indexOf("Synthesis detection-burst grouping");

    expect(visionHeading).toBeGreaterThan(-1);
    expect(visionProvider).toBeGreaterThan(visionHeading);
    expect(synthesisGrouping).toBeGreaterThan(secondOpinion);
  });

  // #1601: an analyst read the screenshot model as the synthesis model. Each model field says which
  // work it runs, and each group names the other one.
  it("labels the screenshot and text models by the work each runs", async () => {
    const ai = settingsPane(await dashboardHtml(), "ai");
    expect(ai).toContain("Model (screenshots only, must support vision)");
    expect(ai).toContain("Model (synthesis and imports)");
    expect(ai).toContain("Provider (synthesis and imports)");
    const visionHead = ai.indexOf(">Screenshot model (vision)<");
    const textHead = ai.indexOf(">Text model — synthesis and imports");
    expect(visionHead).toBeGreaterThan(-1);
    expect(textHead).toBeGreaterThan(visionHead);
    expect(ai.indexOf('id="env-DFIR_VISION_MODEL"')).toBeGreaterThan(visionHead);
    expect(ai.indexOf('id="env-DFIR_AI_SYNTH_MODEL"')).toBeGreaterThan(textHead);
  });

  // The referee (#1466) is its own role with its own four keys. It sits right after the
  // second-opinion block it judges and before the synthesis tuning knobs, and the picker ids it
  // renders must match what dashboard-env-settings.js derives from role "reconcile".
  it("places the 2nd-opinion referee between the second-opinion block and synthesis grouping", async () => {
    const ai = settingsPane(await dashboardHtml(), "ai");
    const secondOpinion = ai.indexOf('id="env-DFIR_AI_SECOND_OPINION_BASE_URL"');
    const synthesisGrouping = ai.indexOf("Synthesis detection-burst grouping");
    const refereeKeys = [
      "DFIR_AI_RECONCILE_PROVIDER",
      "DFIR_AI_RECONCILE_MODEL",
      "DFIR_AI_RECONCILE_KEY",
      "DFIR_AI_RECONCILE_BASE_URL",
    ];
    for (const key of refereeKeys) {
      const at = ai.indexOf(`id="env-${key}"`);
      expect(at, key).toBeGreaterThan(secondOpinion);
      expect(at, key).toBeLessThan(synthesisGrouping);
    }
    for (const id of ["ai-model-picker-reconcile", "load-ai-models-reconcile", "ai-model-status-reconcile"]) {
      expect(ai).toContain(`id="${id}"`);
    }

    const example = await readFile(new URL("../../.env.example", import.meta.url), "utf8");
    const documented = documentedEnvKeys(example);
    expect(refereeKeys.filter((key) => !documented.has(key))).toEqual([]);
  });

  it("places the Presidio integration outside the AI pane", async () => {
    const html = await dashboardHtml();
    expect(settingsPane(html, "ai")).not.toContain('id="env-DFIR_PRESIDIO_URL"');
    expect(settingsPane(html, "integrations")).toContain('id="env-DFIR_PRESIDIO_URL"');
  });

  // The Integrations tab grew too long, so cloud accounts got a tab of their own.
  // Essential shows the account list, its form and the access check: collection is dead without an
  // account. Essential hides any unmarked field inside a field row, so every form field is marked.
  // The cloud CA, proxy, skip-TLS and query-budget settings stay All-only.
  it("shows the cloud account list, form and check in Essential, every field included", async () => {
    const cloud = settingsPane(await dashboardHtml(), "cloud");
    expect(cloud).toMatch(/id="cloudAccountsHead" data-essential/);
    expect(cloud).toMatch(/<div id="cloudAccountsPanel" data-essential>/);
    const panel = cloud.slice(cloud.indexOf('id="cloudAccountsPanel"'));
    const unmarked = [
      ...panel.matchAll(/<div class="sfield"(?![^>]*data-essential)[^>]*>\s*<label for="([^"]+)"/g),
    ].map((m) => m[1]);
    expect(unmarked).toEqual([]);
    expect(panel).toContain('id="caName"');
    expect(panel).toContain('id="ccS3Bucket"');
  });

  it("gives cloud accounts their own tab, outside Integrations", async () => {
    const html = await dashboardHtml();
    expect(html).toMatch(/<button class="stab" data-stab="cloud" data-essential>Cloud Accounts<\/button>/);
    const cloud = settingsPane(html, "cloud");
    const integrations = settingsPane(html, "integrations");
    for (const id of [
      "cloudAccountsHead",
      "cloudAccountsPanel",
      "cloudAccountForm",
      "env-DFIR_CLOUD_CA",
      "env-DFIR_CLOUD_PROXY_URL",
    ]) {
      expect(cloud, id).toContain(`id="${id}"`);
      expect(integrations, id).not.toContain(`id="${id}"`);
    }
  });
});

describe("Settings modal ⇄ POST /settings/env allowlist", () => {
  it("renders every env-* field the modal reads", async () => {
    const fields = await envFields();
    // Sanity: the regex actually matched the modal, so an empty result can't pass the tests below.
    expect(fields.length).toBeGreaterThan(200);
    expect(fields.map((f) => f.key)).toContain("DFIR_NOTION_TOKEN");
  });

  it("accepts every editable field — no analyst can type into a key the server rejects", async () => {
    const editable = (await envFields()).filter((f) => !f.readOnly);
    const updates = Object.fromEntries(editable.map((f) => [f.key, "x"]));
    expect(validateEnvUpdates(updates)).toEqual([]);
  });

  it("marks every non-writable field read-only rather than letting Save fail on it", async () => {
    const readOnly = (await envFields()).filter((f) => f.readOnly).map((f) => f.key);
    // The read-only fields exist precisely BECAUSE the server refuses them (bind host, port, cases
    // root, log dir, anonymize default) — they stay visible so the analyst can read the live value.
    const stillAccepted = readOnly.filter((k) => validateEnvUpdates({ [k]: "x" }).length === 0);
    expect(stillAccepted).toEqual([]);
  });
});

/**
 * Keys .env.example documents that the Settings modal deliberately does NOT render.
 *
 * A NEW EXCEPTION, NOT A REUSE. Deployment-only keys are handled by rendering them read-only, and
 * the allowlist test above requires every read-only field to be one the server refuses. These keys
 * are still writable, so read-only rendering would fail that test and lie to the analyst.
 *
 * The reason: per-case server sets. These keys are a FIRST-RUN SEED for the "Default" server set
 * only (composition/serverSetMigration.ts reads them once). After that, the IRIS, Timesketch and
 * Velociraptor connection of every case lives in Settings → Server sets, and an `env-` input for
 * them would edit a value nothing reads any more. They stay in .env.example because the seed reads
 * them. The other DFIR_VELOCIRAPTOR_* keys (binary, limits, VQL overrides) are global and keep
 * their inputs.
 */
/**
 * Deployment-only settings with no dashboard input at all, by the issue's design. The cloud vault
 * key path (#2307) is one: it is also in DENIED_ENV_KEYS, so the dashboard can never move it.
 */
const DEPLOYMENT_ONLY_KEYS = new Set(["DFIR_CLOUD_VAULT_KEY_FILE"]);

const SERVER_SET_SEED_KEYS = new Set([
  "DFIR_IRIS_URL",
  "DFIR_IRIS_KEY",
  "DFIR_IRIS_CA",
  "DFIR_IRIS_INSECURE",
  "DFIR_IRIS_CUSTOMER_ID",
  "DFIR_IRIS_CLASSIFICATION_ID",
  "DFIR_TIMESKETCH_URL",
  "DFIR_TIMESKETCH_USER",
  "DFIR_TIMESKETCH_PASSWORD",
  "DFIR_TIMESKETCH_TIMELINE",
  "DFIR_TIMESKETCH_CA",
  "DFIR_TIMESKETCH_INSECURE",
  "DFIR_VELOCIRAPTOR_API_CONFIG",
  "DFIR_VELOCIRAPTOR_GUI_URL",
  "DFIR_VELOCIRAPTOR_ORG",
]);

describe("Settings modal \u21c4 .env.example", () => {
  // The exception cannot rot: each seed key is still documented (the seed reads it), says so in
  // .env.example, and has no Settings input.
  it("keeps every server-set seed key documented, marked as a seed, and out of the Settings modal", async () => {
    const example = await readFile(new URL("../../.env.example", import.meta.url), "utf8");
    const documented = documentedEnvKeys(example);
    const html = await dashboardHtml();
    for (const key of SERVER_SET_SEED_KEYS) {
      expect(documented.has(key), `${key} is no longer documented in .env.example`).toBe(true);
      expect(html, `${key} has a Settings input again`).not.toContain(`id="env-${key}"`);
    }
    expect(example).toContain("first-run seed for the Default server set only");
  });

  // The reverse of the allowlist contract above: a documented setting the UI never renders is
  // invisible to any analyst who does not read .env.example, and nothing failed when one drifted
  // out. 48 had — every auth and network-access key, the whole Jira/ServiceNow/Slack/Teams/Telegram
  // set, the log level, the update check. Most are deliberately not editable from a browser, which
  // is a reason to render them READ-ONLY, not a reason to omit them.
  //
  // Reachable means the Settings modal OR the setup wizard, which configures NSRL through its own
  // field helper rather than an `env-` id — measuring only the modal is what hid that in the first
  // place.
  it("renders every DFIR_* setting documented in .env.example", async () => {
    const example = await readFile(new URL("../../.env.example", import.meta.url), "utf8");
    const documented = documentedEnvKeys(example);

    const html = await dashboardHtml();
    const wizard = await readFile(
      new URL("../../../public/js/dashboard-wizard-steps.js", import.meta.url),
      "utf8",
    );
    const reachable = new Set<string>([
      ...[...html.matchAll(/env-(DFIR_[A-Z0-9_]+)/g)].map((m) => m[1]),
      ...[...wizard.matchAll(/F\(\s*"(DFIR_[A-Z0-9_]+)"/g)].map((m) => m[1]),
    ]);

    const missing = [...documented]
      .filter((k) => !reachable.has(k) && !SERVER_SET_SEED_KEYS.has(k) && !DEPLOYMENT_ONLY_KEYS.has(k))
      .sort();
    expect(missing, `documented in .env.example but nowhere in the UI: ${missing.join(", ")}`).toEqual([]);
  });

  it("documents every Presidio setting offered by the integration pane", async () => {
    const example = await readFile(new URL("../../.env.example", import.meta.url), "utf8");
    const integrations = settingsPane(await dashboardHtml(), "integrations");
    const keys = new Set(
      [...integrations.matchAll(/env-(DFIR_PRESIDIO_[A-Z0-9_]+)/g)].map((match) => match[1]),
    );
    expect(keys.size, "the integration pane no longer exposes any Presidio settings").toBeGreaterThan(0);
    const missing = [...keys].filter((key) => !documentedEnvKeys(example).has(key)).sort();
    expect(missing, `Presidio settings missing from .env.example: ${missing.join(", ")}`).toEqual([]);
  });
});

describe("Settings field labels", () => {
  it("associates every standard settings label with its sibling control", async () => {
    const html = await dashboardHtml();
    const fields = [
      ...html.matchAll(
        /<div class="sfield"[^>]*>\s*<label\b([^>]*)>(?:(?!<\/div>)[\s\S])*?<\/label>\s*<(?:input|select|textarea)\b[^>]*\bid="([^"]+)"/g,
      ),
    ];
    expect(fields.length, "the settings-field matcher no longer covers the form").toBeGreaterThan(300);
    const mismatched = fields
      .filter((match) => match[1].match(/\bfor="([^"]+)"/)?.[1] !== match[2])
      .map((match) => match[2]);
    expect(mismatched, `controls without their visible label: ${mismatched.join(", ")}`).toEqual([]);
  });
});

describe("saveSettings()", () => {
  it("posts only the keys the analyst actually changed", async () => {
    // saveSettings moved to js/dashboard-env-settings.js (#415 tier 3) and openSettingsModal to a
    // different module again, so the old end marker is not in the same file. Sliced from the
    // function to the initializer that follows it, both of which are in this module.
    const html = await readFile(
      new URL("../../../public/js/dashboard-env-settings.js", import.meta.url),
      "utf8",
    );
    const fn = html.slice(
      html.indexOf("async function saveSettings()"),
      html.indexOf("function initEnvSettings()"),
    );
    expect(fn, "the saveSettings slice is empty — every assertion below would be vacuous").not.toBe("");
    // The diff against the loaded baseline must happen BEFORE the POST, not after it.
    const diffAt = fn.indexOf("loadedEnvValues[key]");
    const postAt = fn.indexOf('fetch("/settings/env"');
    expect(diffAt).toBeGreaterThan(-1);
    expect(postAt).toBeGreaterThan(diffAt);
    // Read-only fields are skipped outright — they can never be part of an update.
    expect(fn).toMatch(/readOnly|disabled/);
  });

  it("keeps a save error on screen instead of clearing it after a few seconds", async () => {
    // saveSettings moved to js/dashboard-env-settings.js (#415 tier 3) and openSettingsModal to a
    // different module again, so the old end marker is not in the same file. Sliced from the
    // function to the initializer that follows it, both of which are in this module.
    const html = await readFile(
      new URL("../../../public/js/dashboard-env-settings.js", import.meta.url),
      "utf8",
    );
    const fn = html.slice(
      html.indexOf("async function saveSettings()"),
      html.indexOf("function initEnvSettings()"),
    );
    expect(fn, "the saveSettings slice is empty — every assertion below would be vacuous").not.toBe("");
    expect(fn).toMatch(/if \(ok\)\s*setTimeout\(/);
  });
});

/**
 * THE BROWSER'S HALF OF THE RELOAD CONTRACT.
 *
 * Saving Settings only writes .env. A key whose route reads process.env per request then keeps
 * behaving the old way until a restart, unless the browser follows the save with POST
 * /settings/reload for that key's prefix — and it only does so for prefixes in its OWN copy of the
 * list, in public/js/dashboard-env-settings.js.
 *
 * DFIR_KEV_ (#760) was added to the server list and not the browser one, so the KEV toggle looked
 * applied and did nothing. The two lists are not required to be equal — the server's is broader by
 * design, holding keys an operator may hand-edit but the dashboard must not rewrite — but every
 * prefix the BROWSER names has to be one the server will actually accept, or the reload 400s.
 */
describe("Settings reload ⇄ RELOADABLE_ENV_PREFIXES", () => {
  const browserPrefixes = async (): Promise<string[]> => {
    const src = await readFile(
      new URL("../../../public/js/dashboard-env-settings.js", import.meta.url),
      "utf8",
    );
    const block = /const RELOADABLE_ENV_PREFIXES = \[([\s\S]*?)\];/.exec(src);
    expect(block, "the browser list should still be a literal array").not.toBeNull();
    // Entry lines only. Scanning the whole block for quoted strings also picks up prose from the
    // comments between the entries, which then reads as a prefix and fails for the wrong reason.
    return (block as RegExpExecArray)[1]
      .split("\n")
      .map((line) => /^\s*"([^"]+)",?\s*$/.exec(line)?.[1])
      .filter((prefix): prefix is string => Boolean(prefix));
  };

  it("only asks the server to reload prefixes the server accepts", async () => {
    const unknown = (await browserPrefixes()).filter((p) => !RELOADABLE_ENV_PREFIXES.has(p));
    expect(unknown, "these would 400 on POST /settings/reload").toEqual([]);
  });

  it("reloads every settings field whose prefix the server marks reloadable", async () => {
    // A field the analyst can edit, whose prefix the server WILL reload, that the browser does not
    // ask to reload, is a control that silently needs a restart. That is the #760 bug exactly.
    const browser = await browserPrefixes();
    const editable = (await envFields()).filter((f) => !f.readOnly).map((f) => f.key);
    const serverWillReload = editable.filter((key) =>
      [...RELOADABLE_ENV_PREFIXES].some((p) => key.startsWith(p)),
    );
    const missed = serverWillReload.filter((key) => !browser.some((p) => key.startsWith(p)));
    expect(missed, "saved but not applied until a restart").toEqual([]);
  });

  it("keeps the KEV toggle on both halves", async () => {
    expect(RELOADABLE_ENV_PREFIXES.has("DFIR_KEV_")).toBe(true);
    expect(await browserPrefixes()).toContain("DFIR_KEV_");
  });

  it("keeps the SQLite high-value label list on both halves, and live (#1317)", async () => {
    // parseSqliteRowStateCsv reads process.env on every import call, so the reload IS the change.
    // Dropping the key from any of the three lists brings back "restart the server to apply" for
    // a value the next import would have picked up anyway.
    const key = "DFIR_SQLITE_HIGH_VALUE_LABELS";
    expect(RELOADABLE_ENV_PREFIXES.has(key)).toBe(true);
    expect(LIVE_FROM_ENV_PREFIXES.has(key)).toBe(true);
    expect(await browserPrefixes()).toContain(key);
  });

  it("keeps the pre-synthesis backup switch on both halves, and live, without its siblings", async () => {
    const key = "DFIR_STATE_BACKUP_BEFORE_SYNTH";
    expect(RELOADABLE_ENV_PREFIXES.has(key)).toBe(true);
    expect(LIVE_FROM_ENV_PREFIXES.has(key)).toBe(true);
    expect(await browserPrefixes()).toContain(key);
    // The retention counts are captured at startup, so the family must not be reported as live.
    expect(LIVE_FROM_ENV_PREFIXES.has("DFIR_STATE_BACKUP_")).toBe(false);
  });
});

/**
 * ON/OFF SETTINGS ARE DROP-DOWNS, NOT FREE TEXT (#2465).
 *
 * A free-text on/off field saved anything with HTTP 200, and each parser reads junk its own way —
 * for the TLS and internal-URL switches a typo could move a security posture. Every editable switch
 * is a select with a blank "default" option, which reuses the #1785 blank-option → unset contract.
 * Read-only fields stay inputs: a select has no readonly, and nothing can be typed into them anyway.
 */
describe("Settings on/off switches (#2465)", () => {
  const FLAG_ONLY = ["DFIR_SYNTH_INCLUDE_INFO", "DFIR_JEV_ENABLED", "DFIR_SYNTH_GROUP"];

  it("has no editable on/off/true/false free-text field", async () => {
    const html = await dashboardHtml();
    const offenders = [...html.matchAll(/<input\b[^>]*\bid="env-([A-Za-z0-9_]+)"[^>]*>/g)]
      .filter((m) => !/\breadonly\b|\bdisabled\b/i.test(m[0]))
      .filter((m) => /\bplaceholder="(on|off|true|false|yes|no)"/i.test(m[0]) || FLAG_ONLY.includes(m[1]))
      .map((m) => m[1]);
    expect(offenders).toEqual([]);
  });

  it("gives every switch select a blank default option first", async () => {
    const html = await dashboardHtml();
    const keys = [
      "DFIR_AI_AUTO_SYNTHESIZE",
      "DFIR_STATE_BACKUP_BEFORE_SYNTH",
      "TAGGER_AUTO",
      "DFIR_TLS_ALLOW_INSECURE_EXTERNAL",
      "DFIR_KEV_ALLOW_INTERNAL_URL",
      "DFIR_CLOUD_INSECURE",
      "DFIR_OCR_DEBUG",
      "DFIR_UPDATE_CHECK",
      "DFIR_SIGMA_SUZAKU_RULES", // #2509
      "DFIR_TOOL_RULE_UPDATE_RESCAN", // #3175
      ...FLAG_ONLY,
    ];
    for (const key of keys) {
      const m = html.match(new RegExp(`<select id="env-${key}">\\s*<option value="">`));
      expect(m, `${key} should be a select with a blank first option`).not.toBeNull();
    }
  });

  it("offers only values each parser reads the intended way", async () => {
    const html = await dashboardHtml();
    const options = (key: string) => {
      const m = html.match(new RegExp(`<select id="env-${key}">([\\s\\S]*?)</select>`));
      return [...(m?.[1] ?? "").matchAll(/<option value="([^"]*)"/g)].map((o) => o[1]);
    };
    // Truthy on ANY non-empty string: an "off" option would switch it ON.
    expect(options("DFIR_OCR_DEBUG")).toEqual(["", "1"]);
    expect(options("DFIR_AI_DEBUG_USAGE")).toEqual(["", "1"]);
    // Strict === "true".
    expect(options("DFIR_TLS_ALLOW_INSECURE_EXTERNAL")).toEqual(["", "true", "false"]);
    // Only "off" switches these off.
    expect(options("DFIR_AI_AUTO_SYNTHESIZE")).toEqual(["", "on", "off"]);
    expect(options("DFIR_DROP_ENABLED")).toEqual(["", "on", "off"]);
    // On unless off / 0 / false / no (#2509); the dashboard maps those aliases to "off" on load.
    expect(options("DFIR_SIGMA_SUZAKU_RULES")).toEqual(["", "on", "off"]);
    // On unless off / 0 / false / no (#3175, routes/toolRescan.ts ruleUpdateRescanEnabled).
    expect(options("DFIR_TOOL_RULE_UPDATE_RESCAN")).toEqual(["", "on", "off"]);
  });
});
