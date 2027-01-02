// GUARDRAIL: every field of the Settings form saves and loads again.
//
// The form saves any element whose id starts with env-, and loads it back from GET /settings/env. So a
// field whose key the server will not write, or will not give back, silently does nothing. The fields are read from the dashboard page, so a new one is judged the day
// it lands.
import { readdirSync, readFileSync } from "node:fs";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import {
  ENV_SECRET_SENTINEL,
  getEnvForSettings,
  isSecretKey,
  updateEnv,
  validateEnvUpdates,
} from "../../src/settings/envManager.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const page = readFileSync(join(HERE, "../../../public/dashboard.html"), "utf8");

interface Field {
  readonly key: string;
  readonly secret: boolean;
  readonly sample: string;
}

/** The fields a save sends: every env- element that is not read-only. */
const FIELDS: readonly Field[] = [
  ...page.matchAll(
    /<(input|select|textarea)\b([^>]*\bid="env-([A-Z0-9_]+)"[^>]*)>([^]{0,2000}?)(?=<\/select>|$)/gm,
  ),
].flatMap(([, tag, attrs, key, inner]) => {
  if (/\s(readonly|disabled)\b/.test(attrs)) return [];
  const option = tag === "select" ? /<option value="([^"]+)"/.exec(inner)?.[1] : undefined;
  return [{ key, secret: /type="password"/.test(attrs), sample: option ?? "7" }];
});

describe("every Settings field survives a save and a load", () => {
  let dir: string;
  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), "dfir-settings-"));
    vi.stubEnv("DFIR_ENV_FILE", join(dir, ".env"));
  });
  afterAll(async () => {
    vi.unstubAllEnvs();
    await rm(dir, { recursive: true, force: true });
  });

  it("reads the form's fields from the page", () => {
    expect(FIELDS.length).toBeGreaterThan(300);
    expect(new Set(FIELDS.map((f) => f.key)).size).toBe(FIELDS.length);
  });

  // One refused key refuses the whole save.
  it("is a key the server writes", () => {
    const refused = FIELDS.filter((f) => validateEnvUpdates({ [f.key]: f.sample }).length > 0);
    expect(refused.map((f) => f.key)).toEqual([]);
  });

  // The other half: a save that takes any key lets the page set how the server's own process runs.
  it("is the only kind of key the server writes: nothing that steers the process itself", () => {
    const outside = [
      // Read by Node, the shell or the loader for every child process.
      ...["NODE_OPTIONS", "NODE_EXTRA_CA_CERTS", "NODE_TLS_REJECT_UNAUTHORIZED", "PATH", "HOME"],
      ...["LD_PRELOAD", "HTTP_PROXY", "HTTPS_PROXY", "SHELL", "ZULU_UNKNOWN_SETTING"],
      // Where the server listens and keeps its files: set at start, never from the page.
      ...["DFIR_CASES_ROOT", "DFIR_ENV_FILE", "DFIR_HOST", "DFIR_PORT", "DFIR_DEMO_MODE"],
    ];
    expect(outside.filter((key) => validateEnvUpdates({ [key]: "x" }).length === 0)).toEqual([]);
    expect(outside.filter((key) => validateEnvUpdates({}, [key]).length === 0)).toEqual([]);
  });

  it("comes back as it was saved, a secret as the mask", async () => {
    await updateEnv(Object.fromEntries(FIELDS.map((f) => [f.key, f.sample])));
    const back = await getEnvForSettings();
    const lost = FIELDS.filter((f) => back[f.key] !== (isSecretKey(f.key) ? ENV_SECRET_SENTINEL : f.sample));
    expect(lost.map((f) => f.key)).toEqual([]);
  });

  // A masked value in a text box is saved back as text; a password box loads empty, so a value that
  // is not secret looks unset in it.
  it("is a password box exactly when the server masks it", () => {
    const wrong = FIELDS.filter((f) => f.secret !== isSecretKey(f.key));
    expect(wrong.map((f) => `${f.key}: ${f.secret ? "not masked" : "masked"}`)).toEqual([]);
  });
});

// The other writers of a shape: the setup wizard posts settings, the browser extension posts
// screenshots. A key or a field the reader does not take is dropped, or refuses the whole request.
describe("every writer writes what its reader takes", () => {
  const scripts = join(HERE, "../../../public/js");
  const wizardKeys = readdirSync(scripts)
    .filter((f) => f.includes("wizard"))
    // A key named as a value or an object key, not one a hint only mentions.
    .flatMap((f) => [
      ...readFileSync(join(scripts, f), "utf8").matchAll(
        /["'`](DFIR_[A-Z0-9_]*[A-Z0-9])["'`]|\b(DFIR_[A-Z0-9_]+):/g,
      ),
    ])
    .map((m) => m[1] ?? m[2]);

  it("posts only settings keys the server writes, from the setup wizard", () => {
    expect(new Set(wizardKeys).size).toBeGreaterThan(30);
    const refused = [...new Set(wizardKeys)].filter((k) => validateEnvUpdates({ [k]: "7" }).length > 0);
    expect(refused).toEqual([]);
  });

  it("reads every field the extension sends with a screenshot", () => {
    const fields = (path: string, opening: RegExp): string[] => {
      const text = readFileSync(join(HERE, path), "utf8").replaceAll("\r\n", "\n");
      const body = text.slice(text.search(opening)).split(/\n\}\)?;?\n/)[0];
      return [...body.matchAll(/^ {2}(\w+)\??:/gm)].map((m) => m[1]).sort();
    };
    const sent = fields("../../../extension/src/types.ts", /interface CapturePayload \{/);
    expect(sent.length).toBeGreaterThan(5);
    expect(fields("../../src/ingest/captureIngest.ts", /const payloadSchema = z\.object/)).toEqual(sent);
  });
});
