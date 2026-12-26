import { randomBytes } from "node:crypto";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { runAiPreview } from "../../src/analysis/ai/aiPreviewScope.js";
import { AnonControlStore } from "../../src/analysis/anonControl.js";
import { keyRowMasker, textKeyLines } from "../../src/analysis/keyRows.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import type { AIProvider, AnalyzeRequest, AnalyzeResult } from "../../src/providers/provider.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { BEGIN_LINE, END_LINE, keyLine, printedKey, type PrintedKey } from "../helpers/keyRowFixtures.js";

// #4284: the lines of a shipped key in text the AI reads before (or without) any row of the case.

const syslog = (lines: readonly string[]): string[] =>
  lines.map((l, i) => `Jan  1 10:00:${String(i % 60).padStart(2, "0")} host-a app[7]: ${l}`);
const csv = (lines: readonly string[]): string =>
  ["time,host,message,level", ...lines.map((l) => `2026-01-01T10:00:00Z,host-a,${l},info`)].join("\n");
const secrets = (key: PrintedKey): string[] => [...key.full, key.last];
const noEnd = (key: PrintedKey): string[] => key.lines.filter((l) => l !== END_LINE);

function expectHidden(out: string, keys: readonly PrintedKey[]): void {
  expect(out).toContain("[REDACTED_SECRET]");
  expect(keys.flatMap(secrets).filter((line) => out.includes(line))).toEqual([]);
}

describe("textKeyLines", () => {
  const hide = (text: string): string => keyRowMasker([], textKeyLines(text))?.(text) ?? text;

  it("reads prefixed lines with no END, the short last line included", () => {
    const key = printedKey();
    expectHidden(hide(syslog(noEnd(key)).join("\n")), [key]);
  });

  it("reads the short line before a trailing CSV column", () => {
    const key = printedKey();
    expectHidden(hide(csv(noEnd(key))), [key]);
  });

  it("leaves a certificate, a public key and later base64 readable", () => {
    const key = printedKey();
    const cert = keyLine(64);
    const pub = keyLine(64);
    const later = keyLine(64);
    const dashes = "-".repeat(5);
    const other = (what: string, line: string) => [
      `${dashes}BEGIN ${what}${dashes}`,
      line,
      `${dashes}END ${what}${dashes}`,
    ];
    const afterEnd = hide(syslog([cert, ...key.lines, later]).join("\n"));
    expectHidden(afterEnd, [key]);
    expect(afterEnd).toContain(cert);
    expect(afterEnd).toContain(later);
    const noEndKey = hide(
      syslog([...noEnd(key), ...other("CERTIFICATE", cert), ...other("PUBLIC KEY", pub)]).join("\n"),
    );
    expect(noEndKey).toContain(cert);
    expect(noEndKey).toContain(pub);
  });

  it("finds nothing without the BEGIN line", () => {
    expect(textKeyLines(syslog([keyLine(64), keyLine(64), END_LINE]).join("\n"))).toEqual([]);
  });

  it("stops after a long run of lines that hold no key line", () => {
    const far = keyLine(64);
    const text = [BEGIN_LINE, keyLine(64), ...Array.from({ length: 60 }, () => "idle"), far].join("\n");
    expect(textKeyLines(text)).not.toContain(far);
  });
});

describe("a piece of a key line that a cut leaves (#4287)", () => {
  const masker = (lines: readonly string[]) => keyRowMasker([], lines) ?? ((text: string) => text);
  /** A key line of which the first 19 characters can be a cut piece. */
  const cutLine = (): string => {
    for (;;) {
      const line = keyLine(64);
      const piece = line.slice(0, 19);
      if (/[a-z]/.test(piece) && /[A-Z]/.test(piece) && /[0-9]/.test(piece)) return line;
    }
  };
  const openKey = (...after: string[]): string => syslog([BEGIN_LINE, keyLine(64), ...after]).join("\n");

  it("hides the start and the end of a known line from 16 characters", () => {
    const line = keyLine(64);
    const hide = masker([line]);
    expect(hide(`a ${line.slice(0, 16)} …`)).toBe("a [REDACTED_SECRET] …");
    expect(hide(`… ${line.slice(-16)} b`)).toBe("… [REDACTED_SECRET] b");
    const short = `a ${line.slice(0, 15)} … ${line.slice(-15)}`;
    expect(hide(short)).toBe(short);
  });

  it("finds the piece among lines that start and end alike", () => {
    const header = keyLine(30);
    const lines = [0, 1].map(() => `${header}${keyLine(34)}`);
    const tails = [0, 1].map(() => `${keyLine(34)}${header}`);
    const hide = masker([...lines, ...tails]);
    for (const line of lines) expect(hide(line.slice(0, 50))).toBe("[REDACTED_SECRET]");
    for (const line of tails) expect(hide(line.slice(-50))).toBe("[REDACTED_SECRET]");
  });

  it("leaves a run that only shares characters, a hash, other base64 and a path readable", () => {
    const line = keyLine(64);
    const text = [
      `${line.slice(0, 20)}${keyLine(20)}`,
      `${keyLine(20)}${line.slice(-20)}`,
      line.slice(10, 40),
      randomBytes(32).toString("hex"),
      keyLine(40),
      "/usr/local/share/applications/thing",
    ].join(" ");
    expect(masker([line])(text)).toBe(text);
  });

  it("reads the piece at the end of a text that ends inside a key", () => {
    const piece = cutLine().slice(0, 19);
    const text = openKey(piece);
    expect(textKeyLines(text)).toContain(piece);
    expect(textKeyLines(`${text}\r\n\n`)).toContain(piece);
  });

  it("takes no run outside an open key, away from its lines, or inside the text", () => {
    const piece = cutLine().slice(0, 19);
    const texts = [
      syslog([piece]).join("\n"),
      openKey(END_LINE, piece),
      openKey("idle", piece),
      openKey(`${piece} and more`),
      syslog([BEGIN_LINE, piece]).join("\n"),
      openKey(piece.slice(0, 15)),
    ];
    for (const text of texts) {
      expect(textKeyLines(text).filter((l) => piece.startsWith(l))).toEqual([]);
    }
  });
});

class Capture implements AIProvider {
  name = "capturing";
  model = "test";
  readonly requests: AnalyzeRequest[] = [];
  async analyze(req: AnalyzeRequest): Promise<AnalyzeResult> {
    this.requests.push(req);
    return {
      rawText: JSON.stringify({
        findings: [],
        iocs: [],
        forensicEvents: [],
        mitreTechniques: [],
        attackerPath: "",
        summary: "",
        threadsOpened: [],
        threadsClosed: [],
        timelineNote: "",
      }),
    };
  }
}

async function harness(redactSecrets = true) {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-key-rows-text-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const anonStore = new AnonControlStore(cases);
  await anonStore.save("c1", { ...(await anonStore.load("c1")), enabled: true, redactSecrets });
  const provider = new Capture();
  const pipeline = new AnalysisPipeline({
    provider,
    synthesisProvider: provider,
    stateStore,
    anonStore,
    imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
  });
  // The whole request, so the clear key lines the masker was handed cannot ride along either.
  const sent = (): string => {
    for (const r of provider.requests) expect(r).not.toHaveProperty("maskKeyLines");
    return JSON.stringify(provider.requests);
  };
  return { pipeline, provider, stateStore, sent };
}

const opts = { label: "app.log", idPrefix: "m1", importedAt: "2026-01-01T12:00:00Z" };

describe("key lines in a file the AI reads during an import (#4284)", () => {
  it("log read: no END line", async () => {
    const key = printedKey();
    const h = await harness();
    await h.pipeline.analyzeLog("c1", syslog(noEnd(key)).join("\n"), opts);
    expectHidden(h.sent(), [key]);
  });

  it("log read: two keys, split over batches", async () => {
    const keys = [printedKey(), printedKey()];
    const h = await harness();
    const text = syslog(keys.flatMap((k) => k.lines)).join("\n");
    await h.pipeline.analyzeLog("c1", text, { ...opts, patternsPerBatch: 2 });
    expect(h.provider.requests.length).toBeGreaterThan(1);
    expectHidden(h.sent(), keys);
  });

  it("CSV read: no END line", async () => {
    const key = printedKey();
    const h = await harness();
    await h.pipeline.analyzeCsv("c1", csv(noEnd(key)), opts);
    expectHidden(h.sent(), [key]);
  });

  it("CSV read: a complete key longer than one batch", async () => {
    const key = printedKey(48);
    const h = await harness();
    await h.pipeline.analyzeCsv("c1", csv(key.lines), opts);
    expect(h.provider.requests.length).toBeGreaterThan(1);
    expectHidden(h.sent(), [key]);
  });

  it("the preview shows the same masked prompt", async () => {
    const key = printedKey();
    const h = await harness();
    const res = await runAiPreview(() => h.pipeline.analyzeCsv("c1", csv(noEnd(key)), opts));
    expect(res.outcome).toBe("captured");
    if (res.outcome !== "captured") return;
    expectHidden(res.call.maskedPrompt, [key]);
  });

  it("changes nothing with secret redaction off", async () => {
    const key = printedKey();
    const h = await harness(false);
    await h.pipeline.analyzeCsv("c1", csv(noEnd(key)), opts);
    for (const line of secrets(key)) expect(h.sent()).toContain(line);
  });
});
