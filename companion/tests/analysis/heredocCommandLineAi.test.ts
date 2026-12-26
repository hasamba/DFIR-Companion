import { createHash } from "node:crypto";
import { mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { AnonControlStore } from "../../src/analysis/anonControl.js";
import { searchSuperTimeline } from "../../src/analysis/ai/watson/superTimelineSearch.js";
import { analyzeRestored } from "../../src/analysis/ai/providerCall.js";
import { parseShellHistoryFile } from "../../src/analysis/bashHistoryImport.js";
import { parseOsqueryLog } from "../../src/analysis/osqueryImport.js";
import { AnalysisPipeline } from "../../src/analysis/pipeline.js";
import type { SiemEvent } from "../../src/analysis/siemImport.js";
import { StateStore } from "../../src/analysis/stateStore.js";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import { redactSecretText } from "../../src/analysis/anonSecrets.js";
import { groupMemberLines } from "../../src/analysis/synthGroupMembers.js";
import { parseVelociraptorJson } from "../../src/analysis/velociraptorImport.js";
import type { Logger } from "../../src/logging/logger.js";
import type { AIProvider, AnalyzeRequest, AnalyzeResult } from "../../src/providers/provider.js";
import { CaseStore } from "../../src/storage/caseStore.js";
import { leak } from "./cutMaskingFixtures.js";
import { ctxOf, readerOf, sup } from "./watson/superSearchFixtures.js";

// #4290: the stored full command of a labelled password line reaches the AI too. Every value is made up.

const noise = (n: number): string =>
  Array.from({ length: Math.ceil(n / 64) }, (_, i) =>
    createHash("sha256").update(`made-up ${i}`).digest("hex"),
  )
    .join("")
    .slice(0, n);
const CRYPT = ["", "6", "rounds=656000", noise(16), noise(86).toUpperCase()].join("$");
const USER = "svc_backup_agent01";
const HISTORY = ["", "home", "demo", ".bash_history"].join("/");
const LONG = ["Zk9!", noise(696)].join("");
const LABEL = "[input of chpasswd <<EOF] ";

type Parse = (lines: string[]) => SiemEvent[];
const IMPORTERS: Record<string, Parse> = {
  osquery: (lines) =>
    parseOsqueryLog(
      lines
        .map((command, i) =>
          JSON.stringify({
            name: "shell_history",
            hostIdentifier: "h1.example",
            action: "added",
            unixTime: 1767261600 + i,
            columns: { username: "demo", history_file: HISTORY, command },
          }),
        )
        .join("\n"),
    ).events,
  Velociraptor: (lines) =>
    parseVelociraptorJson(
      JSON.stringify(
        lines.map((Line) => ({
          _Source: "Linux.Sys.BashHistory",
          OSPath: HISTORY,
          Line,
          Fqdn: "h1.example",
        })),
      ),
    ).events,
  history: (lines) => parseShellHistoryFile(lines.join("\n"), { user: "demo" }).events,
};

/** The imported rows of a here-document, raised so that synthesis reads them. */
function forensic(parse: Parse, value: string): ForensicEvent[] {
  return parse(["chpasswd -e <<EOF", `${USER}:${value}`, "EOF"]).map((m, i) => ({
    ...m,
    id: `h${i}`,
    timestamp: m.timestamp || `2026-01-01T10:00:0${i}Z`,
    severity: "High",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
  }));
}

class Capture implements AIProvider {
  readonly name = "capturing";
  readonly model = "test";
  readonly requests: AnalyzeRequest[] = [];
  async analyze(req: AnalyzeRequest): Promise<AnalyzeResult> {
    this.requests.push(req);
    return { rawText: JSON.stringify({ findings: [], summary: "s" }) };
  }
}

const log: Logger = {
  debug: () => undefined,
  info: () => undefined,
  warn: () => undefined,
  error: () => undefined,
  getLevel: () => "debug",
  setLevel: () => undefined,
  close: async () => undefined,
};

async function harness(events: ForensicEvent[]) {
  const cases = new CaseStore(await mkdtemp(join(tmpdir(), "dfir-heredoc-ai-")));
  await cases.createCase({ caseId: "c1", name: "n", investigator: "i", aiProvider: null });
  const stateStore = new StateStore(cases);
  const state = { ...emptyState("c1"), forensicTimeline: events };
  await stateStore.save(state);
  const anonStore = new AnonControlStore(cases);
  await anonStore.save("c1", { ...(await anonStore.load("c1")), enabled: true });
  const provider = new Capture();
  const pipeline = new AnalysisPipeline({
    provider,
    synthesisProvider: provider,
    stateStore,
    anonStore,
    imageLoader: async () => ({ base64: "", mimeType: "image/webp" }),
  });
  return { pipeline, provider, anonStore, state };
}

const sent = (provider: Capture): string => provider.requests.map((r) => r.userPrompt).join("\n");

describe.each(Object.entries(IMPORTERS))("a labelled password line from %s (#4290)", (_name, parse) => {
  it.each([
    ["a crypt hash", CRYPT],
    ["a 700-character value", LONG],
  ])("keeps %s out of the synthesis request", async (_what, value) => {
    const events = forensic(parse, value);
    const h = await harness(events);
    await h.pipeline.synthesize("c1", { force: true });
    expect(sent(h.provider)).toContain("[REDACTED_SECRET]");
    expect(leak(sent(h.provider), value)).toBe("");
  });

  it.each([
    ["a crypt hash", CRYPT],
    ["a 700-character value", LONG],
  ])("keeps %s out of Watson's super-timeline request", async (_what, value) => {
    const events = forensic(parse, value);
    const h = await harness([]);
    const gate = { log, opts: { anonStore: h.anonStore } };
    const out = await searchSuperTimeline(
      ctxOf({}, { anonStore: h.anonStore }),
      readerOf(events),
      "c1",
      h.state,
      sup({ text: USER }),
    );
    expect(out.shown.length).toBeGreaterThan(0);
    await analyzeRestored(gate, "c1", h.state, h.provider, {
      systemPrompt: "s",
      userPrompt: out.excerpt.text,
      images: [],
    });
    expect(sent(h.provider)).toContain("[REDACTED_SECRET]");
    expect(leak(sent(h.provider), value)).toBe("");
  });

  it.each([
    ["a crypt hash", CRYPT],
    ["a 700-character value", LONG],
  ])("keeps %s out of a group's member lines", (_what, value) => {
    const events = forensic(parse, value);
    const hit = events.find((e) => e.description.includes(LABEL))!;
    const first = { ...hit, id: "first", commandLine: "id -u" };
    const { lines } = groupMemberLines([first, hit]);
    // A short line has no stored copy, so a row with no command in its description gets no line.
    expect(lines.length).toBe(hit.commandLine ? 1 : 0);
    expect(leak(redactSecretText(lines.join("\n")), value)).toBe("");
  });

  it("stores the whole line, and a copy only behind the label", () => {
    for (const value of [CRYPT, LONG]) {
      const hit = forensic(parse, value).find((e) => e.description.includes(LABEL))!;
      if (value === CRYPT) {
        expect(hit.description).toContain(`${LABEL}${USER}:${value}`);
        expect(hit.commandLine).toBeUndefined();
      } else {
        expect(hit.commandLine).toBe(`${LABEL}${USER}:${value}`);
      }
    }
  });

  it("leaves a long line with no label as it was", () => {
    const plain = `echo ${LONG}`;
    const [hit] = parse([plain]);
    expect(hit.commandLine).toBe(plain);
    expect(hit.description).not.toContain(plain);
  });
});
