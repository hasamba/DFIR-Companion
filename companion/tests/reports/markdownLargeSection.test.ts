import { describe, it, expect, vi } from "vitest";
import { emptyState, type ForensicEvent } from "../../src/analysis/stateTypes.js";
import type { SharedHostLink } from "../../src/analysis/sharedHostLinks.js";
import type { AiAgentReport, AiAgentReportHit } from "../../src/analysis/aiAgentReportTypes.js";
import type { AiAgentRun } from "../../src/analysis/aiAgentRunStore.js";

// #3643: the Markdown report appended the shared-host links section with `lines.push(...section)`,
// which passes every line as a call argument and overflows the stack past ~120k lines — the same
// failure #3633 fixed in the Word mapper. Every report format renders this Markdown first. Building
// that many real links is far too slow for a unit test, so the link builder is mocked. Content here
// is generated, never case data.

const BIG = 200_000;

const syntheticLinks = (): SharedHostLink[] =>
  Array.from({ length: BIG }, (_, i) => ({
    id: `shared:binary:${i}`,
    actor: `tool-${i}.exe`,
    actorKind: "binary" as const,
    hostIds: ["host:ws-a", "host:ws-b"],
    hosts: ["WS-A", "WS-B"],
    confidence: "high" as const,
    firstSeen: "2026-05-20T10:00:00Z",
    lastSeen: "2026-05-20T10:05:00Z",
    eventIds: [`a${i}`, `b${i}`],
  }));

vi.mock("../../src/analysis/sharedHostLinks.js", async (orig) => ({
  ...(await orig<typeof import("../../src/analysis/sharedHostLinks.js")>()),
  buildSharedHostLinks: () => syntheticLinks(),
}));

const { renderMarkdownReport } = await import("../../src/reports/markdown.js");
const { aiAgentReportMarkdown } = await import("../../src/reports/aiAgentReportExport.js");

function ev(p: Partial<ForensicEvent> & { id: string }): ForensicEvent {
  return {
    timestamp: "2026-05-20T08:00:00Z",
    description: "",
    severity: "High",
    mitreTechniques: [],
    relatedFindingIds: [],
    sourceScreenshots: [],
    ...p,
  };
}

const logonFrom = (id: string, source: string, target: string, timestamp: string) =>
  ev({
    id,
    asset: target,
    timestamp,
    description: `Windows Security Successful logon (EID 4624) - CORP\\ops - LogonType=3 - WorkstationName=${source} @ ${target} [Network]`,
  });

// A small graph with at least one edge, so the chain-of-evidence section does not return early.
function state() {
  const s = emptyState("c1");
  s.forensicTimeline.push(
    ev({ id: "s0", asset: "HOST-SRC", description: "PsExec.exe started" }),
    logonFrom("la", "HOST-SRC", "HOST-A", "2026-05-20T09:00:00Z"),
    logonFrom("lb", "HOST-SRC", "HOST-B", "2026-05-20T09:30:00Z"),
  );
  return s;
}

describe("Markdown report with a very large shared-host links section (#3643)", () => {
  it("renders every shared link without overflowing the call stack", () => {
    let md = "";
    expect(() => {
      md = renderMarkdownReport(state());
    }).not.toThrow();
    expect(md).toContain("**Hosts that share a binary or account**");
    expect(md).toContain("| WS-A, WS-B | tool-0.exe | binary |");
    expect(md).toContain(`| WS-A, WS-B | tool-${BIG - 1}.exe | binary |`);
  }, 120_000);
});

function hit(i: number): AiAgentReportHit {
  return {
    host: "WS-1",
    clientId: "C.1",
    rule: `Rule ${i}`,
    family: "yara",
    ruleFile: "r.yar",
    author: "synthetic",
    link: "https://example.invalid/rule",
    atlas: "",
    scope: "agent-home",
    severity: "High",
    selfScan: false,
    path: `C:\\Users\\dev\\.claude\\file-${i}.json`,
    sha256: "a".repeat(64),
    preservedSha256: "b".repeat(64),
    hashCheck: "differs",
    time: "2026-11-19T09:00:00Z",
    timeBasis: "mtime",
    timeLabel: "",
    scanTime: "2026-11-19T10:00:00Z",
    snippet: `snippet ${i}`,
    preserved: "uploaded",
  };
}

describe("AI agent run report download with a very large hits table (#3643)", () => {
  it("lists every hit without overflowing the call stack", () => {
    const report: AiAgentReport = {
      builtAt: "2026-11-19T11:00:00Z",
      ruleSetVersion: "rules-1",
      endpoints: [],
      hits: Array.from({ length: BIG }, (_, i) => hit(i)),
      sigmaRules: [],
      notRun: [],
      unreadableRows: 0,
      provisionalGrades: true,
    };
    const run: AiAgentRun = {
      runId: "aar-00000000-0000-0000-0000-000000000001",
      huntId: "H.CASE",
      launchedAt: "2026-11-19T10:00:00Z",
      endpoints: [{ clientId: "C.1", hostname: "WS-1" }],
      failedEndpoints: [],
      skippedEndpoints: [],
      scopes: ["agent-home"],
      uploadMaxBytes: 1,
      ruleSetVersion: "rules-1",
      artifacts: [],
      preserved: true,
      warnings: [],
      sensitive: true,
      report,
    };
    let md = "";
    expect(() => {
      md = aiAgentReportMarkdown(run);
    }).not.toThrow();
    expect(md).toContain("file-0.json");
    expect(md).toContain(`file-${BIG - 1}.json`);
  }, 120_000);
});
