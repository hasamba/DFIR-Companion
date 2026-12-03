import { describe, it, expect } from "vitest";
import { scopeCollectVql } from "../../src/analysis/collectDirectiveScope.js";

// #3312: a collect request's UTC window must reach the single-host collection AT THE SOURCE, through
// the artifact's own date parameters — and the result must say exactly which bounds were applied.

const WINDOW = { start: "2026-11-02T08:00:00.000Z", end: "2026-11-02T18:00:00.000Z" };
const evtx = {
  vql: "SELECT * FROM Artifact.Windows.EventLogs.Evtx()",
  artifact: "Windows.EventLogs.Evtx",
};
const defs = (params: { name: string; type?: string }[]) => [{ name: evtx.artifact, parameters: params }];

describe("scopeCollectVql (#3312)", () => {
  it("passes both bounds as artifact arguments when the artifact takes a start and an end", () => {
    const r = scopeCollectVql(
      evtx,
      WINDOW,
      defs([
        { name: "EvtxGlob" },
        { name: "DateAfter", type: "timestamp" },
        { name: "DateBefore", type: "timestamp" },
      ]),
    );
    expect(r.kind).toBe("full");
    expect(r.vql).toBe(
      'SELECT * FROM Artifact.Windows.EventLogs.Evtx(DateAfter="2026-11-02T08:00:00.000Z", DateBefore="2026-11-02T18:00:00.000Z")',
    );
    expect(r.effective).toEqual(WINDOW);
  });

  it("reports only the bound it applied when the artifact takes just one (partial, never the whole interval)", () => {
    const r = scopeCollectVql(evtx, WINDOW, defs([{ name: "DateBefore", type: "timestamp" }]));
    expect(r.kind).toBe("partial");
    expect(r.effective).toEqual({ end: WINDOW.end });
    expect(r.vql).toBe(
      'SELECT * FROM Artifact.Windows.EventLogs.Evtx(DateBefore="2026-11-02T18:00:00.000Z")',
    );
  });

  it("applies nothing when the artifact has no date parameter", () => {
    const r = scopeCollectVql(evtx, WINDOW, defs([{ name: "EvtxGlob" }]));
    expect(r.kind).toBe("none");
    expect(r.vql).toBe(evtx.vql);
    expect(r.effective).toEqual({});
    expect(r.reason).toMatch(/no time range/i);
  });

  it("applies nothing when the server has no definition for the artifact", () => {
    const r = scopeCollectVql(evtx, WINDOW, []);
    expect(r.kind).toBe("none");
  });

  it("never rewrites VQL that is not the plain parameterless artifact call", () => {
    const custom = {
      vql: "SELECT * FROM Artifact.Windows.EventLogs.Evtx(EvtxGlob='x')",
      artifact: evtx.artifact,
    };
    const r = scopeCollectVql(custom, WINDOW, defs([{ name: "DateAfter", type: "timestamp" }]));
    expect(r.kind).toBe("none");
    expect(r.vql).toBe(custom.vql);
  });

  it("skips a parameter name that is not a plain identifier", () => {
    const r = scopeCollectVql(
      evtx,
      WINDOW,
      defs([
        { name: 'Date"After', type: "timestamp" },
        { name: "DateBefore", type: "timestamp" },
      ]),
    );
    expect(r.kind).toBe("partial");
    expect(r.vql).not.toContain('Date"After');
    expect(r.effective).toEqual({ end: WINDOW.end });
  });

  it("never treats a timeout parameter as a time bound (StartTimeout / SendTimeout)", () => {
    const r = scopeCollectVql(
      evtx,
      WINDOW,
      defs([
        { name: "StartTimeout", type: "string" },
        { name: "SendTimeout", type: "string" },
      ]),
    );
    expect(r.kind).toBe("none");
    expect(r.vql).toBe(evtx.vql);
  });
  it("uses the real date parameter when a timeout is declared ahead of it (#3322)", () => {
    const r = scopeCollectVql(
      evtx,
      WINDOW,
      defs([{ name: "StartTimeout" }, { name: "StartDate" }, { name: "DateBefore", type: "timestamp" }]),
    );
    expect(r.kind).toBe("full");
    expect(r.vql).toBe(
      'SELECT * FROM Artifact.Windows.EventLogs.Evtx(StartDate="2026-11-02T08:00:00.000Z", DateBefore="2026-11-02T18:00:00.000Z")',
    );
    expect(r.effective).toEqual(WINDOW);
  });
  it("stays partial when the only end-looking parameter is a flag (SendUpdates) (#3322)", () => {
    const r = scopeCollectVql(
      evtx,
      WINDOW,
      defs([{ name: "StartDate" }, { name: "EndTime" }, { name: "SendUpdates", type: "bool" }]),
    );
    expect(r.kind).toBe("partial");
    expect(r.vql).toBe('SELECT * FROM Artifact.Windows.EventLogs.Evtx(StartDate="2026-11-02T08:00:00.000Z")');
    expect(r.effective).toEqual({ start: WINDOW.start });
  });
});
