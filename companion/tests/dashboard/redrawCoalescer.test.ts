// Opening a case used to redraw the whole page once per side list that arrived (false positives,
// confidence, comments, tags, pins, workflow, outcome, KEV): 9 full redraws, ~340 ms each on a
// 40,000-event case. The coalescer turns a burst of arrivals into one redraw while a case is
// opening, and is out of the way the rest of the time.
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  createRedrawCoalescer,
  REDRAW_MAX_WAIT_MS,
  REDRAW_QUIET_MS,
} from "../../../public/js/redraw-coalescer.js";

beforeEach(() => void vi.useFakeTimers());
afterEach(() => void vi.useRealTimers());

function opening() {
  const c = createRedrawCoalescer();
  const draw = vi.fn();
  c.open();
  return { c, draw };
}

describe("createRedrawCoalescer", () => {
  it("draws at once when no case is opening", () => {
    const c = createRedrawCoalescer();
    const draw = vi.fn();
    c.request(draw);
    expect(draw).toHaveBeenCalledTimes(1);
  });

  it("turns a burst of arrivals into one redraw, after the last of them", () => {
    const { c, draw } = opening();
    for (let i = 0; i < 4; i++) {
      c.request(draw);
      vi.advanceTimersByTime(REDRAW_QUIET_MS - 1);
    }
    expect(draw).not.toHaveBeenCalled();
    vi.advanceTimersByTime(1);
    expect(draw).toHaveBeenCalledTimes(1);
    vi.advanceTimersByTime(10_000);
    expect(draw).toHaveBeenCalledTimes(1);
  });

  it("never holds a redraw longer than the cap, however long the arrivals go on", () => {
    const { c, draw } = opening();
    for (let t = 0; t < REDRAW_MAX_WAIT_MS; t += 50) {
      c.request(draw);
      vi.advanceTimersByTime(50);
    }
    expect(draw).toHaveBeenCalledTimes(1);
  });

  it("draws again for a list that arrives after the redraw", () => {
    const { c, draw } = opening();
    c.request(draw);
    vi.advanceTimersByTime(REDRAW_QUIET_MS);
    c.request(draw);
    vi.advanceTimersByTime(REDRAW_QUIET_MS);
    expect(draw).toHaveBeenCalledTimes(2);
  });

  it("drops the waiting redraw when the page was redrawn meanwhile", () => {
    const { c, draw } = opening();
    c.request(draw);
    c.painted();
    vi.advanceTimersByTime(10_000);
    expect(draw).not.toHaveBeenCalled();
  });

  it("drops the waiting redraw on a case switch or a cancelled load", () => {
    const { c, draw } = opening();
    c.request(draw);
    c.open();
    vi.advanceTimersByTime(10_000);
    c.request(draw);
    c.close();
    vi.advanceTimersByTime(10_000);
    expect(draw).not.toHaveBeenCalled();
  });

  it("keeps the waiting redraw when the panels settle, then draws at once again", () => {
    const { c, draw } = opening();
    c.request(draw);
    c.settled();
    expect(draw).not.toHaveBeenCalled();
    vi.advanceTimersByTime(REDRAW_QUIET_MS);
    expect(draw).toHaveBeenCalledTimes(1);
    c.request(draw);
    expect(draw).toHaveBeenCalledTimes(2);
  });

  it("contains a redraw that throws and stays usable", () => {
    const { c, draw } = opening();
    const error = vi.spyOn(console, "error").mockImplementation(() => {});
    c.request(() => {
      throw new Error("boom");
    });
    expect(() => vi.advanceTimersByTime(REDRAW_QUIET_MS)).not.toThrow();
    expect(error).toHaveBeenCalledTimes(1);
    error.mockRestore();
    c.request(draw);
    vi.advanceTimersByTime(REDRAW_QUIET_MS);
    expect(draw).toHaveBeenCalledTimes(1);
  });
});

describe("window.renderSoon", () => {
  const src = readFileSync(new URL("../../../public/js/dashboard-render.js", import.meta.url), "utf8");
  // render() itself needs the whole page; stop it at its first act, where it stores the state.
  function page(api?: object) {
    let state: unknown = { id: "old" };
    const drawn: unknown[] = [];
    const win: Record<string, unknown> = { DfirCaseLoadProgress: api };
    const DfirState = {
      lastState: () => state,
      setLastState: (s: unknown) => {
        drawn.push(s);
        throw new Error("drawn");
      },
    };
    runInNewContext(src, { window: win, document: {}, DfirState, activeCaseId: "C1" });
    return { renderSoon: win.renderSoon as () => void, drawn, setState: (s: unknown) => (state = s) };
  }

  it("draws the state held when the redraw runs, not the one held when it was asked for", () => {
    let run = () => {};
    const p = page({ redrawSoon: (draw: () => void) => (run = draw), redrawPainted: () => {} });
    p.renderSoon();
    expect(p.drawn).toEqual([]);
    p.setState({ id: "new" });
    expect(run).toThrow("drawn");
    expect(p.drawn).toEqual([{ id: "new" }]);
  });

  it("does nothing before the first state arrived", () => {
    const redrawSoon = vi.fn();
    const p = page({ redrawSoon });
    p.setState(null);
    p.renderSoon();
    expect(redrawSoon).not.toHaveBeenCalled();
  });

  it("draws at once when the progress module is missing", () => {
    const p = page();
    expect(p.renderSoon).toThrow("drawn");
  });
});
