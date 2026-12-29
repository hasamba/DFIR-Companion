// Which full redraws run while a case opens. Imported by js/case-load-progress.js, which knows when a
// case starts opening and when its panels have settled; pages reach it through window.renderSoon().

/** How long an arrival waits for the next one, and the longest any redraw is held back. */
export const REDRAW_QUIET_MS = 100;
export const REDRAW_MAX_WAIT_MS = 400;

const WHOLE_PAGE = "page";

/**
 * One full redraw for a burst of arrivals while a case opens.
 *
 * Tags, comments, pins, false positives and the other side lists each redraw the whole page when they
 * land. On a large case they land one behind the other, and each redraw blocks the page. `request`
 * waits for a short gap in the arrivals instead, never longer than the cap: a list that fails or
 * never answers must not hold back the ones that came.
 *
 * Only between `open()` and `settled()`. The same loaders run after an analyst's own change, and that
 * redraw stays immediate. A list that changes only the IOC list or the timeline asks for that `part`: a
 * part is repainted once per burst, and not at all when a full redraw is waiting beside it, because
 * the full redraw paints both from the same data. `painted()` says a full redraw just ran, so a waiting one has nothing left
 * to show. Timers, not animation frames: a hidden tab runs no frames.
 */
export function createRedrawCoalescer() {
  let opening = false;
  let waiting = null; // { draws: Map(part -> draw), since, timer }

  const drop = () => {
    if (waiting) clearTimeout(waiting.timer);
    waiting = null;
  };

  const run = (draw) => {
    try {
      draw();
    } catch (err) {
      console.error("dashboard redraw failed", err); // its loader's own catch used to contain this
    }
  };

  const flush = () => {
    const { draws } = waiting;
    waiting = null;
    if (draws.has(WHOLE_PAGE)) run(draws.get(WHOLE_PAGE));
    else draws.forEach(run);
  };

  return {
    open() {
      drop();
      opening = true;
    },
    close() {
      drop();
      opening = false;
    },
    settled() {
      opening = false;
    },
    painted: drop,
    request(draw, part = WHOLE_PAGE) {
      if (!opening && !waiting) return void draw();
      const now = Date.now();
      const since = waiting ? waiting.since : now;
      const draws = new Map(waiting ? waiting.draws : []).set(part, draw);
      drop();
      const wait = Math.max(0, Math.min(REDRAW_QUIET_MS, since + REDRAW_MAX_WAIT_MS - now));
      waiting = { draws, since, timer: setTimeout(flush, wait) };
    },
  };
}
