/** How long an arrival waits for the next one, in milliseconds. */
export declare const REDRAW_QUIET_MS: number;
/** The longest any redraw is held back, in milliseconds. */
export declare const REDRAW_MAX_WAIT_MS: number;

/** One full redraw for a burst of arrivals while a case opens; immediate at any other time. */
export declare function createRedrawCoalescer(): {
  /** A case starts opening: drop what waits for the old one, and start sharing redraws. */
  open(): void;
  /** The load was cancelled: drop what waits, and stop sharing. */
  close(): void;
  /** The panels are in: later requests draw at once; one already waiting still runs. */
  settled(): void;
  /** A full redraw just ran, so a waiting one has nothing left to show. */
  painted(): void;
  /** `part` names a panel repainted on its own; left out, `draw` is a full redraw, which covers them. */
  request(draw: () => void, part?: "iocs" | "timeline"): void;
};
