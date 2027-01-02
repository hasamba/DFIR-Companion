import type { IOC } from "./stateTypes.js";

/** Every IOC type, for the places that read one from outside: a rule or entry must accept them all. */
export const IOC_TYPES = [
  "ip",
  "domain",
  "hash",
  "file",
  "process",
  "url",
  "sid",
  "other",
] as const satisfies readonly IOC["type"][];
