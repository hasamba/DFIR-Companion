import { createHash } from "node:crypto";
import type { CanonicalEventEnvelope } from "./canonicalEvent.js";

// Moved out of canonicalEvent.ts unchanged, which re-exports both (#3598).

export function sourceArtifactHash(text: string): string {
  return `sha256:${createHash("sha256").update(text).digest("hex")}`;
}

export function stampSourceArtifactHash<T extends { canonical?: CanonicalEventEnvelope }>(
  events: readonly T[],
  text: string,
  hash = sourceArtifactHash(text), // precomputed by a streamed import that never held the text (#2823)
): T[] {
  return events.map((event) =>
    event.canonical
      ? {
          ...event,
          canonical: {
            ...event.canonical,
            evidence: { ...event.canonical.evidence, sourceArtifactHash: hash },
          },
        }
      : { ...event },
  );
}
