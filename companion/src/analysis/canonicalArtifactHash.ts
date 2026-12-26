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

/**
 * A parse result with the hash of the text it was parsed from on every row that has an envelope
 * (#4228). An empty `text` means the caller handed over records and held no text (the streamed
 * imports): the result stays as it is, never stamped with the hash of the empty string.
 */
export function withSourceArtifactHash<
  R extends { events: readonly { canonical?: CanonicalEventEnvelope }[] },
>(result: R, text: string): R {
  return text ? { ...result, events: stampSourceArtifactHash(result.events, text) } : result;
}
