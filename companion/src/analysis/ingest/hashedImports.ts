// Every whole-file importer, with the file's hash put on the rows its parser left without one. A
// parser that stamps its own hash (of the text it read) keeps it.

import { sourceArtifactHash } from "../canonicalArtifactHash.js";
import { scopedUploadHash } from "../importRecordPlaces.js";
import type { mergeDelta } from "../stateMerge.js";
import type { ImportContext } from "./importContext.js";
import * as importers from "./index.js";

type Delta = Parameters<typeof mergeDelta>[1];

function stamp(delta: Delta, hash: () => string): Delta {
  return {
    ...delta,
    forensicEvents: delta.forensicEvents?.map((e) =>
      !e.canonical || e.canonical.evidence.sourceArtifactHash
        ? e
        : {
            ...e,
            canonical: {
              ...e.canonical,
              evidence: { ...e.canonical.evidence, sourceArtifactHash: hash() },
            },
          },
    ),
  };
}

/** `ctx`, with both merge doors stamping. Delegates everything else to the real context. */
function hashing(ctx: ImportContext, text: string): ImportContext {
  let known = "";
  const hash = (): string => (known ||= scopedUploadHash() ?? sourceArtifactHash(text));
  const into = ctx.mergeIntoCase;
  return Object.create(ctx, {
    mergeWithAliases: {
      value: (...[state, delta, window]: Parameters<ImportContext["mergeWithAliases"]>) =>
        ctx.mergeWithAliases(state, stamp(delta, hash), window),
    },
    ...(into
      ? {
          mergeIntoCase: {
            value: (...[caseId, delta, window, hooks]: Parameters<typeof into>) =>
              into.call(ctx, caseId, stamp(delta, hash), window, hooks),
          },
        }
      : {}),
  }) as ImportContext;
}

type Importer = (ctx: ImportContext, caseId: string, text: unknown, ...rest: unknown[]) => unknown;

const stamped =
  (run: Importer): Importer =>
  (ctx, caseId, text, ...rest) =>
    // The third argument is the file's text, or bytes or an object: those are left alone.
    run(typeof text === "string" && text ? hashing(ctx, text) : ctx, caseId, text, ...rest);

export const hashedImports = Object.fromEntries(
  Object.entries(importers).map(([name, value]) => [
    name,
    /^import\w+(?<!File|CollectionSummary)$/.test(name) ? stamped(value as unknown as Importer) : value,
  ]),
) as unknown as typeof importers;
