// The importers whose parsers stamp no file hash, with the hash put on their rows here. Named one by
// one: every row of these comes from the one file. Another importer can make a row that rests on
// several uploads, which must name none (#4214).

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

const UNSTAMPED: ReadonlySet<string> = new Set(
  "AzureTraffic BulkExtractorCarved BulkExtractorUrl CapaResult Chainsaw DiskImageLog ExporterFlow FlossResult K8sAudit Leapp MacFsEvent MacSpotlightUsage MobsfPermissions OlevbaResult PsTranscript SqliteRowState"
    .split(" ")
    .map((kind) => `import${kind}`),
);

type Importer = (ctx: ImportContext, caseId: string, text: unknown, ...rest: unknown[]) => unknown;

const stamped =
  (run: Importer): Importer =>
  (ctx, caseId, text, ...rest) =>
    // The third argument is the file's text, or bytes or an object: those are left alone.
    run(typeof text === "string" && text ? hashing(ctx, text) : ctx, caseId, text, ...rest);

export const hashedImports = Object.fromEntries(
  Object.entries(importers).map(([name, value]) => [
    name,
    UNSTAMPED.has(name) ? stamped(value as unknown as Importer) : value,
  ]),
) as unknown as typeof importers;
