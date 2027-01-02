// GUARDRAIL: one field of an unexpected kind in a model's answer does not cost the rest of the answer.
//
// A model writes a number where a name belongs, or null where a list belongs, in one row of forty.
// If the schema rejects that, the whole answer is lost (retried, paid again, then failed). Every
// schema analysis/ai/ parses an answer with is built a valid answer from its own declaration, with
// two items in every list; then each field of the first item, and each top-level text, is replaced by
// each wrong kind. The answer must still parse, keep both items and leave every other field alone.
//
// The schemas are found in the source: a new `xSchema.parse(` there fails until it is listed here.
// KNOWN lists the fields that cost the answer today, each with why that is meant. It only shrinks.
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import { deltaSchema } from "../../src/analysis/responseSchema.js";
import * as response from "../../src/analysis/responseSchema.js";
import { playbookHuntResponseSchema } from "../../src/analysis/playbookHunt.js";
import { memoryNextStepResponseSchema } from "../../src/analysis/memoryNextStep.js";
import { reconcileResponseSchema } from "../../src/analysis/secondOpinion.js";
import { huntSuggestionsResponseSchema } from "../../src/analysis/huntSuggest.js";
import { suggestedRuleResponseSchema } from "../../src/analysis/taggerRuleSuggest.js";
import { gapHypothesesResponseSchema } from "../../src/analysis/gapHypothesis.js";
import { languageHuntResponseSchema } from "../../src/analysis/languageHuntSuggest.js";
import { queryTranslationResponseSchema } from "../../src/analysis/queryTranslate.js";
import { narrativeSchema } from "../../src/analysis/ai/caseReports.js";
import { markdownSchema } from "../../src/analysis/ai/viewReports.js";
import { findingTaskResponseSchema } from "../../src/analysis/ai/findingTaskPass.js";
import { watsonModelReplySchema } from "../../src/analysis/ai/watson/replySchema.js";

const ANSWERS: Readonly<Record<string, z.ZodTypeAny>> = {
  deltaSchema,
  execSummarySchema: response.execSummarySchema,
  explainEventSchema: response.explainEventSchema,
  fpSimilaritySchema: response.fpSimilaritySchema,
  hypothesisReviewSchema: response.hypothesisReviewSchema,
  remediationPlanSchema: response.remediationPlanSchema,
  playbookHuntResponseSchema,
  memoryNextStepResponseSchema,
  reconcileResponseSchema,
  huntSuggestionsResponseSchema,
  suggestedRuleResponseSchema,
  gapHypothesesResponseSchema,
  languageHuntResponseSchema,
  queryTranslationResponseSchema,
  narrativeSchema,
  markdownSchema,
  findingTaskResponseSchema,
  watsonModelReplySchema,
};
/** Parsed under analysis/ai/ but not a model's answer to a prompt. */
const NOT_AN_ANSWER: Readonly<Record<string, string>> = {
  catalogSchema: "the provider's list of decision models, not an answer",
};

const KINDS: Readonly<Record<string, unknown>> = {
  null: null,
  boolean: true,
  number: 42,
  array: [null, 7, {}],
  object: { nested: 1 },
  "empty string": "",
  "100 kB string": "A".repeat(100_000),
  "number as a string": "42",
  "NaN text": "NaN",
};

type Def = { typeName: string } & Record<string, unknown>;
const defOf = (s: z.ZodTypeAny): Def => (s as unknown as { _def: Def })._def;

/** The type under the wrappers that only add a default or a coercion. */
function core(s: z.ZodTypeAny): z.ZodTypeAny {
  const def = defOf(s);
  const inner = (def.innerType ?? def.schema ?? def.out) as z.ZodTypeAny | undefined;
  return inner ? core(inner) : s;
}

/** A valid value for the schema, with two items in every list and every optional field present. */
function sample(s: z.ZodTypeAny, n: { i: number }): unknown {
  const def = defOf(core(s));
  switch (def.typeName) {
    case "ZodObject": {
      const shape = (core(s) as z.AnyZodObject).shape as Record<string, z.ZodTypeAny>;
      // `canonical` is written by importers only, never by a model.
      const own = Object.entries(shape).filter(([k]) => k !== "canonical");
      return Object.fromEntries(own.map(([k, v]) => [k, sample(v, n)]));
    }
    case "ZodArray":
      return [sample(def.type as z.ZodTypeAny, n), sample(def.type as z.ZodTypeAny, n)];
    case "ZodString":
      return `w${++n.i}`;
    case "ZodNumber":
      return 1;
    case "ZodBoolean":
      return true;
    case "ZodEnum":
      return (def.values as string[])[0];
    case "ZodNativeEnum":
      return Object.values(def.values as object)[0];
    case "ZodLiteral":
      return def.value;
    case "ZodRecord":
      return { k: sample(def.valueType as z.ZodTypeAny, n) };
    case "ZodUnion":
    case "ZodDiscriminatedUnion":
      return sample([...(def.options as z.ZodTypeAny[])][0], n);
    default:
      return `w${++n.i}`;
  }
}

type Path = readonly (string | number)[];

/** Top-level values that are no list, and every field of the first item of every list. */
function fields(value: unknown, at: Path = [], inItem = false): Path[] {
  if (Array.isArray(value)) return value.length ? fields(value[0], [...at, 0], true) : [];
  if (!value || typeof value !== "object") return [];
  return Object.entries(value).flatMap(([k, v]) => {
    const own = inItem || !Array.isArray(v) ? [[...at, k]] : [];
    return [...own, ...fields(v, [...at, k], inItem)];
  });
}

const get = (v: unknown, path: Path): unknown =>
  path.reduce<unknown>((x, k) => (x as Record<string | number, unknown> | undefined)?.[k], v);

function set(v: unknown, path: Path, value: unknown): unknown {
  const [head, ...rest] = path;
  const copy = (Array.isArray(v) ? [...v] : { ...(v as object) }) as Record<string | number, unknown>;
  copy[head] = rest.length ? set(copy[head], rest, value) : value;
  return copy;
}

/** What else changed between the two answers, outside the replaced field. */
function lost(clean: unknown, got: unknown, skip: string, at: string[] = []): string | null {
  const name = at.join(".");
  if (name === skip) return null;
  if (clean && typeof clean === "object") {
    if (!got || typeof got !== "object") return name || "the answer";
    for (const [k, v] of Object.entries(clean)) {
      const inner = lost(v, (got as Record<string, unknown>)[k], skip, [...at, k]);
      if (inner) return inner;
    }
    return null;
  }
  return clean === got ? null : name;
}

/**
 * Fields of the delta schema that only importers write (stripAiExtractedFrom and the synthesis step
 * remove a model's), so no answer depends on them.
 */
const IMPORTER_ONLY =
  /^deltaSchema (hostRenames|collectorHostnames|principalNames|namedLocations|labIntel|iocs\.(extractedFrom|provenance|note)|forensicEvents\.(origin|timeBasis|assetRecord|taggerRaisedFrom|canonical|yearInferred|artifactName|sourceRecordId|sourceRecords|veloUrl|partlyReadArtifact|fileModified|fileIdentity|chainSignature|sharingMarking|aiExtraction|transfer|[a-zA-Z]*[Bb]ytes[a-zA-Z]*|view[A-Z]\w*))\b/;

const IDENTITY = "a row with no identity cannot be matched to anything in the case";
const KNOWN: Readonly<Record<string, string>> = {
  ...Object.fromEntries(
    [
      "deltaSchema findings.id",
      "deltaSchema findings.title",
      "deltaSchema iocs.id",
      "deltaSchema iocs.value",
      "deltaSchema mitreTechniques.id",
      "deltaSchema threadsOpened.id",
      "deltaSchema forensicEvents.id",
      "deltaSchema forensicEvents.description",
      "deltaSchema keyQuestions.id",
      "deltaSchema keyQuestions.question",
      "deltaSchema nextSteps.id",
      "deltaSchema nextSteps.action",
      "reconcileResponseSchema verdicts.id",
      "findingTaskResponseSchema tasks.findingId",
      "watsonModelReplySchema request.kind",
    ].map((k) => [k, IDENTITY]),
  ),
  "deltaSchema summary": "an answer without a summary has nothing worth keeping (synthesisAnswerRepair.ts)",
  "deltaSchema forensicEvents.timestamp": "an event with no time cannot be placed on the timeline",
  "markdownSchema markdown": "the answer is this one text: without it there is nothing to keep",
};

describe("a model's answer with one field of the wrong kind", () => {
  it("knows every schema analysis/ai/ parses an answer with", () => {
    const dir = join(import.meta.dirname, "..", "..", "src", "analysis", "ai");
    const found = new Set<string>();
    for (const f of readdirSync(dir, { recursive: true, encoding: "utf8" })) {
      if (!f.endsWith(".ts")) continue;
      for (const m of readFileSync(join(dir, f), "utf8").matchAll(/\b(\w+Schema)\.parse\(/g)) found.add(m[1]);
    }
    expect([...found].filter((n) => !ANSWERS[n] && !NOT_AN_ANSWER[n]).sort()).toEqual([]);
  });

  it("keeps every other item and field", () => {
    const costly = new Map<string, string>();
    let asked = 0;
    for (const [name, schema] of Object.entries(ANSWERS)) {
      const made = sample(schema, { i: 0 });
      const parsed = schema.safeParse(made);
      // A schema with a rule across fields may refuse the built answer: nothing to compare then.
      if (!parsed.success) {
        costly.set(`${name} (sample)`, JSON.stringify(parsed.error.issues[0]));
        continue;
      }
      for (const path of fields(made)) {
        const key = `${name} ${path.filter((p) => typeof p === "string").join(".")}`;
        if (get(parsed.data, path) === undefined || IMPORTER_ONLY.test(key)) continue;
        for (const [kind, value] of Object.entries(KINDS)) {
          asked++;
          const got = schema.safeParse(set(made, path, value));
          const what = got.success ? lost(parsed.data, got.data, path.join(".")) : "the whole answer";
          if (what && !costly.has(key)) costly.set(key, `${kind} costs ${what}`);
        }
      }
    }
    expect([...costly].filter(([k]) => !KNOWN[k]).map(([k, w]) => `${k}: ${w}`)).toEqual([]);
    expect(Object.keys(KNOWN).filter((k) => !costly.has(k))).toEqual([]);
    expect(asked).toBeGreaterThan(500);
  });
});
