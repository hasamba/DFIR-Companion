// The content of a library hunt and the export file (#4388). An imported file is untrusted: every
// entry is validated and capped, and nothing from it names a file, an id or an author.
import { z } from "zod";
import { parseHuntQuery } from "./huntQueryParser.js";
import { VARIABLE_NAME_RE } from "./huntLibraryRewrite.js";
import { MAX_LIBRARY_ENTRIES, type HuntLibraryContent } from "./huntLibraryStore.js";

export const HUNT_LIBRARY_FORMAT = "dfir-companion-hunt-library";
export const HUNT_LIBRARY_VERSION = 1;
export const MAX_IMPORT_BYTES = 1_000_000;
const MAX_NAME_LENGTH = 200;
const MAX_DESCRIPTION_LENGTH = 2_000;
const MAX_QUERY_LENGTH = 20_000;
const MAX_DEFAULT_LENGTH = 1_000;
const MAX_VARIABLES = 100;

// Control characters and the bidirectional overrides that make shown text differ from real text.
const HIDDEN = /[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/;
const HIDDEN_ALL = new RegExp(HIDDEN.source, "g");
const HIDDEN_IN_TEXT = /(?![\n\r\t])[\u0000-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/;
const HIDDEN_IN_TEXT_ALL = new RegExp(HIDDEN_IN_TEXT.source, "g");

const visibleText = (value: string): boolean => !HIDDEN_IN_TEXT.test(value);

const variableSchema = z.object({
  name: z.string().max(64),
  default: z.union([
    z.string().max(MAX_DEFAULT_LENGTH).refine(visibleText, "a default holds a hidden character"),
    z.number().finite(),
    z.boolean(),
    z.null(),
  ]),
});

const contentSchema = z.object({
  name: z
    .string()
    .max(MAX_NAME_LENGTH)
    .refine((v) => !HIDDEN.test(v), "the name holds a control or direction character")
    .transform((v) => v.trim())
    .refine((v) => v.length > 0, "the name is empty"),
  description: z
    .string()
    .max(MAX_DESCRIPTION_LENGTH)
    .transform((v) => v.replace(HIDDEN_IN_TEXT_ALL, "").trim()),
  query: z
    .string()
    .max(MAX_QUERY_LENGTH)
    .refine(visibleText, "the query holds a control or direction character"),
  dataset: z.enum(["forensic", "super"]),
  variables: z.array(variableSchema).max(MAX_VARIABLES),
});

export class HuntLibraryInvalid extends Error {
  readonly name = "HuntLibraryInvalid";
}

/** A name as a warning can show it: the file's own name may hold anything. */
const shownName = (value: unknown): string =>
  typeof value === "string" ? value.replace(HIDDEN_ALL, "").slice(0, 80) : "(no name)";

/** Validate one hunt; its variables become exactly the ones the query names. */
export function cleanLibraryContent(raw: unknown): HuntLibraryContent {
  const read = contentSchema.safeParse(raw);
  if (!read.success) {
    const issue = read.error.issues[0];
    throw new HuntLibraryInvalid(`${issue.path.join(".")}: ${issue.message}`);
  }
  const { variables, ...content } = read.data;
  let names: string[];
  try {
    names = parseHuntQuery(content.query).parameters;
  } catch (error) {
    throw new HuntLibraryInvalid(`query: ${(error as Error).message}`);
  }
  const refused = names.find(
    (name) => !VARIABLE_NAME_RE.test(name) || name in Object.prototype || name === "prototype",
  );
  if (refused) throw new HuntLibraryInvalid(`query: $${refused} is not allowed as a variable name`);
  if (names.length > MAX_VARIABLES) throw new HuntLibraryInvalid("query: too many variables");
  const defaults = new Map(variables.map((v) => [v.name, v.default]));
  return { ...content, variables: names.map((name) => ({ name, default: defaults.get(name) ?? null })) };
}

const fileSchema = z.object({
  format: z.literal(HUNT_LIBRARY_FORMAT),
  version: z.literal(HUNT_LIBRARY_VERSION),
  hunts: z.array(z.unknown()),
});

export function parseLibraryFile(body: unknown): {
  entries: HuntLibraryContent[];
  rejected: { name: string; reason: string }[];
} {
  const file = fileSchema.safeParse(body);
  if (!file.success) {
    throw new HuntLibraryInvalid("This is not a hunt library file, or it is from a newer version.");
  }
  if (file.data.hunts.length > MAX_LIBRARY_ENTRIES) {
    throw new HuntLibraryInvalid(`A library file holds at most ${MAX_LIBRARY_ENTRIES} hunts.`);
  }
  const entries: HuntLibraryContent[] = [];
  const rejected: { name: string; reason: string }[] = [];
  for (const raw of file.data.hunts) {
    try {
      entries.push(cleanLibraryContent(raw));
    } catch (error) {
      if (!(error instanceof HuntLibraryInvalid)) throw error;
      rejected.push({ name: shownName((raw as { name?: unknown } | null)?.name), reason: error.message });
    }
  }
  return { entries, rejected };
}

export function libraryFile(entries: readonly HuntLibraryContent[]): {
  format: string;
  version: number;
  hunts: HuntLibraryContent[];
} {
  return {
    format: HUNT_LIBRARY_FORMAT,
    version: HUNT_LIBRARY_VERSION,
    hunts: entries.map(({ name, description, query, dataset, variables }) => ({
      name,
      description,
      query,
      dataset,
      variables,
    })),
  };
}
