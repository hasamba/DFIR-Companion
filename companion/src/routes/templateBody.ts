// Request-body validation for POST /templates (#3868). TemplateStore.save coerces every field with
// String(), so an unchecked body turned `{"name":{"a":1}}` into a saved template called
// "[object Object]". Checking the types here — before any store call — answers 400 naming the
// field and writes nothing. Mirrors the #3841 body-shape guards.

import type { Severity } from "../analysis/stateTypes.js";
import type { CaseTemplate } from "../analysis/templateStore.js";
import { isPlainObject } from "./bodyShape.js";

export type TemplateSaveInput = Omit<CaseTemplate, "id" | "builtIn"> & { id?: string };

export type TemplateBodyResult = { ok: true; value: TemplateSaveInput } | { ok: false; error: string };

const SEVERITY_FLOORS: readonly Severity[] = ["Critical", "High", "Medium", "Low", "Info"];
const STRING_LIST_FIELDS = ["recommendedImports", "initialKeyQuestions", "huntPlatforms"] as const;
const OPTIONAL_STEP_FIELDS = ["priority", "rationale", "pointer"] as const;

const isAbsent = (v: unknown): boolean => v === undefined || v === null;
const isStringList = (v: unknown): v is string[] =>
  Array.isArray(v) && v.every((item) => typeof item === "string");

function isNextStep(v: unknown): boolean {
  if (!isPlainObject(v) || typeof v.action !== "string") return false;
  return OPTIONAL_STEP_FIELDS.every((key) => isAbsent(v[key]) || typeof v[key] === "string");
}

/** First type error in the body, or null when every present field has the right type. */
function firstFieldError(body: Record<string, unknown>): string | null {
  if (typeof body.name !== "string" || !body.name.trim()) return "name must be a non-empty string";
  for (const key of ["description", "id"] as const) {
    if (!isAbsent(body[key]) && typeof body[key] !== "string") return `${key} must be a string`;
  }
  for (const key of STRING_LIST_FIELDS) {
    if (!isAbsent(body[key]) && !isStringList(body[key])) return `${key} must be an array of strings`;
  }
  const steps = body.initialNextSteps;
  if (!isAbsent(steps) && !(Array.isArray(steps) && steps.every(isNextStep))) {
    return "initialNextSteps must be an array of objects with a string action";
  }
  const floor = body.severityFloor;
  if (!isAbsent(floor) && !SEVERITY_FLOORS.includes(floor as Severity)) {
    return `severityFloor must be null or one of ${SEVERITY_FLOORS.join(", ")}`;
  }
  return null;
}

export function parseTemplateBody(body: unknown): TemplateBodyResult {
  if (!isPlainObject(body)) return { ok: false, error: "request body must be a JSON object" };
  const error = firstFieldError(body);
  if (error) return { ok: false, error };
  const value: TemplateSaveInput = {
    id: (body.id as string | null | undefined) ?? undefined,
    name: body.name as string,
    description: (body.description as string | null | undefined) ?? "",
    recommendedImports: (body.recommendedImports as string[] | null | undefined) ?? [],
    initialKeyQuestions: (body.initialKeyQuestions as string[] | null | undefined) ?? [],
    initialNextSteps: (body.initialNextSteps as CaseTemplate["initialNextSteps"] | null | undefined) ?? [],
    severityFloor: (body.severityFloor as Severity | null | undefined) ?? null,
    huntPlatforms: (body.huntPlatforms as string[] | null | undefined) ?? [],
  };
  return { ok: true, value };
}
