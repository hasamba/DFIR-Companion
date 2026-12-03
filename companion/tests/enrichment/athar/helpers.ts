import { parseRule } from "../../../src/enrichment/athar/ruleParse.js";
import type { ServiceFields } from "../../../src/enrichment/athar/fields.js";
import type { AtharRule } from "../../../src/enrichment/athar/types.js";

/** Parse an inline rule YAML; throws with the reason when it does not load. */
export function rule(yaml: string, path = "test/rule.yml"): AtharRule {
  const r = parseRule(yaml, path, {
    bundled: true,
    urlBase: "https://github.com/Athar-HQ/Athar/blob/abc/rules/",
  });
  if (r.kind !== "rule") throw new Error(r.kind === "skip" ? r.reason : "active-only rule");
  return r.rule;
}

/** Fields as a scanner would give them: listed fields present, every other suppliable one absent. */
export function fields(
  values: Record<string, string | string[]>,
  opts: Partial<Omit<ServiceFields, "values">> = {},
): ServiceFields {
  return {
    values: new Map(Object.entries(values).map(([k, v]) => [k, Array.isArray(v) ? v : [v]])),
    incomplete: opts.incomplete ?? new Set(),
    unknown: opts.unknown ?? new Set(),
    headersKnown: opts.headersKnown ?? true,
    tls: opts.tls ?? false,
  };
}

/** A minimal rule body with the given detection block (indented two spaces per level). */
export function ruleWith(detection: string, extra = ""): string {
  return `title: Test rule
id: 00000000-0000-4000-8000-000000000001
status: experimental
author: Test Author
target:
  protocol: http
detection:
${detection}
identifies:
  family: testfam
  category: c2
confidence: high
${extra}`;
}
