// The plain-English reading of a parsed Hunt query, split out of huntQueryParser.ts.
import type { HuntExpression, HuntSequence, HuntValue, ParsedHuntQuery } from "./huntQueryTypes.js";

function renderValue(value: HuntValue | undefined): string {
  if (value === undefined) return "";
  if (value !== null && typeof value === "object") return `$${value.name}`;
  return JSON.stringify(value);
}

function explainExpression(expression: HuntExpression): string {
  if (expression.kind === "boolean") {
    return `(${explainExpression(expression.left)} ${expression.operator.toUpperCase()} ${explainExpression(expression.right)})`;
  }
  if (expression.kind === "not") {
    return `NOT ${explainExpression(expression.operand)}`;
  }
  if (expression.operator === "exists") {
    return `requires ${expression.field} to exist`;
  }
  if (expression.operator === "between") {
    return `${expression.field} is between ${renderValue(expression.value)} and ${renderValue(expression.upper)}`;
  }
  return `${expression.field} ${expression.operator} ${renderValue(expression.value)}`;
}

function explainSequence(sequence: HuntSequence): string {
  const steps = sequence.steps.map((step, index) => {
    const excluded = index > 0 ? sequence.without[index - 1] : null;
    const gap = excluded ? `with no ${explainExpression(excluded)} in between, then ` : "";
    return `${gap}step ${index + 1}: ${explainExpression(step)}`;
  });
  return `Ordered hunt: same ${sequence.field}, within ${sequence.withinMs / 1000} s; ${steps.join("; ")}.`;
}

export function explainHuntQuery(parsed: ParsedHuntQuery): string {
  if (parsed.sequence) {
    const needed = parsed.parameters.map((name) => `parameter $${name}`).join(", ");
    return `${explainSequence(parsed.sequence)}${needed ? ` Required ${needed}.` : ""}`;
  }
  const stages = parsed.pipeline.length
    ? ` Then ${parsed.pipeline.map((stage) => stage.kind).join(", ")}.`
    : "";
  const parameters = parsed.parameters.length
    ? ` Required ${parsed.parameters.map((name) => `parameter $${name}`).join(", ")}.`
    : "";
  return `Filter: ${explainExpression(parsed.filter)}.${stages}${parameters}`;
}
