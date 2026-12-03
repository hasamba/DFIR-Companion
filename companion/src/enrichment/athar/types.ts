// Internal model of a loaded Athar rule (#3168). The rule format is Athar's
// (https://github.com/Athar-HQ/Athar, spec/athar-spec.md): Sigma selections and conditions over a
// per-service field taxonomy. Only the grammar the rule set uses is modelled; a rule using anything
// else is refused at load and logged, never half-evaluated.

import type { FingerprintConfidence } from "../../analysis/serviceFingerprintTypes.js";

/** Three-valued result: a test on a field the data source cannot supply is "unknown", never false. */
export type Tri = true | false | "unknown";

export type MatchMode = "exact" | "contains" | "startswith" | "endswith" | "re";
export type NumericOp = "gt" | "gte" | "lt" | "lte";

export interface FieldTest {
  field: string;
  mode: MatchMode;
  all: boolean;
  cased: boolean;
  /** `exists: true|false` — presence test; no values. */
  exists?: boolean;
  numeric?: NumericOp;
  values: string[];
  /** Compiled patterns for `re` (same order as values). */
  regexes?: RegExp[];
}

/** A selection: a list of alternatives (OR), each a list of field tests (AND). */
export type Selection = FieldTest[][];

export type CondNode =
  { op: "sel"; name: string } | { op: "not"; kid: CondNode } | { op: "and" | "or"; kids: CondNode[] };

export interface ExtractSpec {
  name: string;
  field: string;
  regex: RegExp;
}

export type TlsConstraint = "auto" | "required" | "none";

export interface AtharRule {
  id: string;
  title: string;
  author?: string;
  /** Path of the rule file relative to its rule folder (forward slashes). */
  path: string;
  /** Link to the rule at the pinned upstream commit (bundled rules only). */
  url?: string;
  /** True for the bundled, DRL-licensed rule set. */
  bundled: boolean;
  category: string;
  confidence: FingerprintConfidence;
  family?: string;
  product?: string;
  vendor?: string;
  /** Ids of the family rules this rule is a `variant-of`. */
  variantOf: string[];
  tls: TlsConstraint;
  selections: Map<string, Selection>;
  condition: CondNode;
  extract: ExtractSpec[];
}

export interface AtharRuleSet {
  rules: AtharRule[];
  /** Where the rules came from: "bundled" or the override folder. */
  origin: "bundled" | "override";
  dir: string;
  /** Pinned upstream commit of the bundled set, when known. */
  commit?: string;
  /** Rule files skipped at load, with the reason (relative path → reason). */
  skipped: Array<{ path: string; reason: string }>;
  /** Rules left out because they need an active request (custom probes). */
  activeOnly: string[];
}
