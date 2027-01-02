import type { Rule } from "eslint";
import type { Site, Source } from "./lintSites.js";

export declare const RULE_SETS: Record<Source["rules"], Record<string, Rule.RuleModule>>;
export declare function sitesIn(source: Source): Site[];
