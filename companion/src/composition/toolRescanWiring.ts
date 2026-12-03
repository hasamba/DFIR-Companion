import type { Express } from "express";
import type { RouteContext } from "../routes/context.js";
import { registerToolRescanRoutes } from "../routes/toolRescan.js";
import { createRuleUpdateRescan } from "./ruleUpdateRescan.js";

/** The rule-update re-scan (#3175): its job runner, built from ctx, behind its two routes. */
export function registerToolRescan(app: Express, ctx: RouteContext): void {
  const rescan = createRuleUpdateRescan({
    store: ctx.store,
    options: ctx.options,
    ingestStreamed: ctx.ingestStreamed,
    runStateExclusive: ctx.runStateExclusive,
  });
  registerToolRescanRoutes(app, ctx, rescan);
}
