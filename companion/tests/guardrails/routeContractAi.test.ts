// GUARDRAIL: a case with AI switched off sends nothing to a model, and every route that does call a
// model is under the per-case rate limit.
//
// Which routes call a model is learnt by effect: each POST is pressed with AI on against a stand-in
// model that counts requests, so a new AI button is found whatever it is named or wherever it is
// mounted. aiRouteCoverage.test.ts and aiOffGate.test.ts scan the route source for known gate words.
import { aiContract } from "./routeContractAiWalk.js";

aiContract(0);
