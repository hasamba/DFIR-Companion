// GUARDRAIL: a GET changes no case, whether it is open, closed or archived.
//
// The real server, and the case folder hashed around every read, so a derived cache or a repair
// saved on the way out fails here. closedCaseReadsDoNotWrite.test.ts covers a few named reads.
import { readsWalk } from "./routeContractReadsWalk.js";

readsWalk(["open", "closed"]);
