// GUARDRAIL: records that are about different things stay apart, and a record that is lost is counted.
// See importRecordChecks.ts.
import { runLaws } from "./importRecordChecks.js";

runLaws("import key laws", ["malformed", "identity", "hostNames", "cap"]);
