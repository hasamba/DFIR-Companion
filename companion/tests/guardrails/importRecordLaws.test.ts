// GUARDRAIL: a file's layout, its times and its name do not change what an import reads. See
// importRecordChecks.ts.
import { runLaws } from "./importRecordChecks.js";

runLaws("import record laws", ["time", "layout", "order", "utf16", "words", "accounting", "detection"]);
