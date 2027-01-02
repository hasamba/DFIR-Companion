// GUARDRAIL: streamed readers read what whole-file readers read. See importStreamsChecks.ts.
import { runStreams } from "./importStreamsChecks.js";

runStreams(0, 2);
