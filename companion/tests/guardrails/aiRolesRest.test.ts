// GUARDRAIL: every AI button uses the text role for text, works on an install with no vision model,
// and refuses in one shape. The routes are shared out over two files to keep each short (aiRolesWalk.ts).
import { aiRoles } from "./aiRolesWalk.js";

aiRoles(1);
