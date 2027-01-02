import {
  HttpPresidioClient,
  PRESIDIO_HEALTH_TIMEOUT_MS,
  resolvePresidioMinScore,
  resolvePresidioTimeoutMs,
} from "../analysis/presidio.js";

/**
 * The optional Presidio layer: a locally run container that scans the ALREADY-MASKED prompt for the
 * PII our own anonymizer missed (principally names). One reading of the settings for the server and
 * the maintenance CLIs, so a script cannot send what the server would have held. Empty or unset URL
 * → undefined, and every path of the gate is skipped.
 */
export function presidioFromEnv(env: NodeJS.ProcessEnv) {
  const url = (env.DFIR_PRESIDIO_URL ?? "").trim();
  if (!url) return undefined;
  const timeoutMs = resolvePresidioTimeoutMs(env.DFIR_PRESIDIO_TIMEOUT_MS);
  return {
    client: new HttpPresidioClient(url, timeoutMs),
    healthClient: new HttpPresidioClient(url, PRESIDIO_HEALTH_TIMEOUT_MS), // #4168
    url,
    minScore: resolvePresidioMinScore(env.DFIR_PRESIDIO_MIN_SCORE),
    timeoutMs,
  };
}
