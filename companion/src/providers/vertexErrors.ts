// Vertex AI error bodies to the existing provider error kinds, with analyst-readable advice (#3155).
// Google sends `{error:{code,status,message}}`, sometimes wrapped in an array.
import { ProviderError, httpErrorMessage } from "./provider.js";
import { ThinkingBindingError } from "./toolCalling.js";

interface GoogleError {
  status?: string;
  message?: string;
}

function googleError(body: string): GoogleError {
  try {
    const parsed: unknown = JSON.parse(body);
    const root = Array.isArray(parsed) ? parsed[0] : parsed;
    const e = (root as { error?: GoogleError } | null)?.error;
    return e && typeof e === "object" ? e : {};
  } catch {
    return {};
  }
}

export interface VertexErrorContext {
  label: string;
  model: string;
  region: string;
  tools: boolean;
}

/** A Vertex-specific error, or undefined to use the generic mapping. */
export function vertexHttpError(
  status: number,
  body: string,
  ctx: VertexErrorContext,
): ProviderError | undefined {
  const e = googleError(body);
  const detail = httpErrorMessage(ctx.label, status, body);
  const said = `${e.status ?? ""} ${e.message ?? ""} ${body.slice(0, 2000)}`;
  if (status === 400 && ctx.tools && /thought.?signature/i.test(said)) {
    return new ThinkingBindingError(
      `${detail}. The tool-call history was refused; this question falls back to a single lookup.`,
    );
  }
  if (status === 429 || e.status === "RESOURCE_EXHAUSTED") {
    return new ProviderError(
      `${detail}. Vertex AI quota or rate limit for ${ctx.model} in ${ctx.region}: wait and retry, lower the request rate, or ask for a quota increase in the Google Cloud console.`,
      "rate_limit",
    );
  }
  if (status === 401 || e.status === "UNAUTHENTICATED") {
    return new ProviderError(
      `${detail}. Google refused the credentials: check the service account or run \`gcloud auth application-default login\` again.`,
      "auth",
    );
  }
  if (status === 403 || e.status === "PERMISSION_DENIED") {
    return new ProviderError(
      `${detail}. Permission denied: enable the Vertex AI API in the project (DFIR_AI_VERTEX_PROJECT) and give the account the Vertex AI User role (roles/aiplatform.user).`,
      "auth",
    );
  }
  if (status === 404 || e.status === "NOT_FOUND") {
    return new ProviderError(
      `${detail}. Model ${ctx.model} was not found in ${ctx.region}: check the model ID, or pick a region that offers it (DFIR_AI_VERTEX_REGION).`,
      "other",
    );
  }
  return undefined;
}
