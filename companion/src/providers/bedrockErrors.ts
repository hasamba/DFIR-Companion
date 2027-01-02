// AWS Bedrock Runtime errors → ProviderError kinds, with a message an analyst can act on (#3112).
//
// The AWS SDK throws a ServiceException whose `name` is the modeled exception
// (Bedrock API Reference, Converse, "Errors")
// and whose `$metadata.httpStatusCode` is the HTTP status. Credential-chain failures are thrown by the
// SDK before any request (CredentialsProviderError, "Region is missing"). A message never carries a
// credential: only the exception name, its own vendor text (trimmed) and the model id.
import { ProviderError, type ProviderErrorKind } from "./provider.js";
import { ThinkingBindingError, ToolsUnsupportedError } from "./toolCalling.js";

interface AwsLikeError {
  name?: string;
  message?: string;
  $metadata?: { httpStatusCode?: number };
  originalStatusCode?: number;
}

const SNIPPET_CHARS = 180;
const ACCOUNT_KINDS: ReadonlySet<ProviderErrorKind> = new Set(["auth", "rate_limit", "context", "model"]);

// Explicit "this model cannot call tools" refusals only. Any other ValidationException that names
// toolConfig (a bad schema, a broken transcript) keeps its ordinary kind, so Watson never marks a
// tool-capable model tool-less because of one bad request.
const TOOLS_UNSUPPORTED =
  /(doesn't|does not) support tool use|tool use is not supported|(doesn't|does not) support the toolConfig field|toolConfig is not supported/i;
// The transcript was refused for its reasoning blocks (missing, moved or changed signed reasoning).
const THINKING_REJECTION =
  /reasoning ?content|thinking block|redacted_?thinking|signature.*(invalid|thinking)|must start with a thinking/i;
const MODEL_ACCESS =
  /(don't|do not) have access to the model|model access|not authorized to (invoke|access) (this|the) model|marketplace/i;
const MODEL_ID =
  /model identifier is invalid|invalid model identifier|on-demand throughput isn.?t supported|inference profile|model.*(not found|does not exist|is not supported|end of its life|legacy)/i;
const CONTEXT =
  /input is too long|too many (input )?tokens|context (length|window)|prompt is too long|exceeds the maximum/i;
const MAX_TOKENS_TOO_HIGH = /max_?tokens|maximum tokens|maxTokens|max output tokens/i;
const NETWORK = /NetworkingError|ECONNREFUSED|ECONNRESET|ENOTFOUND|ETIMEDOUT|EAI_AGAIN|EPIPE|socket hang up/;
const REGION_MISSING = /region is missing|could not load region|region.*(not|un)(set|defined|resolved)/i;

const snippet = (text: string | undefined): string => {
  const clean = (text ?? "").replace(/\s+/g, " ").trim().slice(0, SNIPPET_CHARS);
  return clean ? ` — ${clean}` : "";
};

function kindOf(name: string, status: number | undefined, message: string): ProviderErrorKind {
  switch (name) {
    case "ThrottlingException":
    case "ServiceQuotaExceededException":
      return "rate_limit";
    case "AccessDeniedException":
      return MODEL_ACCESS.test(message) ? "model" : "auth";
    case "UnrecognizedClientException":
    case "ExpiredTokenException":
    case "InvalidSignatureException":
    case "IncompleteSignatureException":
    case "CredentialsProviderError":
    case "TokenProviderError":
      return "auth";
    case "ResourceNotFoundException":
      return "model";
    case "ModelTimeoutException":
      return "timeout";
    case "ModelNotReadyException":
    case "ServiceUnavailableException":
    case "InternalServerException":
      return "transport";
    case "ValidationException":
      if (MAX_TOKENS_TOO_HIGH.test(message)) return "model";
      if (CONTEXT.test(message)) return "context";
      if (MODEL_ID.test(message)) return "model";
      return "other";
  }
  if (REGION_MISSING.test(message)) return "model";
  if (NETWORK.test(`${name} ${message}`)) return "transport"; // no HTTP answer at all
  if (status === 401 || status === 403) return "auth";
  if (status === 429) return "rate_limit";
  if (status !== undefined && status >= 500) return "transport";
  return "other";
}

function adviceFor(kind: ProviderErrorKind, name: string, model: string, message: string): string {
  if (REGION_MISSING.test(message))
    return "No AWS region is set for Bedrock. Set the Bedrock region (DFIR_AI_BEDROCK_REGION) in Settings, or a region in the AWS profile, and restart.";
  switch (kind) {
    case "rate_limit":
      return "Bedrock is throttling this account (requests or tokens per minute). Wait and retry, slow imports, use a cross-region inference profile, or ask AWS for a quota increase.";
    case "model":
      if (name === "ValidationException" && MAX_TOKENS_TOO_HIGH.test(message))
        return `Model ${model} allows fewer output tokens than requested. Lower AI max tokens (DFIR_AI_MAX_TOKENS) in Settings and restart.`;
      if (name === "AccessDeniedException")
        return `The AWS account cannot use model ${model} in this region. Check that model access is granted for the account and region, any AWS Marketplace subscription the model needs, and that IAM allows bedrock:InvokeModel on it.`;
      return `Bedrock cannot run model ${model}. Check the model ID, that it is offered in this region, and use an inference-profile ID (for example one starting with "us." or "global.") for models that do not allow on-demand calls.`;
    case "auth":
      if (name === "CredentialsProviderError" || name === "TokenProviderError")
        return "No AWS credentials were found for Bedrock. Use an IAM role on this machine, AWS environment keys, an AWS profile (DFIR_AI_BEDROCK_PROFILE or AWS_PROFILE, including SSO — run aws sso login), or a Bedrock API key (DFIR_AI_KEY_BEDROCK).";
      return "The AWS credentials were refused or are not allowed to call Bedrock. Check that they are current (an SSO session may need aws sso login) and that IAM allows bedrock:InvokeModel. A Bedrock API key set for this role is used instead of IAM — clear it to use the AWS credential chain.";
    case "context":
      return "The prompt exceeds the model's context window. Reduce the input (lower DFIR_AI_SYNTH_MAX_EVENTS, smaller imports) or lower DFIR_AI_CONTEXT_TOKENS (an approximate size limit).";
    case "timeout":
      return "The model took too long to answer inside Bedrock. Retry later or choose a faster model.";
    case "transport":
      return "Bedrock is temporarily unavailable. Retry in a moment.";
    default:
      return "";
  }
}

/** The ProviderError (or tool-mode error) for one failed Bedrock call. */
export function bedrockError(err: unknown, model: string, tools: boolean): ProviderError {
  const e = (err ?? {}) as AwsLikeError;
  const name = typeof e.name === "string" ? e.name : "Error";
  const message = typeof e.message === "string" ? e.message : String(err);
  const status = e.$metadata?.httpStatusCode;
  const label = `Bedrock (${model})`;
  if (tools && name === "ValidationException") {
    if (TOOLS_UNSUPPORTED.test(message))
      return new ToolsUnsupportedError(`${label} does not support tool use${snippet(message)}`);
    if (THINKING_REJECTION.test(message))
      return new ThinkingBindingError(`${label} refused the reasoning in the transcript${snippet(message)}`);
  }
  let kind = kindOf(name, status, message);
  if (name === "ModelErrorException") {
    const original = e.originalStatusCode;
    kind = original !== undefined && original >= 500 ? "transport" : "other";
  }
  const advice = adviceFor(kind, name, model, message);
  const head = `${label} ${name}${status ? ` (HTTP ${status})` : ""}`;
  const out = new ProviderError(`${head}${advice ? `: ${advice}` : ""}${snippet(message)}`, kind);
  // Auth, quota, size and region are about the account, never about the tool request (F3).
  if (tools && ACCOUNT_KINDS.has(kind)) out.notAboutTools = true;
  return out;
}
