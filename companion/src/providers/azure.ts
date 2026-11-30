import { OpenAIProvider, type OpenAIOptions } from "./openai.js";
import { azureDeploymentInUrl, resolveAzureEndpoint } from "./azureEndpoint.js";
import { ProviderError } from "./provider.js";
import { safeEndpoint } from "./urlValidation.js";

export interface AzureOpenAIOptions extends OpenAIOptions {
  /** DFIR_AI_AZURE_API_VERSION: set it to use the dated deployment URLs instead of the v1 endpoint. */
  apiVersion?: string;
}

// Azure OpenAI / Azure AI Foundry over the OpenAI chat-completions body (#3111), with the key in the
// `api-key` header Microsoft documents for key auth. The base URL has no default: it names the
// analyst's own resource. Endpoint problems (no base URL, a deployment URL without an API version) are
// raised when a call is made, never at construction — buildProviderFrom builds every provider with the
// selected role's settings, so a throwing constructor would break the providers that were picked.
// Entra ID tokens are out of scope; API keys only.
export class AzureOpenAIProvider extends OpenAIProvider {
  override readonly name = "azure";
  override readonly endpoint: string;
  private readonly apiVersion: string | undefined;
  private readonly rawBaseUrl: string | undefined;
  constructor(opts: AzureOpenAIOptions) {
    // The base URL is validated when a call is made (resolveAzureEndpoint), never here, so a typo in
    // Settings cannot stop the server starting. A blank model with a pasted Target URI runs on the
    // deployment that URI names, and that is the model the request body and run records carry.
    const model = opts.model.trim() || azureDeploymentInUrl(opts.baseUrl) || opts.model;
    super({ ...opts, model, baseUrl: "" });
    this.rawBaseUrl = opts.baseUrl;
    this.apiVersion = opts.apiVersion;
    this.endpoint = safeEndpoint(opts.baseUrl ?? "");
  }

  // send() calls this before fetch, so setup errors are raised before anything leaves the machine:
  // the endpoint first, then (#3167) a blank key. "auth" is what Azure's 401 maps to, minus the trip.
  protected override chatUrl(): string {
    const { url } = resolveAzureEndpoint({
      baseUrl: this.rawBaseUrl,
      model: this.opts.model,
      apiVersion: this.apiVersion,
    });
    if (!this.opts.apiKey?.trim()) {
      throw new ProviderError(
        "Azure OpenAI: set DFIR_AI_KEY_AZURE (or the model's own key field) to the resource key. API-key sign-in only; Entra ID is not supported yet.",
        "auth",
      );
    }
    return url;
  }

  protected override authHeaders(): Record<string, string> {
    return { "api-key": this.opts.apiKey };
  }

  // A redirect would carry the api-key header to wherever it points: refuse it.
  protected override fetchOptions(): Pick<RequestInit, "redirect"> {
    return { redirect: "error" };
  }
}
