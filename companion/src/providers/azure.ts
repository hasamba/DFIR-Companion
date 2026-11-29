import { OpenAIProvider, type OpenAIOptions } from "./openai.js";
import { resolveAzureEndpoint } from "./azureEndpoint.js";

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
  private readonly apiVersion: string | undefined;
  constructor(opts: AzureOpenAIOptions) {
    super({ ...opts, baseUrl: opts.baseUrl ?? "" });
    this.apiVersion = opts.apiVersion;
  }

  protected override chatUrl(): string {
    return resolveAzureEndpoint({
      baseUrl: this.baseUrl,
      model: this.opts.model,
      apiVersion: this.apiVersion,
    }).url;
  }

  protected override authHeaders(): Record<string, string> {
    return { "api-key": this.opts.apiKey };
  }

  // A redirect would carry the api-key header to wherever it points: refuse it.
  protected override fetchOptions(): Pick<RequestInit, "redirect"> {
    return { redirect: "error" };
  }
}
