// Where an Azure OpenAI chat request goes (#3111). Pure: no network.
//
// Microsoft documents two request shapes, both with the key in an `api-key` header:
//   - v1:     POST https://<resource>.openai.azure.com/openai/v1/chat/completions
//             (the OpenAI body; the deployment name goes in `model`; no api-version)
//   - legacy: POST https://<resource>.openai.azure.com/openai/deployments/<deployment>/chat/completions
//             ?api-version=<YYYY-MM-DD[-preview]>
// The analyst may type the resource root, the v1 root, or paste a legacy "Target URI" from the portal.
// An explicit /openai/v1 path always means v1, even when DFIR_AI_AZURE_API_VERSION is set (that setting
// is shared by every role). Any path before /openai is kept, so a gateway route prefix survives. The host
// is never checked: API Management gateways and custom domains are legitimate.
import { ProviderConfigError, type ProviderError } from "./provider.js";
import { validateBaseUrl } from "./urlValidation.js";

export interface AzureEndpointInput {
  baseUrl: string | undefined;
  /** The role's model field: the Azure deployment name. */
  model: string;
  /** DFIR_AI_AZURE_API_VERSION. An api-version in the base URL itself wins over it. */
  apiVersion?: string;
}

export type AzureEndpoint =
  { mode: "v1"; url: string } | { mode: "deployment"; url: string; deployment: string; apiVersion: string };

/** A Claude-in-Microsoft-Foundry host: `<resource>.services.ai.azure.com` (or the Azure Government `.us`). */
export function isFoundryHost(baseUrl: string): boolean {
  try {
    return /\.services\.ai\.azure\.(com|us)$/i.test(new URL(baseUrl).hostname);
  } catch {
    return false;
  }
}

const API_VERSION = /^\d{4}-\d{2}-\d{2}(-preview)?$/;

function configError(message: string): ProviderError {
  return new ProviderConfigError(`Azure OpenAI: ${message}`, "other");
}

function parseBaseUrl(raw: string | undefined): URL {
  const trimmed = raw?.trim();
  if (!trimmed) {
    throw configError(
      "set the Azure base URL (DFIR_AI_BASE_URL_AZURE), for example https://<resource>.openai.azure.com/openai/v1.",
    );
  }
  let url: URL;
  try {
    url = new URL(trimmed);
  } catch {
    throw configError(
      "the Azure base URL (DFIR_AI_BASE_URL_AZURE) is not a valid URL. It starts with https://.",
    );
  }
  // Checked here, at call time, not at construction: a typo must not stop the server starting.
  const unsafe = validateBaseUrl(trimmed);
  if (unsafe) throw configError(unsafe);
  return url;
}

function decodedDeployment(segment: string): string {
  try {
    return decodeURIComponent(segment);
  } catch {
    throw configError("the deployment name in the base URL is not valid.");
  }
}

/** The deployment a pasted legacy Target URI names, or undefined (no URL, not parseable, no deployment). */
export function azureDeploymentInUrl(baseUrl: string | undefined): string | undefined {
  try {
    const path = new URL(baseUrl?.trim() ?? "").pathname.replace(/\/+$/, "");
    const m = /\/openai\/deployments\/([^/]+)(\/chat\/completions)?$/.exec(path);
    return m ? decodeURIComponent(m[1]) : undefined;
  } catch {
    return undefined;
  }
}

function checkedVersion(version: string): string {
  if (!API_VERSION.test(version)) {
    throw configError(
      `the API version "${version.slice(0, 40)}" is not a dated Azure API version (YYYY-MM-DD).`,
    );
  }
  return version;
}

function deploymentEndpoint(root: string, deployment: string, apiVersion: string): AzureEndpoint {
  const version = checkedVersion(apiVersion);
  return {
    mode: "deployment",
    deployment,
    apiVersion: version,
    url: `${root}/openai/deployments/${encodeURIComponent(deployment)}/chat/completions?api-version=${encodeURIComponent(version)}`,
  };
}

/** The chat completions URL one Azure role posts to, or a ProviderError that says what to fix. */
export function resolveAzureEndpoint(input: AzureEndpointInput): AzureEndpoint {
  const url = parseBaseUrl(input.baseUrl);
  const path = url.pathname.replace(/\/+$/, "");
  const at = path.search(/\/openai(\/|$)/);
  const root = url.origin + (at >= 0 ? path.slice(0, at) : path);
  const rest = at >= 0 ? path.slice(at + "/openai".length) : "";
  const model = input.model.trim();
  if (/^\/v1(\/chat\/completions)?$/.test(rest)) {
    if (!model) throw configError("set the model field to your Azure deployment name.");
    return { mode: "v1", url: `${root}/openai/v1/chat/completions` };
  }
  const version = url.searchParams.get("api-version")?.trim() || input.apiVersion?.trim() || "";
  const pasted = /^\/deployments\/([^/]+)(\/chat\/completions)?$/.exec(rest);
  if (pasted) {
    const deployment = decodedDeployment(pasted[1]);
    if (model && model !== deployment) {
      throw configError(
        `the base URL names deployment "${deployment.slice(0, 64)}" but the model field is "${model.slice(0, 64)}". ` +
          "Use the resource address as the base URL, or make the two match.",
      );
    }
    if (!version) {
      throw configError(
        "a deployment URL needs an API version. Set DFIR_AI_AZURE_API_VERSION, or use the v1 endpoint (…/openai/v1).",
      );
    }
    return deploymentEndpoint(root, deployment, version);
  }
  if (rest !== "") {
    throw configError(
      "the base URL is not an Azure OpenAI endpoint. Use https://<resource>.openai.azure.com/openai/v1 or the resource address.",
    );
  }
  if (!model) throw configError("set the model field to your Azure deployment name.");
  return version
    ? deploymentEndpoint(root, model, version)
    : { mode: "v1", url: `${root}/openai/v1/chat/completions` };
}
