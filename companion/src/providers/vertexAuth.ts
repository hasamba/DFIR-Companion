// Google Cloud credentials for the Vertex AI provider (#3155).
//
// The token comes from google-auth-library's Application Default Credentials, as the operator set
// them up on this machine: GOOGLE_APPLICATION_CREDENTIALS (a service-account key file) in the
// server's environment, a gcloud `auth application-default login`, or the metadata server on GCP.
// There is deliberately no Settings field for a credentials path: Settings must not be able to
// change how the server signs in. The library caches the access token and refreshes it before it
// expires, so every request asks it for headers and nothing is cached here.
// Errors never carry the key-file path or the library's own text (it can contain the path).
import { GoogleAuth } from "google-auth-library";
import { ProviderError } from "./provider.js";

export const VERTEX_SCOPE = "https://www.googleapis.com/auth/cloud-platform";

/** The part of a google-auth-library client the provider uses. Tests pass their own. */
export interface VertexHeaderSource {
  getRequestHeaders(url?: string): Promise<Headers | Record<string, string>>;
}

/** ADC with the cloud-platform scope. The project is passed so the library never looks one up. */
export function defaultVertexAuth(projectId: string): VertexHeaderSource {
  return new GoogleAuth({ scopes: [VERTEX_SCOPE], projectId });
}

const CREDENTIALS_ADVICE =
  "Google Vertex AI: no usable Google Cloud credentials. Set GOOGLE_APPLICATION_CREDENTIALS in the server's environment to a service-account key file, run `gcloud auth application-default login`, or run on GCP with an attached service account, then restart.";

/** Lower-case header names to values, from the library's Headers or a plain object. */
export function headerRecord(h: Headers | Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  if (typeof (h as Headers).forEach === "function" && typeof (h as Headers).get === "function") {
    (h as Headers).forEach((value, name) => {
      out[name.toLowerCase()] = value;
    });
    return out;
  }
  for (const [name, value] of Object.entries(h))
    if (typeof value === "string") out[name.toLowerCase()] = value;
  return out;
}

function aborted(signal: AbortSignal): Promise<never> {
  return new Promise((_, reject) => {
    const fail = () =>
      reject(
        new ProviderError(
          "Google Vertex AI: timed out or cancelled while getting Google Cloud credentials",
          "transport",
        ),
      );
    if (signal.aborted) fail();
    else signal.addEventListener("abort", fail, { once: true });
  });
}

/** The Authorization header (and any quota-project header) for one Vertex request. */
export async function vertexAuthHeaders(
  source: VertexHeaderSource,
  url: string,
  signal: AbortSignal,
): Promise<Record<string, string>> {
  let headers: Record<string, string>;
  try {
    headers = headerRecord(await Promise.race([source.getRequestHeaders(url), aborted(signal)]));
  } catch (err) {
    if (err instanceof ProviderError) throw err;
    throw new ProviderError(CREDENTIALS_ADVICE, "auth");
  }
  if (signal.aborted) await aborted(signal); // a token that arrived late never starts the POST
  if (!/^Bearer \S/.test(headers.authorization ?? "")) throw new ProviderError(CREDENTIALS_ADVICE, "auth");
  return headers;
}
