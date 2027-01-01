/**
 * #4417: does a provider's own error text say the prompt does not fit the model? The wordings are
 * the providers' documented or observed ones, matched whole — never a bare "token" or "length",
 * which also appear in unrelated refusals (an output cap set too high, a bad field).
 */
const WORDINGS: readonly RegExp[] = [
  /context_length_exceeded/i, // OpenAI error code
  /maximum context length (is|of)/i, // OpenAI, OpenRouter, vLLM
  /prompt is too long/i, // Anthropic API and Claude Code
  /input length and `?max_tokens`? exceed context limit/i, // Anthropic: fits alone, not with the answer room
  /input is too long for requested model/i, // Claude Code, Bedrock-hosted Claude
  /input token count.{0,40}exceeds the maximum number of tokens/i, // Gemini and Vertex AI
  /exceed_context_size_error/, // llama.cpp server's error type
  /ContextWindowExceededError/, // LiteLLM
];

export const isContextRefusal = (text: string): boolean => WORDINGS.some((rx) => rx.test(text));
