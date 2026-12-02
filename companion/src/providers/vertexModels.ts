// The Settings model picker's starting list for Vertex AI (#3155). Gemini models only: Claude on
// Vertex stays on the claude-code route. A static list (listing a project's models needs the Model
// Garden API); every entry can be replaced by typing an ID. Sources: Vertex AI "Model versions and
// lifecycle" (2026-12); the gemini-2.5 line was retired on 2026-10-20. Every listed model reads images.
const CATALOG: readonly string[] = [
  "gemini-4-argon",
  "gemini-3.8-flash",
  "gemini-3.5-flash",
  "gemini-3.5-flash-lite",
  "gemini-3.1-flash-lite",
];

export const VERTEX_CATALOG_NOTE =
  "A starting list of current Gemini models on Vertex AI. What your project can call depends on its region — type any Gemini model ID from Model Garden. Claude on Vertex runs through the Claude Code provider instead.";

export function vertexCatalog(): string[] {
  return [...CATALOG].sort((a, b) => a.localeCompare(b));
}
