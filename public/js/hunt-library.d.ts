export declare function renderLibrary(entries: readonly object[]): string;
export declare function importSummary(result: {
  added: string[];
  renamed: { from: string; to: string }[];
  skipped: string[];
  rejected: { name: string; reason: string }[];
}): string;
