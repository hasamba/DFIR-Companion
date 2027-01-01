// Types for findCode.mjs, which has to be .mjs: find-code.mjs runs it under plain `node`.
export interface SearchRecord {
  name: string;
  text: string;
}
export interface GlossaryTerm {
  term: string;
  also: string[];
  what: string;
  files: string[];
}
export function splitWords(text: string): string[];
export function describeSource(source: string): string;
export function searchRecords<T extends SearchRecord>(records: T[], query: string): T[];
export function searchGlossary<T extends GlossaryTerm>(terms: T[], query: string): T[];
export function parseCsv(text: string): Record<string, string>[];
export function pathsIn(text: string): string[];
