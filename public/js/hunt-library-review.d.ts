export declare function renderReview(review: object, text: { name: string; description: string }): string;
export declare function rewrittenPreview(
  query: string,
  marks: readonly object[],
  picks: readonly { start: number; varName: string }[],
): string;
export declare function needsCheck(
  marks: readonly object[],
  picks: readonly { start: number; varName: string }[],
): boolean;
export declare function openReview(options: { caseId: string; huntId: string; onSaved: () => void }): Promise<void>;
