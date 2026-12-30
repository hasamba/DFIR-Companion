export interface HuntChainView {
  key: string;
  spanMs: number;
  flags: string[];
  steps: Array<{
    eventId: string;
    time: string;
    recordedTime?: string;
    gapMs?: number;
    count?: number;
    startTime?: string;
    endTime?: string;
  }>;
}

export interface HuntChainResult {
  dataset: string;
  chains: HuntChainView[];
  events?: Array<{ id: string; severity?: string; asset?: string; description?: string }>;
  matched?: number;
  truncated?: boolean;
  scanned?: number;
  durationMs?: number;
  notes?: string[];
  explanation?: string;
}

export function isSequenceQuery(query: string): boolean;
export function formatGap(ms: number): string;
export function chainStatus(result: HuntChainResult): string;
export function stoppedMessage(error: { name?: string; message?: string } | null): string;
export function stoppedHtml(message: string): string;
export function renderChains(result: HuntChainResult, selected?: ReadonlySet<string>): string;
export function chainRows(result: HuntChainResult): Array<Record<string, string | number | undefined>>;
export function chainExport(
  run: unknown,
  result: HuntChainResult,
  caseId: string,
): { csv: string; fileName: string; label: string };
export function promoteChain(
  caseId: string,
  chain: HuntChainView,
  request?: (url: string, init: { body: string }) => Promise<unknown>,
): Promise<string>;
