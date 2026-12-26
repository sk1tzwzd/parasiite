/** Cooperative controls supplied only to certified campaign connectors. */
export interface ExecutionControl {
  signal: AbortSignal;
  /** Reserve a consequential connector operation before any network activity. */
  beforeOperation: () => Promise<void>;
  /** Account for returned target data, not the size of local request payloads. */
  accountResponseBytes: (bytes: number) => Promise<void>;
}

export function throwIfAborted(signal: AbortSignal): void {
  if (signal.aborted) throw signal.reason instanceof Error ? signal.reason : new Error("Campaign cancelled.");
}
