const TONE: Record<string, string> = {
  DONE: "badge badge-success",
  RUNNING: "badge badge-warning",
  PENDING: "badge",
  ERROR: "badge badge-danger",
};

const LABEL: Record<string, string> = {
  DONE: "Done",
  RUNNING: "Running",
  PENDING: "Queued",
  ERROR: "Failed",
};

/** Scan status pill (DONE / RUNNING / PENDING / ERROR). */
export function StatusBadge({ status }: { status: string }) {
  return <span className={TONE[status] ?? "badge"}>{LABEL[status] ?? status}</span>;
}
