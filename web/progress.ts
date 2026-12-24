// A same-origin report is display-only. Only a durable management receipt grants service.
export const threshold = 2 ** 46;
export function maybeReport(data: unknown, pendingReference: string) {
  if (!data || typeof data !== "object") return;
  const { actionReference, verifiedHashes, worker } = data as Record<string, unknown>;
  if (
    actionReference !== pendingReference ||
    typeof verifiedHashes !== "string" ||
    !/^(0|[1-9]\d{0,13})$/.test(verifiedHashes) ||
    Number(verifiedHashes) > threshold ||
    typeof worker !== "string" ||
    !/^[ -~]{1,64}$/.test(worker) ||
    !worker.trim()
  )
    return;
  return { worker: worker.trim(), hashes: Number(verifiedHashes) };
}
