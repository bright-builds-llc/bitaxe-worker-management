import { createEffect, createMemo, createSignal, onCleanup, Show } from "solid-js";
import { maybeReport, threshold } from "./progress";

export function GateProgress(props: { actionReference: string }) {
  const [report, setReport] = createSignal<ReturnType<typeof maybeReport>>();
  // Fleet polls replace pending objects. Preserve reports for an unchanged reference only.
  const reference = createMemo(() => props.actionReference);
  createEffect(() => {
    const current = reference();
    setReport(undefined);
    if (typeof BroadcastChannel === "undefined") return;
    const channel = new BroadcastChannel("bwg.renewal.progress.v1");
    let expires = 0;
    let maybeTimer: ReturnType<typeof setTimeout> | undefined;
    function expire() {
      if (Date.now() >= expires) setReport(undefined);
    }
    channel.onmessage = (event) => {
      const maybeNext = maybeReport(event.data, current);
      if (!maybeNext) return;
      clearTimeout(maybeTimer);
      setReport(maybeNext);
      expires = Date.now() + 45_000;
      maybeTimer = setTimeout(() => setReport(undefined), 45_000);
    };
    document.addEventListener("visibilitychange", expire);
    onCleanup(() => {
      clearTimeout(maybeTimer);
      document.removeEventListener("visibilitychange", expire);
      channel.close();
    });
  });
  return (
    <Show when={report()}>
      {(value) => (
        <div class="gate-progress">
          <strong>Gate tab report · {value().worker}</strong>
          <progress aria-label="Work reported by Gate tab" max={threshold} value={value().hashes} />
          <small>
            {value().hashes.toLocaleString()} of {threshold.toLocaleString()} expected hashes · Awaiting
            account receipt
          </small>
        </div>
      )}
    </Show>
  );
}
