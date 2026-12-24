import { GateProgress } from "./gate-progress";
import { createSignal, For, onCleanup, Show } from "solid-js";
import { type Fleet, passkey, request } from "./api";
type Account = Fleet["subscription"];
const utc = (ms: number) => new Date(ms).toUTCString();

export function Subscription(props: { account: Account; refresh: () => Promise<void> }) {
  const [busy, setBusy] = createSignal(false);
  const [confirmed, setConfirmed] = createSignal(false);
  const [message, setMessage] = createSignal("");
  let maybeTimer: ReturnType<typeof setTimeout> | undefined;
  onCleanup(() => clearTimeout(maybeTimer));
  async function confirm() {
    await passkey(false);
    setConfirmed(true);
    clearTimeout(maybeTimer);
    maybeTimer = setTimeout(() => setConfirmed(false), 4 * 60_000);
  }
  async function check() {
    const status = await request<Account>("renewals/status", {});
    setMessage(
      status.pending
        ? "Gate is still processing this attempt. Keep the work tab open."
        : "Status updated. Check the receipts below before starting again.",
    );
    setConfirmed(false);
  }
  async function run(operation: () => Promise<void>) {
    setBusy(true);
    setMessage("");
    try {
      await operation();
      await props.refresh();
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Please try again.");
    } finally {
      setBusy(false);
    }
  }
  return (
    <section class="panel subscription" aria-label="Account subscription">
      <div class="row">
        <div>
          <small class="eyebrow">ACCOUNT · ALL MINERS</small>
          <h2 classList={{ warn: props.account.paused }}>
            {props.account.paused
              ? "Monitoring paused"
              : !props.account.enforced
                ? "Pilot access"
                : props.account.status === "grace"
                  ? "Grace period"
                  : props.account.receipts.length
                    ? "Active"
                    : "30-day trial"}
          </h2>
        </div>
        <Show when={props.account.enabled || (props.account.pending && props.account.canReconcile)}>
          <Show
            when={!props.account.pending}
            fallback={
              <button type="button" disabled={busy()} onClick={() => run(check)}>
                Check renewal
              </button>
            }
          >
            <Show
              when={confirmed()}
              fallback={
                <button type="button" class="primary" disabled={busy()} onClick={() => run(confirm)}>
                  Renew account
                </button>
              }
            >
              <a
                class="button primary"
                href="/reference/subscription-renewal.html"
                target="_blank"
                rel="noopener noreferrer"
                onClick={() => setConfirmed(false)}
              >
                Review terms in Gate ↗
              </a>
            </Show>
          </Show>
        </Show>
      </div>
      <div class="term">
        <div>
          <small>Term ends</small>
          <strong>{utc(props.account.expiresAt)}</strong>
        </div>
        <div>
          <small>Grace ends</small>
          <strong>{utc(props.account.graceUntil)}</strong>
        </div>
      </div>
      <Show when={props.account.paused}>
        <p class="warn">
          Your miners are still paired. Renew to resume readings, alerts and new pairings. Retained
          history is still available to export.
        </p>
      </Show>
      <Show when={!props.account.enforced}>
        <p>Access limits are disabled during this pilot.</p>
      </Show>
      <Show when={props.account.enabled || props.account.pending}>
        <p>
          One dedicated Gate session adds 30 days for every miner. Review the test terms and choose a
          worker before mining starts.
        </p>
        <Show when={props.account.pending}>
          {(attempt) => (
            <>
              <p class="warn">
                Attempt deadline {utc(attempt().expiresAt)}. If the Gate tab closed, check the outcome
                here before repeating any work.
              </p>
              <GateProgress actionReference={attempt().actionReference} />
            </>
          )}
        </Show>
      </Show>
      <Show when={message()}>
        <p role="status">{message()}</p>
      </Show>
      <Show when={props.account.receipts.length}>
        <details>
          <summary>Renewal receipts ({props.account.receipts.length})</summary>
          <For each={props.account.receipts}>
            {(receipt) => (
              <div class="notice">
                <strong>{utc(receipt.acceptedAt)} · +30 days</strong>
                <small>
                  {receipt.expectedHashes.toLocaleString()} verified expected hashes · Test work only
                </small>
                <small>
                  {utc(receipt.previousExpiresAt)} → {utc(receipt.expiresAt)}
                </small>
                <small>Receipt {receipt.actionReference.slice(-10)}</small>
              </div>
            )}
          </For>
        </details>
      </Show>
    </section>
  );
}
