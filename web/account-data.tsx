import { createSignal, Show } from "solid-js";
import { passkey, request } from "./api";

function download(data: unknown) {
  const file = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(file);
  const link = document.createElement("a");
  link.href = url;
  link.download = "bitaxe-account.json";
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 30_000);
}

/** Account controls remain available after the monitoring term ends. */
export function AccountData(props: { email: string }) {
  const [busy, setBusy] = createSignal(false);
  const [message, setMessage] = createSignal("");
  const [confirmation, setConfirmation] = createSignal("");
  const [removing, setRemoving] = createSignal(false);

  async function verify(action: "export" | "close") {
    if (busy()) return;
    setBusy(true);
    setMessage("");
    try {
      await passkey(false);
      if (action === "export") {
        const data = await request<{ email: string }>("account/export", {});
        if (data.email !== props.email)
          throw new Error("The signed-in account changed. Reload this page.");
        download(data);
        setMessage("Download requested. Keep the file private.");
        return;
      }
      await request("account/close", { email: props.email, confirmation: confirmation() });
      window.location.replace("/");
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Could not complete the request.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-label="Account data">
      <h3>Account data</h3>
      <p>
        Download your profile, passkey names, miner history, alerts and renewal records as a private JSON
        file.
      </p>
      <button type="button" disabled={busy()} onClick={() => verify("export")}>
        Download account data
      </button>
      <p>
        Selling a miner? Revoke it first. A new owner needs a new device identity and their own pairing
        proof. Your history and subscription stay private.
      </p>
      <Show
        when={removing()}
        fallback={
          <button type="button" class="warn" disabled={busy()} onClick={() => setRemoving(true)}>
            Delete account
          </button>
        }
      >
        <p>
          Deleting <strong>{props.email}</strong> permanently removes your sign-in access, profile,
          monitoring history and alerts. All paired identities will be revoked. Local mining settings
          stay unchanged.
        </p>
        <p>
          We keep records of closure, spent work, renewals and revocations to prevent replay. Existing
          backups can retain earlier data. Export your data first.
        </p>
        <label>
          Type DELETE to confirm
          <input
            autocomplete="off"
            spellcheck={false}
            disabled={busy()}
            value={confirmation()}
            onInput={(event) => setConfirmation(event.currentTarget.value)}
          />
        </label>
        <div class="actions">
          <button
            type="button"
            disabled={busy()}
            onClick={() => {
              setRemoving(false);
              setConfirmation("");
              setMessage("");
            }}
          >
            Cancel
          </button>
          <button
            type="button"
            class="warn"
            disabled={busy() || confirmation() !== "DELETE"}
            onClick={() => verify("close")}
          >
            Confirm deletion with passkey
          </button>
        </div>
      </Show>
      <p role="status">{busy() ? "Confirm with your passkey…" : message()}</p>
    </section>
  );
}
