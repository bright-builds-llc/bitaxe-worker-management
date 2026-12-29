import { For, Show, createSignal, onMount } from "solid-js";
import type { security } from "../src/security";
import { passkey, request } from "./api";
import { AccountData } from "./account-data";
import "./security.css";

type Overview = ReturnType<typeof security>;

export function Security(props: { email: string; workOnly?: boolean }) {
  const [overview, setOverview] = createSignal<Overview>();
  const [busy, setBusy] = createSignal(false);
  const [ready, setReady] = createSignal(false);
  const [name, setName] = createSignal("");
  const [message, setMessage] = createSignal("");
  const [problem, setProblem] = createSignal("");
  async function perform(maybeAction?: () => Promise<void>, success = "") {
    if (busy()) return;
    setBusy(true);
    setProblem("");
    setMessage("");
    try {
      await maybeAction?.();
      setOverview(await request<Overview>("security"));
      setMessage(success);
    } catch (e) {
      setReady(false);
      setProblem(e instanceof Error ? e.message : "Please try again.");
    } finally {
      setBusy(false);
    }
  }
  function remove(id: string, name: string) {
    if (!confirm(`Remove ${name} and end its sessions? You will need a different passkey to sign in.`))
      return;
    void perform(async () => {
      await passkey(false);
      await request("security/remove", { id });
      setReady(false);
    }, "Passkey removed. Its sessions have ended.");
  }
  function add() {
    if (!ready()) {
      void perform(async () => {
        await passkey(false);
        setReady(true);
      }, "Choose another device or passkey provider for your backup.");
      return;
    }
    void perform(async () => {
      await passkey(true, name().trim());
      setName("");
      setReady(false);
    }, "Backup saved. Test it in a separate browser before relying on it.");
  }
  async function revokeOthers() {
    await passkey(false);
    await request("security/revoke-others", {});
    setReady(false);
  }
  onMount(() => void perform());
  return (
    <section class="panel account-settings" aria-label="Account settings">
      <h2>Passkeys</h2>
      <p>
        Keep a backup on a separate device. Email and miner access alone cannot recover a lost passkey.
      </p>
      <Show when={overview()}>
        {(data) => (
          <>
            <For each={data().keys}>
              {(key) => (
                <div class="row credential-item">
                  <div>
                    <strong>{key.name}</strong>
                    <small>
                      {key.lastUsed
                        ? `Last verified ${new Date(key.lastUsed).toLocaleString()}`
                        : "No sign-in recorded"}
                    </small>
                  </div>
                  <Show
                    when={
                      key.id !== data().sessions.find((s) => s.current)?.passkey &&
                      data().keys.length > 1
                    }
                    fallback={<span class="ok">Current passkey</span>}
                  >
                    <Show when={!props.workOnly}>
                      <button
                        type="button"
                        disabled={busy()}
                        aria-label={`Remove ${key.name}`}
                        onClick={() => remove(key.id, key.name)}
                      >
                        Remove
                      </button>
                    </Show>
                  </Show>
                </div>
              )}
            </For>
            <Show when={data().keys.length < (props.workOnly ? 2 : 8)}>
              <form
                onSubmit={(event) => {
                  event.preventDefault();
                  add();
                }}
              >
                <label>
                  Backup passkey name
                  <input
                    value={name()}
                    onInput={(event) => setName(event.currentTarget.value)}
                    maxlength={40}
                    pattern="[A-Za-z0-9][A-Za-z0-9 ._\-]{0,39}"
                    required
                    placeholder="Travel security key"
                    disabled={busy() || ready()}
                  />
                </label>
                <div class="actions">
                  <button type="submit" class="primary" disabled={busy()}>
                    {ready() ? "Save backup passkey" : "Verify before adding"}
                  </button>
                  <Show when={ready()}>
                    <button
                      type="button"
                      disabled={busy()}
                      onClick={() => {
                        setReady(false);
                        setMessage("");
                      }}
                    >
                      Cancel
                    </button>
                  </Show>
                </div>
              </form>
            </Show>
            <p role="status">{message()}</p>
            <h3>Signed-in sessions</h3>
            <For each={data().sessions}>
              {(session) => (
                <div class="row credential-item">
                  <strong>
                    {session.name}
                    {session.current ? " · This session" : ""}
                  </strong>
                  <small>Expires {new Date(session.expires).toLocaleString()}</small>
                </div>
              )}
            </For>
            <Show when={!props.workOnly}>
              <button
                type="button"
                disabled={busy() || data().sessions.length < 2}
                onClick={() => perform(revokeOthers, "Other sessions ended.")}
              >
                End other sessions
              </button>
            </Show>
          </>
        )}
      </Show>
      <p class="warn" role="alert">
        {problem()}
      </p>
      <Show when={!props.workOnly}>
        <AccountData email={props.email} />
      </Show>
    </section>
  );
}
