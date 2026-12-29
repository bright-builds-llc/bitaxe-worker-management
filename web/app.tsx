import { render } from "solid-js/web";
import { createSignal, onMount, Show, Switch, Match } from "solid-js";
import { type Profile, passkey, request, unlockSignup } from "./api";
import { Dashboard } from "./dashboard";
import "./style.css";

declare const __BUILD__: { version: string; revision: string; built: string; run?: string };
const repo = "https://github.com/bright-builds-llc/bitaxe-worker-management";
function Footer() {
  const build = __BUILD__;
  return (
    <footer>
      <a href={repo} target="_blank" rel="noopener noreferrer">
        ◈ GitHub · MIT
      </a>
      <span>v{build.version}</span>
      <Show when={build.revision !== "Unavailable"} fallback={<span>Revision unavailable</span>}>
        <a href={`${repo}/commit/${build.revision}`} target="_blank" rel="noopener noreferrer">
          {build.revision.slice(0, 8)}
        </a>
      </Show>
      <Show when={build.run} fallback={<span>Built {build.built}</span>}>
        <a href={`${repo}/actions/runs/${build.run}`} target="_blank" rel="noopener noreferrer">
          Built {build.built}
        </a>
      </Show>
    </footer>
  );
}
function Welcome(props: { refresh: () => Promise<void>; enroll: boolean }) {
  const [step, setStep] = createSignal<"home" | "pending" | "email" | "code" | "existing">("home");
  const [busy, setBusy] = createSignal(false);
  const [problem, setProblem] = createSignal("");
  const [email, setEmail] = createSignal("");
  const [code, setCode] = createSignal("");
  async function run(f: () => Promise<unknown>) {
    setBusy(true);
    setProblem("");
    try {
      await f();
    } catch (e) {
      setProblem(e instanceof Error ? e.message : "Please try again.");
    } finally {
      setBusy(false);
    }
  }
  onMount(() => {
    const ref = new URLSearchParams(location.search).get("actionReference");
    if (location.pathname !== "/signup" || !ref || props.enroll) return;
    setStep("pending");
    void run(async () => {
      try {
        const { emailBound } = await unlockSignup(ref);
        setStep(emailBound ? "code" : "email");
      } catch {
        setStep("home");
        throw new Error(
          "Signup could not be unlocked. Use the same browser and complete a fresh mining session.",
        );
      }
    });
  });
  return (
    <main class="welcome">
      <div class="intro">
        <small class="eyebrow">BITAXE / REMOTE MONITORING</small>
        <h1>
          Keep your miners
          <br /> in <span>view.</span>
        </h1>
        <p>
          Track hashrate, power and temperature from anywhere. Compare miners and get notified when one
          needs attention.
        </p>
        <div class="motif" aria-hidden="true">
          <svg viewBox="0 0 600 120">
            <title>Illustration of two miners</title>
            <defs>
              <pattern id="dots" width="20" height="20" patternUnits="userSpaceOnUse">
                <circle cx="1" cy="1" r="1" fill="#465658" />
              </pattern>
            </defs>
            <rect width="600" height="120" fill="url(#dots)" />
            <path
              d="M0 79 L30 72 52 78 84 40 114 68 152 59 192 77 214 58 246 56 270 31 302 44 337 42 370 49 384 31 423 38 455 23 489 33 521 21 553 33 581 22"
              fill="none"
              stroke="#68e5bd"
              stroke-width="2.5"
            />
            <path
              d="M0 107 L61 92 81 96 114 81 143 90 167 83 217 96 248 79 293 93 330 63 355 76 400 68 435 79 470 66 510 71 545 55 581 59"
              fill="none"
              stroke="#ffaf6d"
              stroke-width="2.5"
            />
            <circle cx="581" cy="22" r="5" fill="#68e5bd" />
            <circle cx="581" cy="59" r="5" fill="#ffaf6d" />
          </svg>
        </div>
      </div>
      <section class="panel access">
        <Switch>
          <Match when={props.enroll}>
            <small class="eyebrow">EMAIL VERIFIED</small>
            <h2>Save a passkey</h2>
            <p>Use your device’s passkey to sign in and authorize each new miner.</p>
            <button
              type="button"
              class="primary"
              disabled={busy()}
              onClick={() =>
                run(async () => {
                  await passkey(true);
                  await props.refresh();
                })
              }
            >
              Create passkey
            </button>
          </Match>
          <Match when={step() === "home" || step() === "existing"}>
            <h2>Sign in</h2>
            <p>Use a registered passkey, including a backup if you lost your usual device.</p>
            <button
              type="button"
              class="primary"
              disabled={busy()}
              onClick={() =>
                run(async () => {
                  await passkey(false);
                  await props.refresh();
                })
              }
            >
              Sign in with a passkey
            </button>
            <hr />
            <h3>New to Bitaxe Fleet?</h3>
            <p>
              Complete a Bitcoin Work Gate challenge to unlock email signup. Review the payout terms
              before mining.
            </p>
            <a class="button" href="/reference/account-creation.html">
              Start a mining session ↗
            </a>
          </Match>
          <Match when={step() === "pending"}>
            <h2>Checking your proof…</h2>
          </Match>
          <Match when={step() === "email"}>
            <small class="eyebrow">WORK VERIFIED</small>
            <h2>Verify your email</h2>
            <p>One address per challenge. Check it carefully before continuing.</p>
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void run(async () => {
                  await request("signup/email", { email: email().trim() });
                  setStep("code");
                });
              }}
            >
              <label>
                Email address
                <input
                  required
                  type="email"
                  autocomplete="email"
                  onInput={(e) => setEmail(e.currentTarget.value)}
                />
              </label>
              <button type="submit" class="primary" disabled={busy()}>
                Send verification code
              </button>
            </form>
          </Match>
          <Match when={step() === "code"}>
            <h2>Check your inbox</h2>
            <p>Enter the 8-digit code before your 10-minute signup session expires.</p>
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void run(async () => {
                  await request("signup/verify", { code: code() });
                  setStep("existing");
                  await props.refresh();
                });
              }}
            >
              <label>
                Verification code
                <input
                  required
                  autocomplete="one-time-code"
                  inputmode="numeric"
                  pattern="[0-9]{8}"
                  maxlength={8}
                  onInput={(e) => setCode(e.currentTarget.value)}
                />
              </label>
              <button type="submit" class="primary" disabled={busy()}>
                Verify email
              </button>
            </form>
          </Match>
        </Switch>
        <p role="alert">{problem()}</p>
      </section>
    </main>
  );
}

function App() {
  const [profile, setProfile] = createSignal<Profile>();
  const [error, setError] = createSignal(false);
  async function refresh() {
    const next = await request<Profile>("session");
    if (next.state !== "anonymous") history.replaceState({}, "", "/");
    setProfile(next);
  }
  onMount(() => {
    void refresh().catch(() => setError(true));
  });
  async function logout() {
    await request("logout", {});
    location.replace("/");
  }
  return (
    <>
      <header>
        <a class="wordmark" href="/">
          <span>▥</span> Bitaxe Fleet
        </a>
        <small>BRIGHT BUILDS</small>
      </header>
      <Show
        when={profile()}
        fallback={<main>{error() ? "Could not load session. Refresh to retry." : "Loading…"}</main>}
      >
        {(user) => (
          <Show
            when={user().state === "signed-in"}
            fallback={<Welcome enroll={user().state === "enroll"} refresh={refresh} />}
          >
            <Dashboard profile={user()} logout={logout} />
          </Show>
        )}
      </Show>
      <Footer />
    </>
  );
}
const maybeRoot = document.getElementById("root");
if (!maybeRoot) throw new Error("Missing application root");
render(App, maybeRoot);
