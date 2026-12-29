import { Security } from "./security";
import { Subscription } from "./subscription";
import { createSignal, createMemo, For, Show, onMount, onCleanup } from "solid-js";
import { type Device, type Fleet, type Profile, passkey, pairUsb, request } from "./api";
import { Chart, format, metrics, type Metric } from "./chart";

function latest(device: Device) {
  const s = device.sample;
  const age = device.seen ? new Date(device.seen).toLocaleTimeString() : "No reading yet";
  const rate = s && s.hashrateMh / 1000;
  const watts = s && s.powerMw / 1000;
  return (
    <>
      <td>
        <strong>{device.label}</strong>
        <small>{s ? `${s.model} · ${s.firmware}` : "Awaiting telemetry"}</small>
      </td>
      <td>
        <span classList={{ ok: device.state === "Online", warn: device.state !== "Online" }}>
          {device.state === "Online" ? (s?.mining ? "Mining" : "Idle") : device.state}
        </span>
        <small>{age}</small>
        <Show when={s}>
          <small>
            #{s?.sequence} · {device.reconnects} reconnects
          </small>
        </Show>
      </td>
      <td data-label="GH/s">{rate === null ? "—" : format(rate)}</td>
      <td data-label="Power (W)">{watts === null ? "—" : format(watts)}</td>
      <td data-label="J/TH">{watts !== null && rate ? format((1000 * watts) / rate) : "—"}</td>
      <td data-label="Temperature (°C)" classList={{ warn: device.hot }}>
        {s?.temperatureMilliC ? format(s.temperatureMilliC / 1000) : "—"}
      </td>
      <td data-label="Fan RPM">{s ? format(s.fanRpm) : "—"}</td>
      <td data-label="Accepted / Rejected">
        {s ? `${format(s.accepted)} / ${format(s.rejected)}` : "—"}
        <Show when={device.counterResets}>
          <small>{device.counterResets} counter resets</small>
        </Show>
      </td>
    </>
  );
}
type PairStep = "start" | "connect" | "simulate";
function Pair(props: { done: () => void; cancel: () => void }) {
  const [label, setLabel] = createSignal("");
  const [step, setStep] = createSignal<PairStep>("start");
  const [problem, setProblem] = createSignal("");
  const [busy, setBusy] = createSignal(false);
  const [nonce, setNonce] = createSignal("");
  const [proof, setProof] = createSignal("");
  async function pair() {
    setBusy(true);
    setProblem("");
    try {
      if (step() === "start") {
        await passkey(false);
        setStep("connect");
        return;
      }
      if (step() === "simulate") {
        const { publicKey, signature } = JSON.parse(proof());
        await request("pair", { label: label(), nonce: nonce(), publicKey, signature });
      } else await pairUsb(label());
      props.done();
    } catch (e) {
      setProblem(e instanceof Error ? e.message : "Pairing failed");
    } finally {
      setBusy(false);
    }
  }
  async function simulator() {
    try {
      const result = await request<{ nonce: string }>("pair/challenge", {});
      setNonce(result.nonce);
      setStep("simulate");
    } catch {
      setProblem("Confirm your passkey again.");
      setStep("start");
    }
  }
  return (
    <section class="panel pair">
      <div class="row">
        <h2>Pair a miner</h2>
        <button type="button" onClick={props.cancel}>
          Cancel
        </button>
      </div>
      <p>
        Confirm your passkey. Connect the miner by USB and approve this browser’s serial port request.
      </p>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void pair();
        }}
      >
        <label>
          Miner name
          <input
            required
            pattern="[A-Za-z0-9][A-Za-z0-9 ._\-]{0,39}"
            maxlength={40}
            placeholder="Workshop"
            value={label()}
            onInput={(e) => setLabel(e.currentTarget.value)}
          />
        </label>
        <Show when={step() === "simulate"}>
          <p>Paste this challenge into the local simulator.</p>
          <code>{nonce()}</code>
          <label>
            Simulator proof
            <input required onInput={(e) => setProof(e.currentTarget.value)} />
          </label>
        </Show>
        <button type="submit" class="primary" disabled={busy()}>
          {step() === "start"
            ? "Confirm passkey"
            : step() === "simulate"
              ? "Pair simulator"
              : "Select USB miner"}
        </button>
        <Show when={step() === "connect" && ["localhost", "127.0.0.1"].includes(location.hostname)}>
          <button type="button" onClick={simulator}>
            Use local simulator
          </button>
        </Show>
      </form>
      <p role="alert">{problem()}</p>
    </section>
  );
}

export function Dashboard(props: { profile: Profile; logout: () => void }) {
  const [data, setData] = createSignal<Fleet>();
  const [metric, setMetric] = createSignal<Metric>("hashrate");
  const [period, setPeriod] = createSignal("24h");
  const [hourly, setHourly] = createSignal(props.profile.hourly);
  const [selected, setSelected] = createSignal("");
  const [settings, setSettings] = createSignal(false);
  const [pairing, setPairing] = createSignal(false);
  const [problem, setProblem] = createSignal("");
  const [disconnected, setDisconnected] = createSignal(false);
  let epoch = 0;
  async function refresh() {
    const n = ++epoch;
    try {
      const result = await request<Fleet>(`fleet?period=${period()}`);
      if (n !== epoch) return;
      setData(result);
      setDisconnected(false);
    } catch {
      setDisconnected(true);
    }
  }
  onMount(() => {
    void refresh();
    const t = setInterval(refresh, 10000);
    onCleanup(() => clearInterval(t));
  });
  async function act(f: () => Promise<unknown>) {
    setProblem("");
    try {
      await f();
      await refresh();
    } catch (e) {
      setProblem(e instanceof Error ? e.message : "Please retry");
    }
  }
  async function remove(device: Device) {
    if (
      !confirm(
        "Revoke " +
          device.label +
          " and delete its history? This blocks the device identity from reconnecting.",
      )
    )
      return;
    await act(async () => {
      await passkey(false);
      await request("revoke", { id: device.id });
      setSelected("");
    });
  }
  const current = createMemo(() => data()?.devices.filter((d) => d.state === "Online") ?? []);
  const totalRate = () => current().reduce((sum, d) => sum + (d.sample?.hashrateMh ?? 0), 0) / 1e6;
  const totalPower = () => current().reduce((sum, d) => sum + (d.sample?.powerMw ?? 0), 0) / 1000;
  const alerts = () => data()?.alerts ?? [];
  return (
    <main>
      <div class="row">
        <div>
          <small class="eyebrow">BRIGHT BUILDS / MONITORING</small>
          <h1>Your fleet</h1>
        </div>
        <div class="actions">
          <button type="button" aria-expanded={settings()} onClick={() => setSettings(!settings())}>
            Account settings
          </button>
          <button type="button" onClick={props.logout}>
            Sign out
          </button>
          <Show when={!props.profile.workOnly}>
            <button
              type="button"
              class="primary"
              disabled={!data() || data()?.subscription.paused}
              onClick={() => setPairing(true)}
            >
              + Pair miner
            </button>
          </Show>
        </div>
      </div>
      <p class="identity">{props.profile.email}</p>
      <Show when={props.profile.workOnly}>
        <p class="warn">
          Work-only regtest trial. Add a disposable backup in Account settings and sign in with it before
          renewal. Miner pairing is disabled.
        </p>
      </Show>
      <Show when={settings()}>
        <Security email={props.profile.email} workOnly={props.profile.workOnly} />
      </Show>
      <Show when={disconnected()}>
        <p class="warn">
          Connection interrupted. Readings may be stale.{" "}
          <button type="button" onClick={refresh}>
            Retry
          </button>
        </p>
      </Show>
      <p role="alert">{problem()}</p>
      <Show when={data()}>
        {(value) => <Subscription account={value().subscription} refresh={refresh} />}
      </Show>
      <Show when={pairing() && !data()?.subscription.paused}>
        <Pair
          cancel={() => setPairing(false)}
          done={() => {
            setPairing(false);
            void refresh();
          }}
        />
      </Show>
      <Show
        when={props.profile.workOnly ? undefined : data()}
        fallback={props.profile.workOnly ? null : <p>Loading fleet…</p>}
      >
        {(value) => (
          <>
            <Show when={!value().subscription.paused}>
              <section class="stats">
                <For
                  each={[
                    ["Online", `${current().length} / ${value().devices.length}`, "miners"],
                    ["Hashrate", format(totalRate()), "TH/s"],
                    ["Power", format(totalPower()), "W"],
                    ["Efficiency", totalRate() ? format(totalPower() / totalRate()) : "—", "J/TH"],
                  ]}
                >
                  {(stat) => (
                    <div>
                      <small>{stat[0]}</small>
                      <strong>
                        {stat[1]} <em>{stat[2]}</em>
                      </strong>
                    </div>
                  )}
                </For>
              </section>
            </Show>
            <section class="panel">
              <div class="row">
                <h2>Performance</h2>
                <div class="actions">
                  <select
                    aria-label="Compare"
                    value={selected()}
                    onChange={(e) => setSelected(e.currentTarget.value)}
                  >
                    <option value="">All miners</option>
                    <For each={value().devices}>
                      {(d) => (
                        <option value={d.id} selected={selected() === d.id}>
                          {d.label}
                        </option>
                      )}
                    </For>
                  </select>
                  <select
                    aria-label="Metric"
                    onChange={(e) => setMetric(e.currentTarget.value as Metric)}
                  >
                    <For each={Object.keys(metrics) as Metric[]}>
                      {(m) => <option value={m}>{metrics[m].join(" · ")}</option>}
                    </For>
                  </select>
                  <select
                    aria-label="History"
                    value={period()}
                    onChange={(e) => {
                      setPeriod(e.currentTarget.value);
                      void refresh();
                    }}
                  >
                    <option value="24h">24 hours</option>
                    <Show when={hourly()}>
                      <option value="30d">30 days</option>
                    </Show>
                  </select>
                  <a class="button" href={`/api/export?period=${period()}&device=${selected()}`}>
                    Export CSV ↓
                  </a>
                </div>
              </div>
              <Chart data={value()} metric={metric()} selected={selected()} />
              <div class="row">
                <label class="check">
                  <input
                    disabled={value().subscription.paused && !hourly()}
                    type="checkbox"
                    checked={hourly()}
                    onChange={(e) => {
                      const enabled = e.currentTarget.checked;
                      if (!enabled && !confirm("Delete hourly history and stop collecting it?")) {
                        e.currentTarget.checked = true;
                        return;
                      }
                      void act(async () => {
                        await request("history", { enabled });
                        setHourly(enabled);
                        setPeriod("24h");
                      });
                    }}
                  />
                  Keep hourly history for 30 days
                </label>
                <small>{period() === "24h" ? "Minute averages" : "Hourly averages"} · Local time</small>
              </div>
            </section>
            <section class="panel">
              <div class="row">
                <h2>Miners</h2>
                <small>Last reported · Updated {new Date(value().now).toLocaleTimeString()}</small>
              </div>
              <Show
                when={value().devices.length}
                fallback={<p class="empty">Pair a miner to begin monitoring.</p>}
              >
                <div class="scroll">
                  <table>
                    <thead>
                      <tr>
                        <For
                          each={[
                            "Device",
                            "State",
                            "GH/s",
                            "W",
                            "J/TH",
                            "°C",
                            "RPM",
                            "Accepted / Rejected",
                            "Access",
                          ]}
                        >
                          {(label) => <th>{label}</th>}
                        </For>
                      </tr>
                    </thead>
                    <tbody>
                      <For each={value().devices}>
                        {(d) => (
                          <tr classList={{ stale: d.state !== "Online" }}>
                            {latest(d)}
                            <td>
                              <button type="button" onClick={() => remove(d)}>
                                Revoke
                              </button>
                            </td>
                          </tr>
                        )}
                      </For>
                    </tbody>
                  </table>
                </div>
              </Show>
            </section>
            <section class="panel">
              <div class="row">
                <h2>
                  Notifications <em>{alerts().filter((a) => !a.seen).length} unread</em>
                </h2>
                <button type="button" onClick={() => act(() => request("alerts/seen", {}))}>
                  Mark all read
                </button>
              </div>
              <p>
                {value().subscription.paused
                  ? "Device alerts are paused until renewal."
                  : "In-app and email alerts after 5 minutes offline or at 75 °C."}
              </p>
              <For each={alerts()} fallback={<small>No alerts in the last 30 days.</small>}>
                {(a) => (
                  <div class="row notice">
                    <span classList={{ ok: !a.seen }}>{a.message}</span>
                    <small>{new Date(a.at).toLocaleString()}</small>
                  </div>
                )}
              </For>
            </section>
          </>
        )}
      </Show>
    </main>
  );
}
