import { createMemo, For, Show } from "solid-js";
import type { Fleet } from "./api";

const colors = ["#6be2bf", "#ffb472", "#a7a7fc", "#84c0ff", "#ff8895"];
export const metrics = {
  hashrate: ["Hashrate", "GH/s"],
  power: ["Power", "W"],
  temp: ["Temperature", "°C"],
  fan: ["Fan speed", "RPM"],
} as const;
export type Metric = keyof typeof metrics;
export const format = (n: number) => n.toLocaleString(undefined, { maximumFractionDigits: 1 });
export function Chart(props: { data: Fleet; metric: Metric; selected: string }) {
  const width = 900,
    height = 190;
  const series = createMemo(() =>
    props.data.devices
      .map((device, index) => ({
        ...device,
        points: device.points.filter((p) => p[props.metric] !== null),
        color: colors[index % colors.length],
      }))
      .filter((d) => !props.selected || d.id === props.selected),
  );
  const duration = () => (props.data.period === 60_000 ? 86400000 : 30 * 86400000);
  const start = () => props.data.now - duration();
  const max = createMemo(
    () =>
      Math.max(1, ...series().map((d) => Math.max(0, ...d.points.map((p) => p[props.metric] ?? 0)))) *
      1.1,
  );
  const timestamp = (t: number) =>
    new Date(t).toLocaleString(
      undefined,
      props.data.period === 60000
        ? { hour: "numeric", minute: "2-digit" }
        : { month: "short", day: "numeric" },
    );
  const x = (t: number) => (width * (t - start())) / duration();
  const y = (value: number) => height - (value / max()) * height;
  return (
    <>
      <div class="legend">
        <For each={series()}>
          {(d) => (
            <span>
              <i style={{ background: d.color }} />
              {d.label}
            </span>
          )}
        </For>
      </div>
      <Show
        when={series().some((s) => s.points.length)}
        fallback={<p class="empty">No samples in this period. Readings appear when a miner reports.</p>}
      >
        <div class="chart">
          <div class="axis">
            <span>{format(max())}</span>
            <span>{format(max() / 2)}</span>
            <span>0</span>
          </div>
          <svg
            aria-label={`${metrics[props.metric][0]} comparison in ${metrics[props.metric][1]}`}
            viewBox={`0 -5 ${width + 5} ${height + 10}`}
            preserveAspectRatio="none"
            role="img"
          >
            <For each={[0, 0.25, 0.5, 0.75, 1]}>
              {(part) => <path d={`M0 ${part * height} h900`} stroke="#2d393c" stroke-dasharray="3,4" />}
            </For>
            <For each={series()}>
              {(device) => {
                const points = () => device.points;
                const line = () =>
                  points()
                    .map((p, i) => {
                      const gap = !i || p.bucket - points()[i - 1].bucket > props.data.period;
                      return `${(gap ? "M" : "L") + x(p.bucket)} ${y(p[props.metric] ?? 0)}${gap ? "h0.1" : ""}`;
                    })
                    .join(" ");
                return (
                  <path
                    d={line()}
                    fill="none"
                    stroke={device.color}
                    stroke-width="2.3"
                    stroke-linecap="round"
                    stroke-linejoin="round"
                    vector-effect="non-scaling-stroke"
                  />
                );
              }}
            </For>
          </svg>
          <div class="ticks">
            <For each={[0, 0.25, 0.5, 0.75, 1]}>
              {(part) => <span>{timestamp(start() + part * duration())}</span>}
            </For>
          </div>
        </div>
      </Show>
    </>
  );
}
