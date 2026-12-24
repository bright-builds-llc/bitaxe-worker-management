import { subscription } from "./subscription";
import { term, requireMonitoring } from "./terms";
import { type Store, randomId, minute, hour, day, requireValue, field } from "./store";
import { queue } from "./mail";
import { type Sample, proveDevice } from "./protocol";

interface Device {
  id: string;
  label: string;
  owner: string;
  paired: number;
  seen: number | null;
  latest: string | null;
  offline: number;
  hot: number;
  revoked: number | null;
}
type Point = { bucket: number; hashrate: number; power: number; temp: number | null; fan: number };
const offlineMs = 5 * minute,
  staleMs = 45_000,
  highMilliC = 75_000;
export function bindDevice(store: Store, owner: string, session: string, body: Record<string, unknown>) {
  requireMonitoring(store, owner);
  const nonce = store.consume(body.nonce, "pair", session);
  const key = proveDevice("pair", store.host, nonce, {
    publicKey: body.publicKey,
    signature: body.signature,
  });
  const label = field(body.label, /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,39}$/);
  const id = randomId();
  const { changes } = store.db.run(
    "INSERT OR IGNORE INTO devices(id,owner,public_key,label,paired) VALUES(?,?,?,?,?)",
    [id, owner, key, label, store.now()],
  );
  requireValue(changes, "Device already paired or revoked", 409);
  return { id };
}
export function lookup(store: Store, key: string) {
  return store.db.query<Device, [string]>("SELECT * FROM devices WHERE public_key=?").get(key);
}

export function revoke(store: Store, owner: string, id: string) {
  const { db, now } = store;
  db.transaction(() => {
    const { changes } = db.run(
      "UPDATE devices SET revoked=?,latest=NULL WHERE owner=? AND id=? AND revoked IS NULL",
      [now(), owner, id],
    );
    requireValue(changes === 1, "No such miner", 404);
    db.run("DELETE FROM samples WHERE device=?", [id]);
    db.run("DELETE FROM relay_activity WHERE device=?", [id]);
    db.run("DELETE FROM alerts WHERE device=?", [id]);
    db.run("DELETE FROM outbox WHERE device=?", [id]);
  }).immediate();
}

function alert(store: Store, miner: Device, message: string) {
  const { db, now } = store;
  const owner = db
    .query<{ email: string }, [string]>("SELECT email FROM accounts WHERE id=?")
    .get(miner.owner);
  requireValue(owner);
  const id = randomId();
  const text = `${miner.label} ${message}`;
  db.run("INSERT INTO alerts (id,owner,device,at,message) VALUES(?,?,?,?,?)", [
    id,
    miner.owner,
    miner.id,
    now(),
    text,
  ]);
  queue(store, id, owner.email, `Bitaxe Fleet • ${text}`, text, now() + day, miner.id);
}

export function checkOffline(store: Store) {
  const { db, now } = store;
  db.transaction(() => {
    const stale = db
      .query<Device, [number]>(
        "SELECT * FROM devices WHERE revoked IS NULL AND offline=0 AND coalesce(seen,paired)<=?",
      )
      .all(now() - offlineMs);
    for (const device of stale) {
      const current = term(store, device.owner);
      if (current.paused || (current.resumeAfter > device.paired && device.seen === null)) continue;
      db.run("UPDATE devices SET offline=1 WHERE id=?", [device.id]);
      alert(store, device, "has been offline for 5 minutes");
    }
  }).immediate();
}

export function recordSample(store: Store, id: string, sample: Sample) {
  const { db, now } = store;
  db.transaction(() => {
    const device = db
      .query<Device & { hourly: number }, [string]>(
        "SELECT devices.*,accounts.hourly FROM devices JOIN accounts ON devices.owner=accounts.id WHERE devices.id=? AND revoked IS NULL",
      )
      .get(id);
    requireValue(device);
    if (term(store, device.owner).paused) return;
    const maybePrevious = device.latest ? (JSON.parse(device.latest) as Sample) : null;
    const counterReset =
      maybePrevious &&
      (sample.accepted < maybePrevious.accepted || sample.rejected < maybePrevious.rejected);
    db.run(
      `INSERT INTO relay_activity(device,reconnects,counter_resets) VALUES(?,?,?)
      ON CONFLICT(device) DO UPDATE SET reconnects=reconnects+excluded.reconnects,counter_resets=counter_resets+excluded.counter_resets`,
      [id, Number(device.seen !== null && sample.sequence === 1), Number(!!counterReset)],
    );
    if (device.offline) alert(store, device, "is back online");
    const hot =
      sample.temperatureMilliC >= highMilliC ||
      (!!device.hot && (sample.temperatureMilliC === 0 || sample.temperatureMilliC > highMilliC - 5000));
    if (hot && !device.hot) alert(store, device, "reached the 75 °C alert threshold");
    if (!hot && device.hot) alert(store, device, "has cooled to 70 °C or below");
    db.run("UPDATE devices SET latest=?,seen=?,offline=0,hot=? WHERE id=?", [
      JSON.stringify(sample),
      now(),
      Number(hot),
      id,
    ]);
    for (const period of device.hourly ? [minute, hour] : [minute]) {
      const bucket = Math.floor(now() / period) * period;
      // The relay uses zero for unavailable temperature. Omit incomplete buckets.
      db.run(
        `INSERT INTO samples VALUES(?,?,?,1,?,?,?,?) ON CONFLICT(device,period,bucket)
 DO UPDATE SET count=count+1,hashrate=hashrate+excluded.hashrate,power=power+excluded.power,temp=CASE WHEN temp<0 OR excluded.temp<0 THEN -1 ELSE temp+excluded.temp END,fan=fan+excluded.fan`,
        [
          id,
          bucket,
          period,
          sample.hashrateMh / 1000,
          sample.powerMw / 1000,
          sample.temperatureMilliC ? sample.temperatureMilliC / 1000 : -1,
          sample.fanRpm,
        ],
      );
    }
  }).immediate();
}

export function setRetention(store: Store, owner: string, enabled: boolean) {
  const { db } = store;
  db.transaction(() => {
    db.run("UPDATE accounts SET hourly=? WHERE id=?", [Number(enabled), owner]);
    if (!enabled)
      db.run("DELETE FROM samples WHERE device IN (SELECT id FROM devices WHERE owner=?) AND period=?", [
        owner,
        hour,
      ]);
  }).immediate();
}

export function fleet(store: Store, owner: string, hourly: boolean) {
  const { now, db } = store;
  const access = subscription(store, owner);
  const devices = db
    .query<Device & { reconnects: number; counterResets: number }, [string]>(
      `SELECT devices.*, coalesce(reconnects,0) AS reconnects, coalesce(counter_resets,0) AS counterResets
      FROM devices LEFT JOIN relay_activity ON devices.id=relay_activity.device
      WHERE owner=? AND revoked IS NULL ORDER BY paired`,
    )
    .all(owner);
  const period = hourly ? hour : minute;
  const history = db.query<Point, [string, number, number]>(
    `SELECT bucket,hashrate/count AS hashrate,power/count AS power,CASE WHEN temp>0 THEN temp ELSE NULL END/count AS temp,fan/count AS fan FROM samples WHERE device=? AND period=? AND bucket>=? ORDER BY bucket`,
  );
  const alerts = db
    .query<{ id: string; at: number; seen: number; message: string }, [string, string]>(
      `SELECT id,at,seen,message FROM alerts WHERE owner=? UNION ALL
      SELECT id,at,seen,message FROM service_notices WHERE owner=? ORDER BY at DESC LIMIT 100`,
    )
    .all(owner, owner);
  return {
    alerts,
    subscription: access,
    now: now(),
    period,
    devices: devices.map(({ id, label, seen, latest, offline, hot, reconnects, counterResets }) => ({
      reconnects,
      counterResets,
      id,
      label,
      seen,
      hot: !access.paused && !!hot,
      state: access.paused
        ? "Paused"
        : offline
          ? "Offline"
          : !seen
            ? "Waiting"
            : now() - seen > staleMs
              ? "Stale"
              : "Online",
      sample: !access.paused && latest ? (JSON.parse(latest) as Sample) : null,
      points: history.all(id, period, now() - (hourly ? 30 * day : day)),
    })),
  };
}

export function csv(data: ReturnType<typeof fleet>) {
  const rows = ["miner,timestamp_utc,hashrate_gh_s,power_w,temperature_c,fan_rpm"];
  for (const device of data.devices) {
    for (const p of device.points) {
      rows.push(
        [device.label, new Date(p.bucket).toISOString(), p.hashrate, p.power, p.temp, p.fan].join(","),
      );
    }
  }
  return `${rows.join("\r\n")}\r\n`;
}
