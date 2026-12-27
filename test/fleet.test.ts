import { deliver } from "../src/mail";
import { callback, gateFixture, issue } from "./renewal-helper";
import { beforeEach, afterEach, expect, test } from "bun:test";
import { generateKeyPairSync, sign } from "node:crypto";
import { testServer, sample } from "./helpers";
import { proveDevice, encode, decode, parseSample, Kind } from "../src/protocol";
import { checkOffline, fleet, recordSample } from "../src/fleet";
import { day, hour, minute } from "../src/store";

let t: ReturnType<typeof testServer>;
beforeEach(() => {
  t = testServer();
});
afterEach(() => {
  t.close();
});

async function pair(cookie: string, label = "Test") {
  const { nonce, host } = (await (await t.api("pair/challenge", {}, cookie)).json()) as {
    nonce: string;
    host: string;
  };
  const keys = generateKeyPairSync("ed25519");
  const publicKey = keys.publicKey.export({ format: "jwk" }).x;
  if (!publicKey) throw new Error("Missing generated key");
  const signature = (purpose: string, n: string) =>
    sign(null, Buffer.from(`${purpose}\n${host}\n${n}`), keys.privateKey).toString("base64url");
  const body = { label, publicKey, nonce, signature: signature("bitaxe-pair-v1", nonce) };
  const res = await t.api("pair", body, cookie);
  if (!res.ok) throw new Error("Pairing failed");
  const { id } = (await res.json()) as { id: string };
  return { id, body, publicKey, signature };
}
test("firmware binary sample matches the Protobuf schema in both directions", () => {
  const bytes = Buffer.from(
    "080628013087ad4b38a0b70140f8e20248b817500e580260ac026801720276317a03363031",
    "hex",
  );
  const frame = decode(bytes);
  expect(parseSample(frame, 0)).toEqual(sample);
  expect(Buffer.from(encode(frame))).toEqual(bytes);
});
test("firmware USB and WSS signatures use distinct contexts", () => {
  // Arrange
  const nonce = "A".repeat(43);
  const publicKey = "zswVB9wd3XKVlRwpCIjwla25BE0bc9aW5t8GXWg71Pw";
  const usb = "Pm6HWCYrX3TBsuUSskW5QlLKq2uZT-dIqf7PiuyvUGti0G0MAAfQRV8VamkXah7w0ReXP8AguCqHTwhtZs0GAw";
  const ws = "8PI45riBLSxjK4Cx1alJ-WRQ-x-BUbQTAfTrNY_jIhqG1E4THZKJr_-HhZ8nx4L5hGcg8XFQ7DlpzYPRYszBCg";
  // Act
  const verify = (context: "pair" | "relay", signature: string) =>
    proveDevice(context, "relay.example.test", nonce, { publicKey, signature });
  // Assert
  expect(verify("pair", usb)).toBe(publicKey);
  expect(verify("relay", ws)).toBe(publicKey);
  expect(() => verify("pair", ws)).toThrow();
});
test("malformed binary messages and out-of-order sequences are rejected", () => {
  expect(() => decode(Uint8Array.of(8, 6, 8, 6))).toThrow();
  expect(() => decode(Uint8Array.of(8, 6, 18, 97))).toThrow();
  expect(() => parseSample({ type: Kind.Telemetry, ...sample }, 1)).toThrow();
});
test("a revoked device cannot affect the other miner or authenticate again", async () => {
  // Arrange
  const owner = t.owner("a@example.invalid");
  const a = await pair(owner.cookie);
  const b = await pair(owner.cookie, "Second");
  const socket = () => new WebSocket(`${t.server.url.href.replace(/^http/, "ws")}api/relay`);
  async function connect() {
    const ws = socket();
    ws.binaryType = "arraybuffer";
    const response = await new Promise<Kind>((resolve, reject) => {
      ws.onmessage = (e) => {
        const frame = decode(new Uint8Array(e.data));
        if (frame.type === Kind.Challenge && frame.nonce)
          ws.send(
            encode({
              type: Kind.Auth,
              publicKey: a.publicKey,
              signature: a.signature("bitaxe-relay-v1", frame.nonce),
            }),
          );
        else resolve(frame.type);
      };
      ws.onerror = () => reject(new Error("Relay error"));
    });
    return { ws, response };
  }
  // Act
  const { ws, response } = await connect();
  expect(response).toBe(Kind.Ready);
  ws.send(encode({ type: Kind.Telemetry, ...sample }));
  for (let i = 0; i < 40 && !fleet(t.store, owner.id, false).devices[0].seen; i++) await Bun.sleep(10);
  expect(fleet(t.store, owner.id, false).devices[0].sample).toEqual(sample);
  ws.close();
  const second = await connect();
  expect(second.response).toBe(Kind.Ready);
  const terminated = new Promise<Kind>((resolve) => {
    second.ws.onmessage = (e) => resolve(decode(new Uint8Array(e.data)).type);
  });
  const revoked = await t.api("revoke", { id: a.id }, owner.cookie);
  // Assert
  expect(revoked.status).toBe(200);
  expect(await terminated).toBe(Kind.Revoked);
  expect((await connect()).response).toBe(Kind.Revoked);
  expect(fleet(t.store, owner.id, false).devices.map((d) => d.id)).toEqual([b.id]);
});
test("cross-account reads, exports and revocations are isolated", async () => {
  // Arrange
  const owner = t.owner("a@example.invalid");
  const stranger = t.owner("b@example.invalid");
  const device = await pair(owner.cookie, "Private");
  recordSample(t.store, device.id, sample);
  // Act
  const leak = await (await t.api(`export?device=${device.id}`, null, stranger.cookie)).text();
  const dashboard = await (await t.api("fleet", null, stranger.cookie)).text();
  const revoke = await t.api("revoke", { id: device.id }, stranger.cookie);
  // Assert
  expect(leak).not.toContain("Private");
  expect(dashboard).not.toContain("Private");
  expect(revoke.status).toBe(404);
  expect((await t.api("pair", device.body, owner.cookie)).status).toBe(403);
  expect(await (await t.api("export", null, owner.cookie)).text()).toContain("Private,");
});
test("temperature incidents produce one alert per channel until recovery", async () => {
  // Arrange
  const owner = t.owner("a@example.invalid");
  const device = await pair(owner.cookie);
  const hot = { ...sample, temperatureMilliC: 78000 };
  // Act
  recordSample(t.store, device.id, hot);
  recordSample(t.store, device.id, hot);
  // Assert
  expect(fleet(t.store, owner.id, false).alerts).toHaveLength(1);
  expect(t.store.db.query("SELECT * FROM outbox").all()).toHaveLength(1);
  recordSample(t.store, device.id, sample);
  expect(fleet(t.store, owner.id, false).alerts).toHaveLength(2);
});
test("offline alert transition deduplicates until the next telemetry report", async () => {
  // Arrange
  const owner = t.owner("a@example.invalid");
  const device = await pair(owner.cookie);
  recordSample(t.store, device.id, sample);
  t.advance(minute);
  expect(fleet(t.store, owner.id, false).devices[0].state).toBe("Stale");
  // Act
  t.advance(4 * minute);
  checkOffline(t.store);
  checkOffline(t.store);
  // Assert
  expect(fleet(t.store, owner.id, false).alerts).toHaveLength(1);
  expect(fleet(t.store, owner.id, false).devices[0].state).toBe("Offline");
  recordSample(t.store, device.id, sample);
  expect(fleet(t.store, owner.id, false).devices[0].state).toBe("Online");
  expect(fleet(t.store, owner.id, false).alerts).toHaveLength(2);
});
test("aggregates preserve gaps and expire after 24 hours and 30 days", async () => {
  // Arrange
  const owner = t.owner("a@example.invalid");
  const device = await pair(owner.cookie);
  recordSample(t.store, device.id, { ...sample, hashrateMh: 2000 });
  recordSample(t.store, device.id, { ...sample, hashrateMh: 4000 });
  // Act
  t.advance(3 * hour);
  recordSample(t.store, device.id, sample);
  // Assert
  const { points } = fleet(t.store, owner.id, false).devices[0];
  expect(points).toHaveLength(2);
  expect(points[0].hashrate).toBe(3);
  t.advance(day);
  t.store.prune();
  expect(fleet(t.store, owner.id, true).devices[0].points).toHaveLength(2);
  t.advance(30 * day);
  t.store.prune();
  expect(t.store.db.query("SELECT * FROM samples").all()).toHaveLength(0);
});
test("opting out of hourly history destroys only that owner’s hourly rows", async () => {
  // Arrange
  const owner = t.owner("a@example.invalid");
  const device = await pair(owner.cookie);
  recordSample(t.store, device.id, sample);
  // Act
  await t.api("history", { enabled: false }, owner.cookie);
  // Assert
  expect(fleet(t.store, owner.id, true).devices[0].points).toHaveLength(0);
  expect(fleet(t.store, owner.id, false).devices[0].points).toHaveLength(1);
});

test("lapse pauses storage and incidents, preserves export, and allows revocation", async () => {
  // Arrange
  t.store.settings.maybeEnforceSubscriptions = true;
  const owner = t.owner("lapsed@example.invalid");
  const miner = await pair(owner.cookie, "Prior");
  const peer = await pair(owner.cookie, "Other");
  t.advance(37 * day - minute);
  recordSample(t.store, miner.id, sample);
  const before = t.store.db.query("SELECT * FROM samples").all();
  // Act
  t.advance(minute);
  recordSample(t.store, miner.id, { ...sample, temperatureMilliC: 90000 });
  checkOffline(t.store);
  const summary = fleet(t.store, owner.id, false);
  const csv = await (await t.api("export", null, owner.cookie)).text();
  const blocked = await t.api("pair/challenge", {}, owner.cookie);
  const blockedSubmission = await t.api("pair", miner.body, owner.cookie);
  const revoked = await t.api("revoke", { id: peer.id }, owner.cookie);
  // Assert
  expect(summary.devices.map((d) => d.state)).toEqual(["Paused", "Paused"]);
  expect(summary.devices.every((d) => d.sample === null)).toBe(true);
  expect(summary.alerts).toEqual([]);
  expect(t.store.db.query("SELECT * FROM samples").all()).toEqual(before);
  expect(csv).toContain("Prior,");
  expect([blocked.status, blockedSubmission.status, revoked.status]).toEqual([403, 403, 200]);
});

test("lapsed exports honor both retention windows and cannot recover expired history on renewal", async () => {
  // Arrange
  const gate = gateFixture();
  gate.attach(t);
  try {
    const owner = t.owner("retention@example.invalid");
    const miner = await pair(owner.cookie, "Prior");
    const exported = async (period: string) => {
      const response = await t.api(`export?period=${period}`, null, owner.cookie);
      expect(response.status).toBe(200);
      return (await response.text()).includes("Prior,");
    };
    t.advance(37 * day - minute);
    recordSample(t.store, miner.id, sample);

    // Act and assert at each retention boundary during lapse.
    t.advance(minute);
    expect(await exported("24h")).toBe(true);
    t.advance(day);
    t.store.prune();
    expect(await exported("24h")).toBe(false);
    expect(await exported("30d")).toBe(true);
    t.advance(29 * day);
    t.store.prune();
    expect(await exported("30d")).toBe(false);
    expect(t.store.db.query("SELECT * FROM samples").all()).toHaveLength(0);

    // Renew with the same pairing and require fresh telemetry for history.
    const accepted = await issue(t, owner.cookie);
    expect((await callback(t, accepted)).ok).toBe(true);
    expect(await exported("30d")).toBe(false);
    recordSample(t.store, miner.id, sample);
    expect(await exported("30d")).toBe(true);
  } finally {
    gate.close();
  }
});

test.each(["grace", "lapse"])(
  "two relays connected in %s survive lapse and resume after one renewal",
  async (phase) => {
    // Arrange
    const gate = gateFixture();
    gate.attach(t);
    const owner = t.owner("relay@example.invalid");
    const miners = [await pair(owner.cookie, "Gamma"), await pair(owner.cookie, "Ultra")];
    const inGrace = phase === "grace";
    t.advance(37 * day - (inGrace ? minute : 0));
    const read = () => fleet(t.store, owner.id, false);
    const sockets: WebSocket[] = [];
    try {
      for (const miner of miners) {
        const ws = new WebSocket(`${t.server.url.href.replace(/^http/, "ws")}api/relay`);
        sockets.push(ws);
        ws.binaryType = "arraybuffer";
        const state = await new Promise<Kind>((resolve, reject) => {
          ws.onerror = () => reject(new Error("relay error"));
          ws.onmessage = (event) => {
            const frame = decode(new Uint8Array(event.data));
            if (frame.type === Kind.Challenge && frame.nonce) {
              ws.send(
                encode({
                  type: Kind.Auth,
                  publicKey: miner.publicKey,
                  signature: miner.signature("bitaxe-relay-v1", frame.nonce),
                }),
              );
            } else resolve(frame.type);
          };
        });
        expect(state).toBe(Kind.Ready);
      }
      function send(sequence: number, temperatureMilliC = sample.temperatureMilliC) {
        for (const ws of sockets)
          ws.send(encode({ type: Kind.Telemetry, ...sample, sequence, temperatureMilliC }));
      }
      async function waitForReading(sequence: number) {
        for (let i = 0; i < 50 && read().devices.some((d) => d.sample?.sequence !== sequence); i++)
          await Bun.sleep(10);
        expect(read().devices.map((d) => d.sample?.sequence)).toEqual([sequence, sequence]);
      }
      if (inGrace) {
        send(1);
        await waitForReading(1);
        t.advance(minute);
      }
      const pausedSequence = inGrace ? 2 : 1;
      const existing = t.store.db.query("SELECT * FROM samples").all();
      send(pausedSequence, 80000);
      await Bun.sleep(30);
      expect(read().devices.map((d) => d.state)).toEqual(["Paused", "Paused"]);
      expect(read().alerts).toHaveLength(0);
      expect(t.store.db.query("SELECT * FROM samples").all()).toEqual(existing);
      // Act
      const accepted = await issue(t, owner.cookie);
      t.advance(2 * minute);
      expect((await callback(t, accepted)).ok).toBe(true);
      t.advance(10 * minute);
      checkOffline(t.store);
      const before = fleet(t.store, owner.id, false);
      send(pausedSequence + 1);
      await waitForReading(pausedSequence + 1);
      // Assert
      expect(before.devices.map((d) => d.state)).toEqual(["Waiting", "Waiting"]);
      expect(before.alerts).toHaveLength(1);
      expect(before.alerts[0].message).toContain("renewal");
      expect(read().subscription.expiresAt).toBe(accepted.acceptedAtUnixSeconds * 1000 + 30 * day);
      expect(read().devices.map((d) => d.state)).toEqual(["Online", "Online"]);
      expect(read().devices.map((d) => d.points.length)).toEqual(inGrace ? [2, 2] : [1, 1]);
      expect(read().alerts).toHaveLength(1);
    } finally {
      for (const ws of sockets) ws.close();
      gate.close();
    }
  },
);

test("monitoring keeps the peer fresh across an isolated relay outage without crediting telemetry", async () => {
  // Arrange
  const owner = t.owner("active@example.invalid");
  const first = await pair(owner.cookie, "A");
  const second = await pair(owner.cookie, "B");
  const before = fleet(t.store, owner.id, false).subscription;
  recordSample(t.store, first.id, sample);
  // Act
  for (let sequence = 1; sequence <= 31; sequence++) {
    recordSample(t.store, second.id, { ...sample, sequence });
    checkOffline(t.store);
    t.advance(10000);
  }
  const stale = fleet(t.store, owner.id, false);
  recordSample(t.store, first.id, { ...sample, accepted: 0, rejected: 0 });
  const after = fleet(t.store, owner.id, false);
  // Assert
  expect(stale.devices.find((d) => d.id === second.id)?.state).toBe("Online");
  expect(stale.devices.find((d) => d.id === first.id)?.state).toBe("Offline");
  expect(after.alerts).toHaveLength(2);
  expect(after.devices.find((d) => d.id === first.id)).toMatchObject({
    reconnects: 1,
    counterResets: 1,
    state: "Online",
  });
  expect(after.subscription.expiresAt).toBe(before.expiresAt);
  expect(after.subscription.receipts).toHaveLength(0);
});

test("unknown temperature never invents a reading or a temperature recovery", async () => {
  // Arrange
  const owner = t.owner("temperature@example.invalid");
  const miner = await pair(owner.cookie);
  recordSample(t.store, miner.id, { ...sample, temperatureMilliC: 80000 });
  // Act
  recordSample(t.store, miner.id, { ...sample, sequence: 2, temperatureMilliC: 0 });
  const result = fleet(t.store, owner.id, false);
  // Assert
  expect(result.devices[0].points[0].temp).toBeNull();
  expect(result.alerts).toHaveLength(1);
  expect(result.devices[0].hot).toBe(true);
});

test("automatic enforcement stays off until explicitly enabled", async () => {
  // Arrange
  const owner = t.owner("observer@example.invalid");
  t.advance(40 * day);
  // Act
  const device = await pair(owner.cookie);
  recordSample(t.store, device.id, sample);
  const result = fleet(t.store, owner.id, false);
  // Assert
  expect(result.subscription.paused).toBe(false);
  expect(result.devices[0].state).toBe("Online");
});

test("a queued device alert cannot send once monitoring lapses", async () => {
  // Arrange
  const owner = t.owner("suppression@example.invalid");
  t.store.settings.maybeEnforceSubscriptions = true;
  const miner = await pair(owner.cookie);
  t.advance(37 * day - minute);
  recordSample(t.store, miner.id, { ...sample, temperatureMilliC: 80000 });
  let attempts = 0;
  // Act
  t.advance(minute);
  await deliver(t.store, async () => {
    attempts++;
  });
  // Assert
  expect(attempts).toBe(0);
  expect(t.store.db.query("SELECT * FROM outbox").all()).toHaveLength(0);
});
