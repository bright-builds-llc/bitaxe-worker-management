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
