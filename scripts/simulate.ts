import { generateKeyPairSync, sign } from "node:crypto";
import { createInterface } from "node:readline/promises";
import { encode, decode, Kind } from "../src/protocol";

const gate = new URL(process.env.PUBLIC_ORIGIN || "http://localhost:8787");
if (!["localhost", "127.0.0.1"].includes(gate.hostname))
  throw new Error("Simulator requires a loopback origin");
const prompt = createInterface({ input: process.stdin, output: process.stdout });
const suffix = (purpose: string, nonce: string) =>
  Buffer.from([`bitaxe-${purpose}-v1`, gate.hostname, nonce].join("\n"));

async function simulate(model: string, hashrate: number) {
  const key = generateKeyPairSync("ed25519");
  const publicKey = key.publicKey.export({ format: "jwk" }).x;
  const proof = (purpose: string, nonce: string) => ({
    publicKey,
    signature: sign(null, suffix(purpose, nonce), key.privateKey).toString("base64url"),
  });
  const nonce = (await prompt.question(`${model} • Enter local dashboard challenge: `)).trim();
  if (!/^[A-Za-z0-9_-]{43}$/.test(nonce)) throw new Error("Invalid nonce");
  console.info(`Paste this pairing proof into the dashboard.\n${JSON.stringify(proof("pair", nonce))}`);
  let ended = false;
  function connect() {
    const relay = new WebSocket(`ws://${gate.host}/api/relay`);
    relay.binaryType = "arraybuffer";
    let sequence = 0;
    let maybeInterval: ReturnType<typeof setInterval> | undefined;
    const send = () => {
      const jitter = Math.sin(Date.now() / 30000 + hashrate);
      relay.send(
        encode({
          type: Kind.Telemetry,
          sequence: ++sequence,
          hashrateMh: hashrate + Math.round(10000 * jitter),
          powerMw: 15000 + Math.round(330 * jitter),
          temperatureMilliC: 52000 + Math.round(1100 * jitter),
          fanRpm: 4300 + Math.round(420 * jitter),
          accepted: sequence * 2,
          rejected: 0,
          uptimeS: Math.floor(process.uptime()),
          mining: true,
          firmware: "sim-1",
          model,
        }),
      );
    };
    relay.onmessage = (event) => {
      const frame = decode(new Uint8Array(event.data));
      switch (frame.type) {
        case Kind.Challenge:
          if (frame.nonce) relay.send(encode({ type: Kind.Auth, ...proof("relay", frame.nonce) }));
          break;
        case Kind.Ready:
          send();
          maybeInterval = setInterval(send, 10000);
          console.info(`${model} connected`);
          break;
        case Kind.Revoked:
          ended = true;
          console.info(`${model} revoked`);
          relay.close();
          break;
      }
    };
    relay.onclose = () => {
      clearInterval(maybeInterval);
      if (!ended) setTimeout(connect, 3000);
    };
  }
  connect();
}
await simulate("Gamma 601", 1200000);
await simulate("Ultra 205", 410000);
prompt.close();
