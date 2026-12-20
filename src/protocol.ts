import { createPublicKey, verify } from "node:crypto";
import { field, keyPattern, requireValue } from "./store";

export enum Kind {
  Challenge = 1,
  Auth,
  Ready,
  Revoked,
  Unpaired,
  Telemetry,
}
export type Sample = {
  sequence: number;
  hashrateMh: number;
  powerMw: number;
  temperatureMilliC: number;
  fanRpm: number;
  accepted: number;
  rejected: number;
  uptimeS: number;
  mining: boolean;
  firmware: string;
  model: string;
};
export type Frame = { type: Kind } & Partial<Sample> & {
    nonce?: string;
    publicKey?: string;
    signature?: string;
  };
const fields = [
  "type",
  "nonce",
  "publicKey",
  "signature",
  "sequence",
  "hashrateMh",
  "powerMw",
  "temperatureMilliC",
  "fanRpm",
  "accepted",
  "rejected",
  "uptimeS",
  "mining",
  "firmware",
  "model",
] as const;
function emit(out: number[], value: number) {
  requireValue(Number.isInteger(value) && value >= 0 && value <= 0xffffffff);
  let rest = value;
  while (rest >= 128) {
    out.push((rest & 127) | 128);
    rest >>>= 7;
  }
  out.push(rest);
}
export function encode(frame: Frame) {
  const out: number[] = [];
  fields.forEach((key, index) => {
    const value = frame[key];
    if (value === undefined) return;
    if (typeof value === "string") {
      const bytes = new TextEncoder().encode(value);
      emit(out, ((index + 1) << 3) | 2);
      emit(out, bytes.length);
      out.push(...bytes);
      return;
    }
    emit(out, (index + 1) << 3);
    emit(out, Number(value));
  });
  return Uint8Array.from(out);
}
export function decode(bytes: Uint8Array) {
  let cursor = 0;
  const result: Record<string, string | number | boolean> = {};
  function read() {
    let value = 0;
    for (let i = 0; i < 5; i++) {
      const byte = bytes[cursor++];
      requireValue(byte !== undefined && (i < 4 || byte < 16));
      value += (byte & 127) * 2 ** (7 * i);
      if (byte < 128) return value;
    }
    throw new Error("Invalid varint");
  }
  while (cursor < bytes.length) {
    const tag = read();
    const id = tag >>> 3;
    const key = fields[id - 1];
    requireValue(key && !(key in result));
    if ((id >= 2 && id <= 4) || id >= 14) {
      requireValue((tag & 7) === 2);
      const length = read();
      requireValue(length <= 86 && length <= bytes.length - cursor);
      result[key] = new TextDecoder("utf-8", { fatal: true }).decode(
        bytes.subarray(cursor, cursor + length),
      );
      cursor += length;
    } else {
      requireValue((tag & 7) === 0);
      const value = read();
      requireValue(key !== "mining" || value <= 1);
      result[key] = key === "mining" ? !!value : value;
    }
  }
  requireValue(typeof result.type === "number" && result.type >= 1 && result.type <= 6);
  return result as Frame;
}

export function parseSample(frame: Frame, previous: number): Sample {
  requireValue(frame.type === Kind.Telemetry && frame.sequence === previous + 1);
  const firmware = field(frame.firmware, /^[ -~]{1,32}$/);
  const model = field(frame.model, /^[ -~]{1,32}$/);
  const {
    sequence,
    hashrateMh = 0,
    powerMw = 0,
    temperatureMilliC = 0,
    fanRpm = 0,
    accepted = 0,
    rejected = 0,
    uptimeS = 0,
    mining = false,
  } = frame;
  requireValue(temperatureMilliC <= 200_000 && powerMw <= 10_000_000 && fanRpm <= 100_000);
  return {
    sequence,
    hashrateMh,
    powerMw,
    temperatureMilliC,
    fanRpm,
    accepted,
    rejected,
    uptimeS,
    mining,
    model,
    firmware,
  };
}

export function proveDevice(
  purpose: "pair" | "relay",
  host: string,
  nonce: string,
  proof: { publicKey?: unknown; signature?: unknown },
) {
  const key = field(proof.publicKey, keyPattern);
  const signature = field(proof.signature, /^[A-Za-z0-9_-]{86}$/);
  const raw = Buffer.from(key, "base64url");
  requireValue(raw.toString("base64url") === key);
  const publicKey = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: key }, format: "jwk" });
  requireValue(
    verify(
      null,
      Buffer.from([`bitaxe-${purpose}-v1`, host, nonce].join("\n")),
      publicKey,
      Buffer.from(signature, "base64url"),
    ),
    "Device proof rejected",
    403,
  );
  return key;
}
