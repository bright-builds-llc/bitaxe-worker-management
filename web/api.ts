import { startAuthentication, startRegistration } from "@simplewebauthn/browser";
import type { fleet } from "../src/fleet";
export type Fleet = ReturnType<typeof fleet>;
export type Device = Fleet["devices"][number];
export type Profile = {
  workOnly?: boolean;
  state: "anonymous" | "signed-in" | "enroll";
  email: string;
  hourly: boolean;
};

export async function request<T>(route: string, maybeBody?: Record<string, unknown>): Promise<T> {
  const res = await fetch(
    `/api/${route}`,
    maybeBody
      ? {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(maybeBody),
        }
      : {},
  );
  if (res.status === 401 && route.startsWith("fleet?")) location.reload();
  const result = await res.json();
  if (!res.ok) throw new Error(result.error ?? "Request failed");
  return result;
}

export async function passkey(enroll: boolean, maybeName?: string) {
  const operation = { enroll, add: maybeName !== undefined, name: maybeName };
  const optionsJSON = await request<
    Awaited<Parameters<typeof startRegistration>[0]["optionsJSON"]> &
      Parameters<typeof startAuthentication>[0]["optionsJSON"]
  >("passkey/begin", operation);
  const response = await (enroll
    ? startRegistration({ optionsJSON })
    : startAuthentication({ optionsJSON }));
  await request("passkey/finish", { ...operation, challenge: optionsJSON.challenge, response });
}

export async function unlockSignup(actionReference: string) {
  const modulePath = "/reference/signup-bridge.js";
  const { signSignup } = await import(/* @vite-ignore */ modulePath);
  const { nonce, message } = await request<{ nonce: string; message: string }>("signup/challenge", {
    actionReference,
  });
  const proof = await signSignup(actionReference, message);
  return request<{ emailBound: boolean }>("signup/unlock", {
    actionReference,
    nonce,
    publicKey: proof.publicKey,
    signature: proof.signature,
  });
}

interface SerialPort {
  open(o: { baudRate: number }): Promise<void>;
  close(): Promise<void>;
  readable: ReadableStream<Uint8Array>;
  writable: WritableStream<Uint8Array>;
}
export async function pairUsb(label: string) {
  const { serial } = navigator as Navigator & { serial?: { requestPort(): Promise<SerialPort> } };
  if (!serial) throw new Error("Web Serial requires a compatible desktop browser over HTTPS.");
  const port = await serial.requestPort();
  const challenge = await request<{ nonce: string; host: string }>("pair/challenge", {});
  await port.open({ baudRate: 115200 });
  try {
    const writer = port.writable.getWriter();
    try {
      await writer.write(new TextEncoder().encode(`bwg-pair ${challenge.host} ${challenge.nonce}\n`));
    } finally {
      writer.releaseLock();
    }
    const reader = port.readable.getReader();
    const timeout = setTimeout(() => void reader.cancel(), 30_000);
    try {
      const decoder = new TextDecoder();
      let buf = "";
      while (buf.length < 4096) {
        const { value, done } = await reader.read();
        if (done) break;
        buf += decoder.decode(value, { stream: true });
        const lines = buf.split("\n");
        buf = lines.pop() ?? "";
        for (const line of lines) {
          if (!line.startsWith("BWG_PAIR ")) continue;
          const proof = JSON.parse(line.slice(9));
          return await request("pair", {
            nonce: challenge.nonce,
            label,
            publicKey: proof.publicKey,
            signature: proof.signature,
          });
        }
      }
      throw new Error("No pairing proof. Check the firmware and USB connection.");
    } finally {
      clearTimeout(timeout);
      reader.releaseLock();
    }
  } finally {
    await port.close();
  }
}
