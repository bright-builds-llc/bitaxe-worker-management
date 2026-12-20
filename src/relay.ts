import type { ServerWebSocket } from "bun";
import { lookup, recordSample } from "./fleet";
import { Kind, decode, encode, parseSample, proveDevice } from "./protocol";
import { type Store, randomId, requireValue } from "./store";

export interface Peer {
  nonce: string;
  expires: number;
  device: string;
  sequence: number;
  last: number;
}
export function newPeer(store: Store): Peer {
  return { nonce: randomId(), expires: store.now() + 30_000, device: "", sequence: 0, last: 0 };
}
export function relay(store: Store) {
  const active = new Map<string, ServerWebSocket<Peer>>();
  function disconnect(id: string) {
    const socket = active.get(id);
    if (!socket) return;
    active.delete(id);
    socket.sendBinary(encode({ type: Kind.Revoked }));
    socket.close(1008);
  }
  return {
    disconnect,
    websocket: {
      data: {} as Peer,
      maxPayloadLength: 1024,
      idleTimeout: 40,
      open(socket: ServerWebSocket<Peer>) {
        socket.sendBinary(encode({ type: Kind.Challenge, nonce: socket.data.nonce }));
      },
      message(socket: ServerWebSocket<Peer>, raw: string | Buffer) {
        try {
          requireValue(typeof raw !== "string");
          const frame = decode(raw);
          const peer = socket.data;
          if (!peer.device) {
            requireValue(frame.type === Kind.Auth && store.now() < peer.expires);
            const key = proveDevice("relay", store.host, peer.nonce, frame);
            const maybeDevice = lookup(store, key);
            if (!maybeDevice || maybeDevice.revoked !== null) {
              socket.sendBinary(encode({ type: maybeDevice ? Kind.Revoked : Kind.Unpaired }));
              socket.close(1008);
              return;
            }
            peer.device = maybeDevice.id;
            const old = active.get(peer.device);
            active.set(peer.device, socket);
            old?.close(1000);
            socket.sendBinary(encode({ type: Kind.Ready }));
            return;
          }
          requireValue(active.get(peer.device) === socket);
          const reading = parseSample(frame, peer.sequence);
          requireValue(!peer.last || store.now() - peer.last >= 1000);
          recordSample(store, peer.device, reading);
          peer.sequence = reading.sequence;
          peer.last = store.now();
        } catch {
          socket.close(1008, "Frame rejected");
        }
      },
      close(socket: ServerWebSocket<Peer>) {
        if (active.get(socket.data.device) === socket) active.delete(socket.data.device);
      },
    },
  };
}
