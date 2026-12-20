import { test, expect } from "bun:test";
import { deliveryConfig } from "../src/delivery";
import { deliver, queue } from "../src/mail";
import { hour, minute } from "../src/store";
import { testServer } from "./helpers";

const config = {
  MAIL_MODE: "ses",
  MAIL_FROM: "fleet@example.invalid",
  STAGING_RECIPIENT: "owner@example.invalid",
};
test("external mail is off by default and misconfigured SES cannot start", () => {
  expect(deliveryConfig({})).toBeUndefined();
  expect(() => deliveryConfig({ MAIL_MODE: "ses" })).toThrow();
});
test("only the invited address reaches the SES client", async () => {
  // Arrange
  const addresses: string[] = [];
  const cfg = deliveryConfig(config, {
    send: async (cmd) => {
      addresses.push(...(cmd.input.Destination?.ToAddresses ?? []));
      return { MessageId: "synthetic" };
    },
  });
  if (!cfg) throw new Error("Expected test sender");
  const letter = {
    id: "test",
    recipient: "guest@example.invalid",
    subject: "test",
    body: "test",
    attempts: 1,
  };
  // Act
  await expect(cfg.send(letter)).rejects.toThrow();
  await cfg.send({ ...letter, recipient: cfg.recipient });
  // Assert
  expect(addresses).toEqual(["owner@example.invalid"]);
});
test("an uncertain SES attempt is held for reconciliation instead of sending twice", async () => {
  const svc = testServer();
  try {
    // Arrange
    let attempts = 0;
    const cfg = deliveryConfig(config, {
      send: async () => {
        attempts++;
        throw new Error("timeout");
      },
    });
    if (!cfg) throw new Error("Expected test sender");
    queue(svc.store, "test", cfg.recipient, "subject", "body", svc.store.now() + hour);
    // Act
    await deliver(svc.store, cfg.send, cfg.attempts);
    svc.advance(minute * 3);
    await deliver(svc.store, cfg.send, cfg.attempts);
    // Assert
    expect(attempts).toBe(1);
  } finally {
    svc.close();
  }
});
test("signup with an uninvited address never queues mail", async () => {
  const svc = testServer();
  try {
    // Arrange
    svc.store.settings.maybeRecipient = config.STAGING_RECIPIENT;
    const { cookie } = await svc.unlocked();
    // Act
    const response = await svc.api("signup/email", { email: "other@example.invalid" }, cookie);
    // Assert
    expect(response.status).toBe(403);
    expect(svc.store.db.query("SELECT * FROM outbox").all()).toHaveLength(0);
  } finally {
    svc.close();
  }
});
