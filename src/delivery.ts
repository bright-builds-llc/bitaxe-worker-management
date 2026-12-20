import { SESv2Client, SendEmailCommand } from "@aws-sdk/client-sesv2";
import { type Letter, provider } from "./mail";

type SES = {
  send: (
    cmd: SendEmailCommand,
    options: { abortSignal: AbortSignal },
  ) => Promise<{ MessageId?: string }>;
};
type DeliveryEnv = {
  [name: string]: string | undefined;
  MAIL_MODE?: string;
  MAIL_ENDPOINT?: string;
  MAIL_TOKEN?: string;
  MAIL_FROM?: string;
  STAGING_RECIPIENT?: string;
  AWS_REGION?: string;
};

/** External mail is opt-in, single-recipient, and uses one provider per deployment. */
export function deliveryConfig(env: DeliveryEnv, maybeClient?: SES) {
  const mode = env.MAIL_MODE || "local";
  if (mode === "local") return undefined;
  const recipient = env.STAGING_RECIPIENT?.toLowerCase();
  const from = env.MAIL_FROM;
  if (
    !recipient ||
    !from ||
    ![recipient, from].every((address) => /^[A-Za-z0-9_+.%\x2d]+@[A-Za-z0-9.-]+$/.test(address))
  )
    throw new Error("Set one STAGING_RECIPIENT and MAIL_FROM");
  let dispatch: (mail: Letter) => Promise<void>;
  if (mode === "ses") {
    const client =
      maybeClient ?? new SESv2Client({ region: env.AWS_REGION || "us-east-2", maxAttempts: 1 });
    dispatch = async (mail: Letter) => {
      const response = await client.send(
        new SendEmailCommand({
          FromEmailAddress: from,
          Destination: { ToAddresses: [recipient] },
          Content: {
            Simple: {
              Subject: { Data: mail.subject, Charset: "UTF-8" },
              Body: { Text: { Data: mail.body, Charset: "UTF-8" } },
            },
          },
        }),
        { abortSignal: AbortSignal.timeout(8000) },
      );
      if (!response.MessageId) throw new Error("SES acknowledgement missing");
    };
  } else if (mode === "http") {
    dispatch = provider(env.MAIL_ENDPOINT ?? "", env.MAIL_TOKEN ?? "", from);
  } else throw new Error("Unknown MAIL_MODE");
  return {
    recipient,
    attempts: mode === "ses" ? 1 : 5,
    send: async (mail: Letter) => {
      if (mail.recipient !== recipient) throw new Error("Unapproved staging recipient");
      await dispatch(mail);
    },
  };
}
