import type {
  MailMessage,
  SMTPConnectionOptions,
  SMTPSentMessageInfo,
  Transport,
} from 'nodemailer';

import type { SmtpProcess } from './smtp-process';

/** What {@link SmtpConnectionTransport} sends with: nodemailer's SMTP options and a password login. */
export interface SmtpConnectionTransportOptions extends SMTPConnectionOptions {
  /** The login, sent once the session is set up when the server offers AUTH. */
  readonly auth?: { readonly user: string; readonly pass: string };
}

/**
 * A nodemailer transport that sends each mail over one connection of
 * nodemailer's own SMTP client, `SMTPConnection` (#1210), in an SMTP process
 * (`smtp-session.ts`). The mailer composes the message here; the connection,
 * TLS, STARTTLS, the login and the message's delivery happen there, with the
 * options nodemailer would get from `createTransport`. Once the session is set
 * up, `onSession` gets the key exchange group the relay negotiated.
 *
 * Only what QAuth sends with is carried over: a password login from the
 * options, and the envelope and message the mailer composed. No per-mail
 * login, no proxy socket and no abort signal.
 */
export class SmtpConnectionTransport implements Transport<SMTPSentMessageInfo> {
  readonly options: SmtpConnectionTransportOptions;
  private readonly process: SmtpProcess;
  private readonly onSession?: (group: string | undefined) => void;
  readonly name = 'SMTP';
  readonly version = 'SMTPConnection';

  constructor(
    options: SmtpConnectionTransportOptions,
    process: SmtpProcess,
    onSession?: (group: string | undefined) => void
  ) {
    this.options = options;
    this.process = process;
    this.onSession = onSession;
  }

  send(
    mail: MailMessage<SMTPSentMessageInfo>,
    callback: (error: Error | null, info?: SMTPSentMessageInfo) => void
  ): void {
    this.deliver(mail).then(
      (info) => callback(null, info),
      (error: unknown) =>
        callback(error instanceof Error ? error : new Error('SMTP send failed'))
    );
  }

  private async deliver(
    mail: MailMessage<SMTPSentMessageInfo>
  ): Promise<SMTPSentMessageInfo> {
    const { from, to } = mail.message.getEnvelope();
    const messageId = mail.message.messageId();
    const chunks: Buffer[] = [];
    for await (const chunk of mail.message.createReadStream())
      chunks.push(Buffer.from(chunk));
    const { auth, ...options } = this.options;
    await this.process.send(
      {
        options,
        ...(auth === undefined ? {} : { auth }),
        envelope: { from, to },
        message: Buffer.concat(chunks).toString('base64'),
      },
      (group) => {
        // What `onSession` does is never the mail's failure.
        try {
          this.onSession?.(group);
        } catch {
          // A recorder that throws leaves the mail to go out.
        }
      }
    );
    return { envelope: { from, to }, messageId } as SMTPSentMessageInfo;
  }
}
