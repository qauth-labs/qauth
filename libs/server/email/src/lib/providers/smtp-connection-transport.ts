import type {
  MailMessage,
  SMTPConnectionOptions,
  SMTPSentMessageInfo,
  Transport,
} from 'nodemailer';
import SMTPConnection from 'nodemailer/lib/smtp-connection';

/** What {@link SmtpConnectionTransport} sends with: nodemailer's SMTP options and a password login. */
export interface SmtpConnectionTransportOptions extends SMTPConnectionOptions {
  /** The login, sent once the session is set up when the server offers AUTH. */
  readonly auth?: { readonly user: string; readonly pass: string };
}

/**
 * A nodemailer transport that sends each mail over one connection of
 * nodemailer's own SMTP client, `SMTPConnection` (#1210).
 *
 * nodemailer's SMTP transport opens the connection, upgrades it with
 * STARTTLS and closes it inside `sendMail`, and hands no socket out. This
 * transport runs the same steps through `SMTPConnection`, the client that
 * transport is built on, which exposes the connection's socket
 * (`_socket`, public since nodemailer 7.0.4). Once the session is set up,
 * that socket is the TLS socket on implicit TLS and after STARTTLS alike, and
 * `onSession` gets it: QAuth reads the key exchange the relay negotiated from
 * it. Connecting, TLS, STARTTLS, the login and the message are nodemailer's,
 * with the options it would get from `createTransport`.
 *
 * Only what QAuth sends with is carried over: a password login from the
 * options, and the envelope and message the mailer composed. No per-mail
 * login, no proxy socket and no abort signal.
 */
export class SmtpConnectionTransport implements Transport<SMTPSentMessageInfo> {
  readonly name = 'SMTP';
  readonly version = 'SMTPConnection';

  constructor(
    readonly options: SmtpConnectionTransportOptions,
    private readonly onSession?: (socket: unknown) => void
  ) {}

  send(
    mail: MailMessage<SMTPSentMessageInfo>,
    callback: (error: Error | null, info?: SMTPSentMessageInfo) => void
  ): void {
    const connection = new SMTPConnection(this.options);
    let returned = false;
    const finish = (error: Error | null, info?: SMTPSentMessageInfo) => {
      if (returned) return;
      returned = true;
      connection.close();
      callback(error, info);
    };
    connection.once('error', (error: Error) => finish(error));

    const deliver = () => {
      const envelope = mail.message.getEnvelope();
      const messageId = mail.message.messageId();
      connection.send(envelope, mail.message.createReadStream(), (error, info) => {
        if (returned) return;
        if (error) {
          finish(error);
          return;
        }
        finish(null, {
          ...info,
          envelope: { from: envelope.from, to: envelope.to },
          messageId,
        } as SMTPSentMessageInfo);
      });
    };

    connection.connect((error) => {
      if (returned) return;
      if (error) {
        finish(error);
        return;
      }
      // The session is set up: TLS is up, STARTTLS included, and the server
      // answered EHLO over it. What `onSession` does is never the mail's
      // failure.
      try {
        this.onSession?.(connection._socket);
      } catch {
        // A recorder that throws leaves the mail to go out.
      }
      const { auth } = this.options;
      if (auth === undefined || !connection.allowsAuth) {
        deliver();
        return;
      }
      connection.login(
        { user: auth.user, credentials: { user: auth.user, pass: auth.pass } },
        (loginError) => {
          if (returned) return;
          if (loginError) {
            finish(loginError);
            return;
          }
          deliver();
        }
      );
    });
  }
}
