import { PREFERRED_TLS_GROUPS } from '@qauth-labs/core-crypto';
import type { Transporter } from 'nodemailer';
import nodemailer from 'nodemailer';

import type {
  EmailOptions,
  EmailProvider,
  EmailResult,
  SmtpProviderConfig,
} from '../../types';
import {
  normalizeSmtpHost,
  resolveSmtpDestination,
  type SmtpConnectionPolicy,
  STRICT_SMTP_CONNECTION_POLICY,
} from '../smtp-destination';
import { SmtpConnectionTransport } from './smtp-connection-transport';
import { type SmtpProcess, smtpProcesses } from './smtp-process';

/**
 * SMTP email provider implementation.
 *
 * Each mail resolves the host and checks the address it connects to against
 * `config.connection` (#529, from the review of #937): a public unicast
 * address unless the operator allows the host, never a cloud metadata
 * address. The connection then dials that address, with the host name as its
 * TLS server name, so the certificate is checked against the name and DNS
 * cannot point the connection anywhere else. A connection that starts
 * without TLS (`secure: false`) must be upgraded with STARTTLS unless the
 * operator allows plaintext (`SMTP_ALLOW_PLAINTEXT`).
 *
 * The lookup and the connection run in a process of their own, killed when the
 * mail passes its deadline, and only so many at once (`smtp-process.ts`): no
 * relay can hold the server's process.
 *
 * Each connection's key exchange group goes to `config.recordKeyExchange` once
 * its session is set up, after STARTTLS too (#1210), so it is logged.
 */
export class SmtpEmailProvider implements EmailProvider {
  private readonly config: SmtpProviderConfig;
  private readonly defaultFrom?: string;
  private readonly connection: SmtpConnectionPolicy;

  constructor(config: SmtpProviderConfig) {
    this.config = config;
    this.defaultFrom = config.fromAddress;
    this.connection = config.connection ?? STRICT_SMTP_CONNECTION_POLICY;
  }

  /** The transport of one mail, to the address its host resolves to now. */
  private async transporter(process: SmtpProcess): Promise<Transporter> {
    const { address, servername } = await resolveSmtpDestination(
      this.config.host,
      {
        lookup: (hostname) => process.lookup(hostname),
        ...this.connection,
      }
    );
    const transport = new SmtpConnectionTransport(
      {
        host: address,
        port: this.config.port,
        secure: this.config.secure,
        auth: this.config.auth,
        // A connection that starts in the clear must become TLS, unless the
        // operator allows a plaintext relay; a realm setting never can.
        requireTLS: this.config.secure
          ? false
          : !this.connection.allowPlaintext,
        ...(servername === undefined ? {} : { servername }),
        // The certificate is checked, against the host name when it is one,
        // and the key exchange prefers the hybrid post-quantum X25519MLKEM768
        // (#1188), whether TLS starts at once or after STARTTLS.
        tls: {
          rejectUnauthorized: true,
          ecdhCurve: PREFERRED_TLS_GROUPS,
          ...(servername === undefined ? {} : { servername }),
        },
      },
      process,
      this.config.recordKeyExchange
    );
    return nodemailer.createTransport(transport);
  }

  /**
   * Send an email via SMTP
   *
   * @param options - Email options
   * @returns Promise resolving to email result
   */
  async sendEmail(options: EmailOptions): Promise<EmailResult> {
    try {
      const from = options.from || this.defaultFrom;
      if (!from) {
        return {
          success: false,
          error:
            'From address is required. Set it in options or provider config.',
        };
      }

      // Validate that at least html or text is provided
      if (!options.html && !options.text) {
        return {
          success: false,
          error: 'Either html or text content must be provided',
        };
      }

      const mail = {
        from,
        to: options.to,
        subject: options.subject,
        text: options.text,
        html: options.html,
        ...(options.inlineImages !== undefined &&
        options.inlineImages.length > 0
          ? {
              // Inline parts the HTML names through `cid:`, not files to open.
              attachments: options.inlineImages.map((image) => ({
                filename: image.filename,
                content: image.content,
                contentType: image.contentType,
                cid: image.contentId,
                contentDisposition: 'inline' as const,
              })),
            }
          : {}),
      };
      const processes = this.config.processes ?? smtpProcesses;
      const info = await processes.run(
        normalizeSmtpHost(this.config.host),
        async (process) => (await this.transporter(process)).sendMail(mail)
      );

      return {
        success: true,
        messageId: info.messageId,
      };
    } catch (error) {
      // Handle connection errors
      if (error instanceof Error) {
        const isConnectionError =
          error.message.includes('ECONNREFUSED') ||
          error.message.includes('ETIMEDOUT') ||
          error.message.includes('ENOTFOUND') ||
          error.message.includes('authentication failed') ||
          error.message.includes('Invalid login');

        if (isConnectionError) {
          return {
            success: false,
            error: `SMTP connection error: ${error.message}`,
          };
        }
      }

      return {
        success: false,
        error:
          error instanceof Error ? error.message : 'Unknown error occurred',
      };
    }
  }
}
