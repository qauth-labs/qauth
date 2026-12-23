import type { MailBrand } from '../lib/engine-mail/brand';
import type { EngineMail, EngineMailSendContext } from '../lib/engine-mail/registry';
import type { EmailResult } from './core';

/**
 * Email service configuration
 */
export interface EmailServiceConfig {
  /** Default sender email address */
  defaultFrom?: string;
  /**
   * The brand the service's mail is rendered with: its name, logo and
   * colours. A realm's service is given the brand of its sender name
   * (`mail.fromName`). An engine mail sent with a brand of its own uses that.
   *
   * @default DEFAULT_MAIL_BRAND (QAuth's)
   */
  brand?: MailBrand;
}

/**
 * Email service interface
 *
 * Provides domain-specific email methods built on top of the generic EmailProvider
 */
export interface EmailService {
  /**
   * Send one of the engine's mails (PRO-14, #637): a template of the registry
   * (`engine-mail/registry.ts`) with its data, rendered with the realm's
   * brand, every link starting at the realm's issuer.
   *
   * It applies no send cap: the engine's capped sender decides whether a mail
   * goes out before it calls this.
   *
   * @param to - Recipient email address
   * @param mail - The template and its data
   * @param context - The realm's issuer and brand
   * @throws EngineMailError when the data does not fit the template
   */
  sendEngineMail(
    to: string,
    mail: EngineMail,
    context: EngineMailSendContext
  ): Promise<EmailResult>;
}
