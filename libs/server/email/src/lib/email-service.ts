import type {
  EmailProvider,
  EmailResult,
  EmailService,
  EmailServiceConfig,
} from '../types';
import { DEFAULT_MAIL_BRAND } from './engine-mail/brand';
import {
  type EngineMail,
  type EngineMailSendContext,
  renderEngineMail,
} from './engine-mail/registry';

/**
 * Create an email service with the given provider and configuration
 *
 * Uses the factory pattern to create an email service instance.
 * This allows for dependency injection and testing with mock providers.
 *
 * @param provider - Email provider implementation
 * @param config - Optional email service configuration
 * @returns Email service instance
 *
 * @example
 * ```typescript
 * import { MockEmailProvider } from './providers/mock.provider';
 *
 * const mockProvider = new MockEmailProvider();
 * const emailService = createEmailService(mockProvider, {
 *   defaultFrom: 'noreply@example.com',
 * });
 *
 * await emailService.sendEngineMail(
 *   'user@example.com',
 *   { template: 'password_changed' },
 *   { baseUrl: 'https://auth.example.com' }
 * );
 * ```
 */
export function createEmailService(
  provider: EmailProvider,
  config?: EmailServiceConfig
): EmailService {
  const defaultFrom = config?.defaultFrom;
  /** The brand of a mail sent with none of its own: the configuration's, or QAuth's. */
  const brand = config?.brand ?? DEFAULT_MAIL_BRAND;

  return {
    async sendEngineMail(
      to: string,
      mail: EngineMail,
      context: EngineMailSendContext
    ): Promise<EmailResult> {
      const { subject, html, text, images } = await renderEngineMail(mail, {
        baseUrl: context.baseUrl,
        brand: context.brand ?? brand,
        ...(context.securityLog === undefined
          ? {}
          : { securityLog: context.securityLog }),
      });
      return provider.sendEmail({
        to,
        subject,
        html,
        text,
        from: defaultFrom,
        inlineImages: images,
      });
    },
  };
}
