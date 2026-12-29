import type {
  EmailOptions,
  EmailProvider,
  EmailResult,
  MockProviderConfig,
} from '../../types';

/**
 * Check if running in test environment
 */
function isTestEnvironment(): boolean {
  return process.env['NODE_ENV'] === 'test' || process.env['VITEST'] === 'true';
}

/** Check if running on a developer's machine: `NODE_ENV=development`, said outright. */
function isDevelopmentEnvironment(): boolean {
  return process.env['NODE_ENV'] === 'development';
}

/**
 * Mock email provider for testing and development: it delivers nothing.
 *
 * - In tests it keeps each mail in memory ({@link getSentEmails}) and prints
 *   nothing.
 * - In development it prints each mail to the console, and keeps none.
 * - Anywhere else, an unset `NODE_ENV` included, it prints only that a mail
 *   was not delivered. A mail holds a person's address and may hold a sign-up
 *   code, and a server's output reaches more people than its mail does.
 */
export class MockEmailProvider implements EmailProvider {
  private sentEmails: EmailOptions[] = [];
  private readonly keepsMails: boolean;
  private readonly logToConsole: boolean;
  private readonly showsContent: boolean;

  constructor(options?: MockProviderConfig) {
    this.keepsMails = isTestEnvironment();
    this.showsContent = this.keepsMails || isDevelopmentEnvironment();
    // Default: log to console unless in test environment
    this.logToConsole = options?.logToConsole ?? !this.keepsMails;
  }

  /**
   * Send an email (mock implementation): see the class for what is printed
   * and what is kept.
   *
   * @param options - Email options
   * @returns Promise resolving to success result
   */
  async sendEmail(options: EmailOptions): Promise<EmailResult> {
    if (this.keepsMails) this.sentEmails.push(options);

    if (this.logToConsole && this.showsContent) {
      console.log('[MockEmailProvider] Email sent:', {
        to: options.to,
        subject: options.subject,
        from: options.from,
        text: options.text ? options.text.substring(0, 100) + '...' : undefined,
        html: options.html ? '[HTML content]' : undefined,
      });
    } else if (this.logToConsole) {
      console.log(
        "[MockEmailProvider] A mail was not delivered: the realm's mail provider is mock, which delivers nothing"
      );
    }

    return {
      success: true,
      messageId: `mock-${Date.now()}-${Math.random().toString(36).substring(7)}`,
    };
  }

  /**
   * Get all sent emails (for testing): kept in a test environment alone
   *
   * @returns Array of sent email options
   */
  getSentEmails(): EmailOptions[] {
    return [...this.sentEmails];
  }

  /**
   * Clear sent emails history (for testing)
   */
  clearSentEmails(): void {
    this.sentEmails = [];
  }
}
