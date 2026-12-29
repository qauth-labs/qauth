import { describe, expect, it } from 'vitest';

import { createEmailService } from './email-service';
import { resolveMailBrand } from './engine-mail/brand';
import { MockEmailProvider } from './providers/mock.provider';
import { QAUTH_MAIL_LOGO_IMAGE } from './templates/qauth-logo';

/** Where the links of these mails start: the realm's issuer. */
const LINK = { baseUrl: 'https://auth.example.com' };

describe('createEmailService', () => {
  it('should create an email service', () => {
    const provider = new MockEmailProvider();
    const service = createEmailService(provider);
    expect(service).toHaveProperty('sendEngineMail');
  });

  it('should create an email service with config', () => {
    const provider = new MockEmailProvider();
    const service = createEmailService(provider, {
      defaultFrom: 'noreply@example.com',
    });
    expect(service).toHaveProperty('sendEngineMail');
  });
});

describe('EmailService', () => {
  it('sends an engine mail to the address, from the configured sender', async () => {
    const customProvider = new MockEmailProvider();
    const customService = createEmailService(customProvider, {
      defaultFrom: 'noreply@example.com',
    });

    const result = await customService.sendEngineMail(
      'user@example.com',
      { template: 'password_changed' },
      LINK
    );

    expect(result.success).toBe(true);
    expect(result.messageId).toBeDefined();
    const [mail] = customProvider.getSentEmails();
    expect(mail?.to).toBe('user@example.com');
    expect(mail?.from).toBe('noreply@example.com');
  });

  describe('the brand of the mail', () => {
    it('renders an engine mail with the service’s brand when it is given none', async () => {
      const provider = new MockEmailProvider();
      const named = createEmailService(provider, {
        brand: resolveMailBrand({ name: 'delur.io' }),
      });

      await named.sendEngineMail(
        'a@example.com',
        { template: 'password_changed' },
        LINK
      );

      const [mail] = provider.getSentEmails();
      expect(mail?.text).toContain('This email was sent by delur.io');
      expect(mail?.html).not.toContain('QAuth');
      expect(mail?.inlineImages).toEqual([]);
    });

    it('uses the brand an engine mail is sent with over the service’s', async () => {
      const provider = new MockEmailProvider();
      const named = createEmailService(provider, {
        brand: resolveMailBrand({ name: 'delur.io' }),
      });

      await named.sendEngineMail(
        'a@example.com',
        { template: 'password_changed' },
        { ...LINK, brand: resolveMailBrand({ name: 'Acme Login' }) }
      );

      const [mail] = provider.getSentEmails();
      expect(mail?.text).toContain('This email was sent by Acme Login');
      expect(mail?.html).not.toContain('delur.io');
    });

    it('names a mail QAuth, with QAuth’s mark, when the service has no brand', async () => {
      const provider = new MockEmailProvider();
      await createEmailService(provider).sendEngineMail(
        'a@example.com',
        { template: 'password_changed' },
        LINK
      );

      const [mail] = provider.getSentEmails();
      expect(mail?.text).toContain('This email was sent by QAuth');
      expect(mail?.inlineImages).toEqual([QAUTH_MAIL_LOGO_IMAGE]);
    });
  });
});
