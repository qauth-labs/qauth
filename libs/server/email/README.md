# Email Library

Email service library for QAuth: the engine's mail templates and an email service with provider abstraction.

## Overview

The `@qauth-labs/server-email` library provides:

- **Email Service**: Factory-pattern email service with provider abstraction
- **Email Providers**: Resend, SMTP, and Mock providers for sending emails
- **React Email Templates**: Type-safe, component-based email templates

## Installation

This library is part of the QAuth monorepo and is automatically available to other projects within the workspace.

```typescript
import { createEmailService } from '@qauth-labs/server-email';
```

## Email Service

### Email Service

The email service uses dependency injection for flexibility:

```typescript
import {
  createEmailService,
  MockEmailProvider,
} from '@qauth-labs/server-email';

const provider = new MockEmailProvider();
const emailService = createEmailService(provider, {
  defaultFrom: 'noreply@example.com',
});
```

### sendEngineMail()

Sends one of the engine's mails: a template of the registry
(`src/lib/engine-mail/registry.ts`) with that template's data. `baseUrl` is
where every link of the mail starts: the issuer of the realm the account
belongs to. It is given per mail, so a server with several realms links each
account to its own realm.

```typescript
await emailService.sendEngineMail(
  'user@example.com',
  {
    template: 'code',
    purpose: 'verify_account',
    code: '123456',
    expiresInSeconds: 600,
  },
  { baseUrl: 'https://auth.example.com' }
);
```

### Email Provider Interface

The email service is built on a provider abstraction, making it verification-agnostic and reusable for other email types (password reset, notifications, etc.):

```typescript
interface EmailProvider {
  sendEmail(options: EmailOptions): Promise<EmailResult>;
}
```

### Email Providers

The library supports multiple email providers:

#### Mock Provider

For testing and development:

```typescript
import { MockEmailProvider } from '@qauth-labs/server-email';

const provider = new MockEmailProvider();
await provider.sendEmail({
  to: 'user@example.com',
  subject: 'Test',
  text: 'Body',
});

// Get sent emails for testing
const sentEmails = provider.getSentEmails();
console.log(sentEmails);

// Clear history
provider.clearSentEmails();
```

#### Resend Provider

For production use with Resend API:

```typescript
import { ResendEmailProvider } from '@qauth-labs/server-email';

const provider = new ResendEmailProvider({
  apiKey: 're_...',
  fromAddress: 'noreply@example.com',
});

await provider.sendEmail({
  to: 'user@example.com',
  subject: 'Welcome',
  html: '<p>Welcome!</p>',
  text: 'Welcome!',
});
```

**Features**:

- Automatic retry on transient failures: no answer, any 5xx, 429 `rate_limit_exceeded` and 409
  `concurrent_idempotent_requests` are tried again up to three times, after 2 s, 4 s and 8 s or the
  longer wait a `Retry-After` asks for (up to 10 s; a longer one ends the send). Every other answer,
  the daily and monthly quotas included, is final. Each attempt is aborted after 10 s.
- An idempotency key of its own for each send, the same on every attempt, so a retry never sends the mail twice
- A failure's `error` names Resend's status and error name, never its message, which can quote an
  address

#### SMTP Provider

For self-hosted deployments:

```typescript
import { SmtpEmailProvider } from '@qauth-labs/server-email';

const provider = new SmtpEmailProvider({
  host: 'smtp.example.com',
  port: 587,
  secure: false,
  auth: {
    user: 'user@example.com',
    pass: 'password',
  },
  fromAddress: 'noreply@example.com',
});

await provider.sendEmail({
  to: 'user@example.com',
  subject: 'Welcome',
  html: '<p>Welcome!</p>',
  text: 'Welcome!',
});
```

Each mail's name lookup and SMTP session run in a process of their own, which is
killed if the mail is not sent within 60 seconds. `processes` takes a set of
limits of your own (`createSmtpProcesses`).

**Features**:

- Support for STARTTLS and direct SSL/TLS
- Configurable authentication
- Connection pooling via nodemailer

### React Email Templates

Every mail is a React Email template under `src/lib/templates/engine/`, built
from the vendored components of `src/lib/templates/components/` and rendered
to HTML and to plain text. A duration in a mail's text comes from
`formatDuration`, given the lifetime the caller enforces, so the text cannot
promise a window the server does not honour.

Each template imports `React`, although nothing in it names it and the bundles do
not need it: `tsx`, which runs the server from its source in the boot tests, turns
JSX into `React.createElement`.

## API Reference

### Email Service

#### `createEmailService(provider: EmailProvider, config?: EmailServiceConfig): EmailService`

Creates an email service instance.

**Parameters**:

- `provider`: Email provider implementation
- `config`: Optional service configuration (`EmailServiceConfig`)

**Returns**: Email service instance

#### `EmailServiceConfig`

| Field         | Type        | Default | Description                                                              |
| ------------- | ----------- | ------- | ------------------------------------------------------------------------ |
| `defaultFrom` | `string`    | —       | The sender address of every mail.                                        |
| `brand`       | `MailBrand` | QAuth's | The brand the mail is rendered with, unless it is sent with one its own. |

#### `formatDuration(seconds: number): string`

Formats a duration in seconds as English prose for email copy, e.g. `1 hour`,
`24 hours`, `1 hour and 30 minutes`, `3 days`. Remainders are truncated rather
than rounded up so an email never overstates how long a link stays valid.
Non-finite or negative input is treated as zero.

#### `emailService.sendEngineMail(to: string, mail: EngineMail, context: EngineMailSendContext): Promise<EmailResult>`

Sends one of the engine's mails.

**Parameters**:

- `to`: Recipient email address
- `mail`: The template and its data
- `context`: `{ baseUrl, brand? }`, the realm's issuer every link starts at, and
  a brand of the mail's own

**Returns**: Promise resolving to email result. It rejects with
`EngineMailError` when the data does not fit the template.

## Testing

Run tests:

```bash
nx test server-email
```

## Type Exports

```typescript
import type {
  EmailProvider,
  EmailService,
  EmailOptions,
  EmailResult,
  EmailServiceConfig,
} from '@qauth-labs/server-email';
```

## Related Libraries

- [`@qauth-labs/fastify-plugin-email`](../../fastify/plugins/email/README.md): Fastify plugin for email service
- [`@qauth-labs/server-password`](../password/README.md): Password hashing library
- [`@qauth-labs/shared-validation`](../../shared/validation/README.md): Email validation utilities

## License

Apache-2.0
