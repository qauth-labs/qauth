import { setTimeout as delay } from 'node:timers/promises';

/**
 * The verification mail, read from the Mailpit instance the servers deliver to
 * over SMTP (`EMAIL_PROVIDER=smtp`).
 *
 * Every release since 0.1.0 refuses a password sign-in until the address is
 * verified (`REQUIRE_VERIFIED_ACCOUNT`, default true), so the test verifies
 * each account the way a person does. A release with the legacy registration
 * mails a link, whose token goes to `POST /auth/verify`; from #711 on the
 * hosted sign-up mails a code, which its next step asks for. That also checks
 * that the verified state survives the upgrade, which a mock mail provider
 * could not.
 */

/** A verification token in the mail's link: `…/auth/verify?token=<64 hex>`. */
const TOKEN = /[?&]token=([0-9a-f]{64})\b/i;

/** The token of a verification link in a mail's text, or undefined. */
export function verificationTokenIn(text: string): string | undefined {
  return TOKEN.exec(text)?.[1];
}

/** An eight-digit code on a line of its own, as the mail's plain text shows it. */
const CODE = /^[ \t]*(\d{8})[ \t]*$/m;

/** The sign-up code in a mail's plain text, or undefined. */
export function signUpCodeIn(text: string): string | undefined {
  return CODE.exec(text.replaceAll('\r', ''))?.[1];
}

async function getJson(url: string): Promise<Record<string, unknown>> {
  const response = await fetch(url);
  if (response.status !== 200) {
    throw new Error(
      `GET ${url} answered ${response.status}: ${await response.text()}`
    );
  }
  return (await response.json()) as Record<string, unknown>;
}

/**
 * Wait for the newest mail to `address` in which `find` finds something, and
 * return that. The servers send mail off the request path, so it may arrive
 * after the response.
 *
 * @param mailUrl Mailpit's HTTP address, e.g. `http://localhost:8025`
 * @throws when no such mail arrives within `timeoutMs`
 */
async function waitForMail(
  mailUrl: string,
  address: string,
  what: string,
  find: (mail: {
    readonly text: string;
    readonly html: string;
  }) => string | undefined,
  timeoutMs: number
): Promise<string> {
  const base = mailUrl.replace(/\/$/, '');
  const deadline = Date.now() + timeoutMs;
  const search = `${base}/api/v1/search?query=${encodeURIComponent(`to:"${address}"`)}`;
  for (;;) {
    const result = await getJson(search);
    // Mailpit lists the newest first.
    const messages = Array.isArray(result['messages'])
      ? (result['messages'] as { ID?: unknown }[])
      : [];
    for (const message of messages) {
      if (typeof message.ID !== 'string') continue;
      const full = await getJson(`${base}/api/v1/message/${message.ID}`);
      const found = find({
        text: String(full['Text'] ?? ''),
        html: String(full['HTML'] ?? ''),
      });
      if (found) return found;
    }
    if (Date.now() > deadline) {
      throw new Error(
        `No mail to ${address} with ${what} reached ${mailUrl} within ${timeoutMs} ms ` +
          `(${messages.length} mail(s) to the address).`
      );
    }
    await delay(250);
  }
}

/** The token of the verification link the legacy registration mails to `address`. */
export function waitForVerificationToken(
  mailUrl: string,
  address: string,
  timeoutMs = 20_000
): Promise<string> {
  return waitForMail(
    mailUrl,
    address,
    'a verification link',
    ({ text, html }) => verificationTokenIn(`${text}\n${html}`),
    timeoutMs
  );
}

/** The code the hosted sign-up mails to `address`. */
export function waitForSignUpCode(
  mailUrl: string,
  address: string,
  timeoutMs = 20_000
): Promise<string> {
  return waitForMail(
    mailUrl,
    address,
    'a code',
    ({ text }) => signUpCodeIn(text),
    timeoutMs
  );
}
