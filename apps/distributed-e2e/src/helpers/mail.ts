import { setTimeout as delay } from 'node:timers/promises';

/**
 * The verification mail, read from the Mailpit the test overlay adds as the
 * deployment's mail relay. A password sign-in is refused until the address is
 * verified (`REQUIRE_VERIFIED_ACCOUNT`, on by default), so the test verifies
 * each account as a person does: the token from the mail, then
 * `POST /auth/verify`.
 */

/** A verification token in the mail's link: `…/auth/verify?token=<64 hex>`. */
const TOKEN = /[?&]token=([0-9a-f]{64})\b/i;

/** The token of a verification link in a mail's text, or undefined. */
export function verificationTokenIn(text: string): string | undefined {
  return TOKEN.exec(text)?.[1];
}

async function getJson(url: string): Promise<Record<string, unknown>> {
  const response = await fetch(url);
  if (response.status !== 200) {
    throw new Error(`GET ${url} answered ${response.status}: ${await response.text()}`);
  }
  return (await response.json()) as Record<string, unknown>;
}

/**
 * Wait for the newest mail to `address` that carries a verification link, and
 * answer its token. Registration sends the mail off the request path, so it
 * may arrive after the answer.
 *
 * @param mailUrl - Mailpit's HTTP address, such as `http://127.0.0.1:49160`
 * @throws when no such mail arrives within `timeoutMs`
 */
export async function waitForVerificationToken(
  mailUrl: string,
  address: string,
  timeoutMs = 30_000
): Promise<string> {
  const deadline = Date.now() + timeoutMs;
  const base = mailUrl.replace(/\/$/, '');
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
      const token = verificationTokenIn(
        `${String(full['Text'] ?? '')}\n${String(full['HTML'] ?? '')}`
      );
      if (token) return token;
    }
    if (Date.now() > deadline) {
      throw new Error(
        `No verification mail to ${address} reached ${mailUrl} within ${timeoutMs} ms ` +
          `(${messages.length} mail(s) to the address).`
      );
    }
    await delay(250);
  }
}
