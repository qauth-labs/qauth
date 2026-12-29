import { setTimeout as delay } from 'node:timers/promises';

/**
 * The code a sign-up mails, read from the Mailpit the test overlay adds as the
 * deployment's mail relay. An account comes into being only once its address
 * is verified, so the test signs up as a person does: with the code from the
 * mail.
 */

/** An eight-digit code on a line of its own, as the mail's plain text shows it. */
const CODE = /^[ \t]*(\d{8})[ \t]*$/m;

/** The code in a mail's plain text, or undefined. */
export function mailedCodeIn(text: string): string | undefined {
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
 * Wait for the newest mail to `address` that carries a code, and answer
 * the code. The server sends the mail off the request path, so it may arrive
 * after the answer.
 *
 * @param mailUrl - Mailpit's HTTP address, such as `http://127.0.0.1:49160`
 * @throws when no such mail arrives within `timeoutMs`
 */
export async function waitForMailedCode(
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
      const code = mailedCodeIn(String(full['Text'] ?? ''));
      if (code !== undefined) return code;
    }
    if (Date.now() > deadline) {
      throw new Error(
        `No mail with a code for ${address} reached ${mailUrl} within ${timeoutMs} ms ` +
          `(${messages.length} mail(s) to the address).`
      );
    }
    await delay(250);
  }
}
