import { setTimeout as delay } from 'node:timers/promises';

/**
 * The codes the server mails, read from the Mailpit instance the target
 * delivers to over SMTP (`QAUTH_WIRE_MAIL_URL`).
 */

/** An eight-digit code on a line of its own, as the mail's plain text shows it. */
const CODE = /^[ \t]*(\d{8})[ \t]*$/m;

/** The code in a mail's plain text, or undefined. */
export function mailedCodeIn(text: string): string | undefined {
  return CODE.exec(text.replaceAll('\r', ''))?.[1];
}

async function getJson(url: string): Promise<Record<string, unknown>> {
  const response = await fetch(url, { redirect: 'manual' });
  const text = await response.text();
  if (response.status !== 200) {
    throw new Error(
      `GET ${url} answered ${response.status}: ${text.slice(0, 300)}`
    );
  }
  return JSON.parse(text) as Record<string, unknown>;
}

/**
 * Wait for a mail to `address` that carries a code, and return the code. The
 * server sends the mail off the request path, so it may arrive after the
 * response. Use it for an address that is sent one code: it returns the code
 * of the newest mail that has one.
 *
 * @param mailUrl Mailpit's HTTP address, e.g. `http://localhost:8025`
 * @throws when no such mail arrives within `timeoutMs`
 */
export async function waitForMailedCode(
  mailUrl: string,
  address: string,
  timeoutMs = 15_000
): Promise<string> {
  const base = mailUrl.replace(/\/$/, '');
  const search = `${base}/api/v1/search?query=${encodeURIComponent(`to:"${address}"`)}`;
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const result = await getJson(search);
    const messages = Array.isArray(result['messages'])
      ? (result['messages'] as { ID?: unknown }[])
      : [];
    for (const message of messages) {
      if (typeof message.ID !== 'string') continue;
      const full = await getJson(
        `${base}/api/v1/message/${encodeURIComponent(message.ID)}`
      );
      const code = mailedCodeIn(String(full['Text'] ?? ''));
      if (code !== undefined) return code;
    }
    if (Date.now() > deadline) {
      throw new Error(
        `no mail with a code for ${address} reached ${base} within ${timeoutMs} ms ` +
          `(${messages.length} mail(s) to the address)`
      );
    }
    await delay(200);
  }
}
