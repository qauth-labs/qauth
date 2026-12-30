import { setTimeout as delay } from 'node:timers/promises';

/** The stack's mail, read from the Mailpit the overlay adds as its mail server. */

/** An eight-digit code on a line of its own, as the mail's plain text shows it. */
const CODE = /^[ \t]*(\d{8})[ \t]*$/m;

/** The code in a mail's plain text, or undefined. */
export function mailedCodeIn(text: string): string | undefined {
  return CODE.exec(text.replaceAll('\r', ''))?.[1];
}

async function getJson(url: URL): Promise<Record<string, unknown>> {
  const response = await fetch(url);
  const text = await response.text();
  if (!response.ok)
    throw new Error(`GET ${url.href} answered ${response.status}: ${text}`);
  return JSON.parse(text) as Record<string, unknown>;
}

/**
 * The code QAuth mailed to `address`. The auth server sends the mail off the
 * request path, so it may arrive after the page that asks for the code.
 */
export async function waitForMailedCode(
  mailUrl: string,
  address: string,
  timeoutMs = 30_000
): Promise<string> {
  const search = new URL('/api/v1/search', mailUrl);
  search.searchParams.set('query', `to:"${address}"`);
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const { messages } = (await getJson(search)) as {
      messages?: { ID: string }[];
    };
    for (const { ID } of messages ?? []) {
      const mail = await getJson(new URL(`/api/v1/message/${ID}`, mailUrl));
      const code = mailedCodeIn(String(mail['Text'] ?? ''));
      if (code !== undefined) return code;
    }
    if (Date.now() > deadline) {
      throw new Error(
        `no mail with a code for ${address} within ${timeoutMs / 1000} s`
      );
    }
    await delay(250);
  }
}
