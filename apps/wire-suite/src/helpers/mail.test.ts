import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { type LoopbackServer, startLoopbackServer } from './loopback-server';
import { mailedCodeIn, waitForMailedCode } from './mail';

const MAIL_TEXT = [
  'Your verification code',
  '',
  'Enter this code to prove that this email address is yours:',
  '',
  '01234567',
  '',
  'The code works once and expires in 10 minutes.',
].join('\r\n');

describe('the code in a mail', () => {
  it('is the eight digits on a line of their own, leading zero included', () => {
    expect(mailedCodeIn(MAIL_TEXT)).toBe('01234567');
  });

  it('is no other number: one inside a sentence, a shorter one or a longer one', () => {
    expect(
      mailedCodeIn('Order 12345678 is on its way.\n1234567\n123456789\n')
    ).toBeUndefined();
  });
});

describe('waiting for a mailed code', () => {
  let server: LoopbackServer;
  let searches = 0;

  beforeAll(async () => {
    server = await startLoopbackServer((request, response) => {
      const url = new URL(request.url ?? '/', 'http://127.0.0.1');
      const json = (body: unknown) => {
        response.writeHead(200, { 'content-type': 'application/json' });
        response.end(JSON.stringify(body));
      };
      if (url.pathname === '/api/v1/search') {
        searches += 1;
        const found =
          url.searchParams.get('query') === 'to:"a@example.com"' &&
          searches > 1;
        return json({ messages: found ? [{ ID: 'm1' }] : [] });
      }
      return json({
        Text: MAIL_TEXT,
        HTML: '<p style="color:#12345678">x</p>',
      });
    });
  });

  afterAll(async () => {
    await server.close();
  });

  it('asks again until the mail is there', async () => {
    expect(await waitForMailedCode(server.url, 'a@example.com')).toBe(
      '01234567'
    );
    expect(searches).toBe(2);
  });

  it('gives up and names the address', async () => {
    await expect(
      waitForMailedCode(server.url, 'b@example.com', 0)
    ).rejects.toThrow(/no mail with a code for b@example\.com/);
  });
});
