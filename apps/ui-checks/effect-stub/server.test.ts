import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { type Domain, domainOf, readDomain } from './operations.ts';
import { type EffectStub, startEffectStub } from './server.ts';

/** The effect stub (#566): an action's three modes, what releases a held one, and what is not an action. */

const FIXTURE_DOMAIN = join(
  import.meta.dirname,
  '../fixtures/replay/graphs/domain'
);
const CONSENT = '/account/consents/0199fa10-5c6d-7e8f-9a0b-1c2d3e4f5a6b';
const EXAMPLE = {
  id: '0199fa10-5c6d-7e8f-9a0b-1c2d3e4f5a6b',
  appName: 'Example Notes',
  scopes: ['openid', 'profile'],
};

const domain = readDomain(FIXTURE_DOMAIN);
const closing: (() => Promise<unknown>)[] = [];

async function start(options: { domains?: Domain[]; upstream?: string } = {}) {
  const stub = await startEffectStub({
    domains: [domain],
    port: 0,
    releaseWaitMs: 300,
    ...options,
  });
  closing.push(() => stub.close());
  return stub;
}

const read = (stub: EffectStub) => fetch(new URL(CONSENT, stub.origin));
const revoke = (stub: EffectStub) =>
  fetch(new URL(CONSENT, stub.origin), { method: 'DELETE' });

/** Whether a request is still unanswered a moment after it was sent. */
async function waits(answer: Promise<Response>): Promise<boolean> {
  const later = new Promise<'later'>((resolve) =>
    setTimeout(() => resolve('later'), 100)
  );
  return (await Promise.race([answer, later])) === 'later';
}

afterEach(async () => {
  await Promise.all(closing.splice(0).map((close) => close()));
});

describe('an action of the domain', () => {
  let stub: EffectStub;
  beforeEach(async () => {
    stub = await start();
  });

  it("answers the entity's example, or nothing where it returns none", async () => {
    const answer = await read(stub);
    expect(answer.status).toBe(200);
    expect(await answer.json()).toEqual(EXAMPLE);
    const revoked = await revoke(stub);
    expect(revoked.status).toBe(204);
    expect(await revoked.text()).toBe('');
    expect(stub.examples).toEqual({ Consent: EXAMPLE });
  });

  it('fails with a refusal of its own, or as a server that broke', async () => {
    stub.set('Consent.revoke', { mode: 'fail', code: 'not_found' });
    const refused = await revoke(stub);
    expect(refused.status).toBe(404);
    expect(refused.headers.get('content-type')).toBe(
      'application/problem+json'
    );
    expect(await refused.json()).toMatchObject({
      type: 'https://docs.qauth.dev/reference/problem-types/#not-found',
      status: 404,
      code: 'not_found',
    });
    stub.set('Consent.revoke', { mode: 'fail', code: '5xx' });
    const broken = await revoke(stub);
    expect(broken.status).toBe(500);
    expect(await broken.json()).toMatchObject({ code: 'internal_error' });
    // The other actions are as they were.
    expect((await read(stub)).status).toBe(200);
  });

  it('holds a request until it is released, and the next one too', async () => {
    stub.set('Consent.revoke', { mode: 'hold' });
    const first = revoke(stub);
    expect(await waits(first)).toBe(true);
    await stub.release({ mode: 'fail', code: '5xx' });
    expect((await first).status).toBe(500);

    const second = revoke(stub);
    expect(await waits(second)).toBe(true);
    await stub.release({ mode: 'ok' }, 'Consent.revoke');
    expect((await second).status).toBe(204);
  });

  it('waits for the request it is to release', async () => {
    stub.set('Consent.revoke', { mode: 'hold' });
    const released = stub.release({ mode: 'ok' });
    const answer = await revoke(stub);
    await released;
    expect(answer.status).toBe(204);
  });

  it('refuses to release what is not held', async () => {
    await expect(stub.release({ mode: 'ok' })).rejects.toThrow(
      'no request is held'
    );
  });

  it('answers what is held when the mode changes, and drops it when it is held anew', async () => {
    stub.set('Consent.revoke', { mode: 'hold' });
    const answered = revoke(stub);
    await waits(answered);
    stub.set('Consent.revoke', { mode: 'ok' });
    expect((await answered).status).toBe(204);

    stub.set('Consent.revoke', { mode: 'hold' });
    const dropped = revoke(stub);
    await waits(dropped);
    stub.set('Consent.revoke', { mode: 'hold' });
    await expect(dropped).rejects.toThrow();
    await expect(stub.release({ mode: 'ok' })).rejects.toThrow(
      'no request is held'
    );
  });

  it('refuses an action and a refusal the domain does not have, naming those it has', () => {
    expect(() => stub.set('Consent.forget', { mode: 'hold' })).toThrow(
      'no action with a route is named Consent.forget; there are: Consent.read, Consent.revoke'
    );
    expect(() =>
      stub.set('Consent.revoke', { mode: 'fail', code: 'gone' })
    ).toThrow(
      'Consent.revoke does not refuse with gone; it can fail with: not_found, 5xx'
    );
  });
});

describe('what the domain does not say', () => {
  const answering = (schema: unknown) =>
    domainOf({
      paths: {
        '/notes': {
          get: {
            operationId: 'Note.list',
            responses: { 200: { content: { 'application/json': { schema } } } },
          },
        },
        '/notes/{id}': {
          get: { operationId: 'Note.read', responses: { 204: {} } },
        },
        '/notes/count': {
          get: { operationId: 'Note.count', responses: { 202: {} } },
        },
      },
      components: { schemas: { Note: { examples: [{ id: 'n1' }] }, Tag: {} } },
    });
  const note = { $ref: '#/components/schemas/Note' };
  const list = async (schema: unknown) => {
    const stub = await start({ domains: [answering(schema)] });
    return fetch(new URL('/notes', stub.origin));
  };

  it('answers a list of an entity with a list of its example', async () => {
    const answer = await list({ properties: { data: { items: note } } });
    expect(await answer.json()).toEqual({ data: [{ id: 'n1' }] });
  });

  it('answers 501 where there is no example, and says so', async () => {
    const answer = await list({ items: { $ref: '#/components/schemas/Tag' } });
    expect(answer.status).toBe(501);
    expect(await answer.json()).toMatchObject({
      detail: 'the domain has no example of what Note.list returns',
    });
  });

  it('takes a path written out before one with a parameter', async () => {
    const stub = await start({ domains: [answering(note)] });
    expect(
      (await fetch(new URL('/notes/count?of=all', stub.origin))).status
    ).toBe(202);
    expect((await fetch(new URL('/notes/n1', stub.origin))).status).toBe(204);
  });

  it('refuses two domains with an action of one name', async () => {
    await expect(start({ domains: [domain, domain] })).rejects.toThrow(
      'two domains have Consent.'
    );
  });
});

describe('a request no action answers', () => {
  it('is a 404', async () => {
    const stub = await start();
    const answer = await fetch(new URL('/jwks', stub.origin));
    expect(answer.status).toBe(404);
    expect(await answer.json()).toMatchObject({
      detail: 'no action answers GET /jwks',
    });
  });

  it('goes to the upstream, whole, where there is one', async () => {
    const received: string[] = [];
    const upstream = createServer((request, response) => {
      request.setEncoding('utf8').on('data', (body: string) => {
        received.push(
          `${request.method} ${request.url} ${String(request.headers['x-app'])} ${body}`
        );
        response.writeHead(201, { 'x-upstream': 'yes' }).end('made');
      });
    }).listen(0, '127.0.0.1');
    await once(upstream, 'listening');
    closing.push(async () => upstream.close());
    const stub = await start({
      upstream: `http://127.0.0.1:${(upstream.address() as AddressInfo).port}`,
    });
    // A path that reads as another host stays a path.
    const answer = await fetch(`${stub.origin}//elsewhere.test/token?a=1`, {
      method: 'POST',
      headers: { 'x-app': 'console' },
      body: 'grant',
    });
    expect(received).toEqual(['POST //elsewhere.test/token?a=1 console grant']);
    expect(answer.status).toBe(201);
    expect(answer.headers.get('x-upstream')).toBe('yes');
    expect(await answer.text()).toBe('made');
    expect((await revoke(stub)).status).toBe(204);
  });

  it('is a 502 when the upstream is not there', async () => {
    const stub = await start({ upstream: 'http://127.0.0.1:9' });
    expect((await fetch(new URL('/jwks', stub.origin))).status).toBe(502);
  });
});

describe('the control command, as a binding runs it', () => {
  async function control(stub: EffectStub, ...args: string[]) {
    const child = spawn(
      process.execPath,
      [join(import.meta.dirname, 'control.ts'), ...args],
      {
        env: { ...process.env, EFFECT_STUB_URL: stub.origin },
      }
    );
    let stderr = '';
    child.stderr
      .setEncoding('utf8')
      .on('data', (text: string) => (stderr += text));
    const [code] = (await once(child, 'close')) as [number];
    return { code, stderr };
  }

  it('holds, releases and fails an action', async () => {
    const stub = await start();
    expect(await control(stub, 'hold', 'Consent.revoke')).toEqual({
      code: 0,
      stderr: '',
    });
    const held = revoke(stub);
    expect(await waits(held)).toBe(true);
    expect((await control(stub, 'release', '--fail', 'not_found')).code).toBe(
      0
    );
    expect((await held).status).toBe(404);
    expect((await control(stub, 'fail', 'Consent.revoke')).code).toBe(0);
    expect((await revoke(stub)).status).toBe(500);
    expect((await control(stub, 'ok', 'Consent.revoke')).code).toBe(0);
    expect((await revoke(stub)).status).toBe(204);
  });

  it('exits 1 and says why when it cannot', async () => {
    const stub = await start();
    const unheld = await control(stub, 'release', 'Consent.revoke');
    expect(unheld).toEqual({
      code: 1,
      stderr: 'effect stub: no request of Consent.revoke is held\n',
    });
    for (const args of [
      [],
      ['hold'],
      ['pause', 'Consent.revoke'],
      ['ok', 'a', 'b'],
      ['release', 'a', 'b'],
    ]) {
      const { code, stderr } = await control(stub, ...args);
      expect({ args, code }).toEqual({ args, code: 1 });
      expect(stderr).toContain('usage: control.ts');
    }
  });

  it('takes JSON alone, which a page of another origin cannot post', async () => {
    const stub = await start();
    const answer = await fetch(new URL('/__effect-stub/set', stub.origin), {
      method: 'POST',
      headers: { 'content-type': 'text/plain' },
      body: JSON.stringify({ action: 'Consent.revoke', to: { mode: 'hold' } }),
    });
    expect(answer.status).toBe(415);
    expect((await revoke(stub)).status).toBe(204);
  });
});
