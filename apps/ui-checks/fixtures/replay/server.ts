/**
 * Serves the fixture page of the replay (#566) as a console serves its own: the page and its action
 * come from this server, which calls the API itself, so no request of the API is ever the browser's.
 */
import { once } from 'node:events';
import { readFileSync } from 'node:fs';
import { createServer, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';

const HOST = '127.0.0.1';
const PAGE = join(import.meta.dirname, 'page.html');
/** The one consent the page shows; the effect stub answers the entity's example whatever the id. */
const CONSENT = '/account/consents/0199fa10-5c6d-7e8f-9a0b-1c2d3e4f5a6b';

interface Copy {
  readonly breaks: string;
  readonly from: string;
  readonly to: string;
}

/** The broken copies of the page (each is the page with one edit) that a replay must fail. */
export const COPIES = {
  unlabelled: {
    breaks: 'the dialog is labelled by nothing',
    from: ' aria-labelledby="title"',
    to: '',
  },
  'focus-lost': {
    breaks: 'Cancel does not give the focus back to Remove access',
    from: "cancel.addEventListener('click', () => ask.close());",
    to: "cancel.addEventListener('click', () => { ask.close(); document.activeElement.blur(); });",
  },
  'wrong-name': {
    breaks: 'the button that confirms is named Delete, not Remove',
    from: 'id="confirm">Remove</button>',
    to: 'id="confirm">Delete</button>',
  },
} as const satisfies Record<string, Copy>;

export type CopyName = keyof typeof COPIES;
export const isCopy = (name: string): name is CopyName =>
  Object.hasOwn(COPIES, name);

/** The copies the state gallery (#567) must find something in, each in the states it says and no other. */
export const GALLERY_COPIES = {
  'other-danger': {
    breaks: 'the danger colour has another value, in every state but revoked',
    from: '--danger: light-dark(#b42318, #ffb4ab);',
    to: '--danger: light-dark(#7a2e8e, #e5b8f4);',
  },
  'low-contrast': {
    breaks: 'the words of the state revoked are at less than 2:1 on the page',
    from: '<p role="status" id="done"',
    to: '<p role="status" id="done" style="color: light-dark(#ccc, #444)"',
  },
  'no-done': {
    breaks: 'the state revoked has no markup',
    from: '<p role="status" id="done" tabindex="-1" hidden>Access removed</p>',
    to: '',
  },
} as const satisfies Record<string, Copy>;

export type GalleryCopyName = keyof typeof GALLERY_COPIES;
export const isGalleryCopy = (name: string): name is GalleryCopyName =>
  Object.hasOwn(GALLERY_COPIES, name);

export interface FixtureOptions {
  /** The API's origin: the effect stub. */
  readonly api: string;
  /** 0 takes a free one. */
  readonly port: number;
  /** A broken copy in the page's place. */
  readonly copy?: CopyName | GalleryCopyName | undefined;
}

export interface Fixture {
  readonly origin: string;
  close(): Promise<void>;
}

function pageOf(copy: FixtureOptions['copy']): string {
  const page = readFileSync(PAGE, 'utf8');
  if (copy === undefined) return page;
  const { from, to } = { ...COPIES, ...GALLERY_COPIES }[copy];
  // An edit that no longer finds its text would serve the good page under a broken name.
  if (page.split(from).length !== 2)
    throw new Error(`${copy}: page.html does not hold "${from}" once`);
  return page.replace(from, () => to);
}

const escaped = (text: string) =>
  text.replace(/[&<>"']/g, (character) => `&#${character.charCodeAt(0)};`);

export async function startFixture({
  api,
  port,
  copy,
}: FixtureOptions): Promise<Fixture> {
  const page = pageOf(copy);

  async function answer(
    route: string,
    response: ServerResponse
  ): Promise<void> {
    if (route === 'GET /') {
      const read = await fetch(new URL(CONSENT, api));
      if (!read.ok) return void response.writeHead(502).end();
      const { appName } = (await read.json()) as { appName: string };
      response
        .writeHead(200, {
          'content-type': 'text/html; charset=utf-8',
          'cache-control': 'no-store',
        })
        .end(page.replaceAll('{{app}}', () => escaped(appName)));
    } else if (route === 'POST /revoke') {
      const revoked = await fetch(new URL(CONSENT, api), { method: 'DELETE' });
      response.writeHead(revoked.ok ? 204 : 502).end();
    } else {
      response.writeHead(404).end();
    }
  }

  const server = createServer((request, response) => {
    request.resume();
    answer(`${request.method} ${request.url}`, response).catch(() =>
      response.writeHead(502).end()
    );
  });
  // Longer than a walk takes: a replay's engine is far away, and a request it sends on an idle
  // connection before it hears that Node closed it is lost.
  server.keepAliveTimeout = 10 * 60_000;
  server.listen(port, HOST);
  await once(server, 'listening');
  return {
    origin: `http://${HOST}:${(server.address() as AddressInfo).port}`,
    close: async () => {
      server.close();
      server.closeAllConnections();
      await once(server, 'close');
    },
  };
}
