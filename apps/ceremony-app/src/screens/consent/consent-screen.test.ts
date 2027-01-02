import type { DefaultTreeAdapterMap } from 'parse5';
import { parse } from 'parse5';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { createTestApp, INTERACTION_ID, json } from '../../testing/render';

// The pages render the app's own screens: no registry mock here.
vi.mock('../../enhance/scripts', () => ({
  THEME_SCRIPT_URL: '/ui/assets/theme-T3sTHa5h.js',
  SIGN_IN_SCRIPT_URL: '/ui/assets/sign-in-S1gN1nHa.js',
  CONSENT_SCRIPT_URL: '/ui/assets/consent-C0ns3ntA.js',
  CHALLENGE_SCRIPT_URL: '/ui/assets/challenge-Ch4LL3ng.js',
  RESEND_SCRIPT_URL: '/ui/assets/resend-R3s3nDhA.js',
  SIGN_OUT_SCRIPT_URL: '/ui/assets/sign-out-S1gN0uTh.js',
  COPY_SCRIPT_URL: '/ui/assets/copy-C0pYsCr1.js',
  RECOVERY_CODES_SCRIPT_URL: '/ui/assets/recovery-codes-R3c0v3ry.js',
  PASSKEY_SCRIPT_URL: '/ui/assets/passkey-P4ssK3yS.js',
}));

const START_PAGE = `/ui/interaction/${INTERACTION_ID}`;
const ANSWER = `/interaction/v1-rc.0/${INTERACTION_ID}/answer`;
const CONSENT = 'urn:qauth:ia:consent:v1-rc.0';
const urn = (name: string) => `urn:qauth:ia:${name}:v1-rc.0`;

type Node = DefaultTreeAdapterMap['node'];
type Element = DefaultTreeAdapterMap['element'];

const VERIFIED_CLIENT = {
  kind: 'cimd',
  verifiedDomain: {
    host: 'app.example.com',
    registrableDomain: 'example.com',
    sharedHosting: false,
  },
  redirect: { target: 'host', host: 'app.example.com' },
  declaredName: 'Example Notes',
  newClient: false,
};

const PARAMS = {
  scopes: [
    {
      scope: 'openid',
      text: 'Verify your identity',
      sensitive: false,
      dangerous: false,
    },
    { scope: 'notes:read', sensitive: true, dangerous: false },
    {
      scope: 'write:notes',
      text: 'Change and delete your notes',
      sensitive: true,
      dangerous: true,
    },
  ],
  resources: [],
  remember_default: true,
};

/** A consent step read: `client` and `params` replace the defaults' members. */
function read(
  options: {
    client?: Record<string, unknown> | undefined;
    params?: Record<string, unknown>;
    alternatives?: readonly string[];
  } = {}
) {
  const client = 'client' in options ? options.client : VERIFIED_CLIENT;
  return {
    step: CONSENT,
    alternatives: (options.alternatives ?? []).map(urn),
    params: { [CONSENT]: { ...PARAMS, ...options.params } },
    csrf: 'Y3NyZi12YWx1ZS1vZi0zMi1yYW5kb20tYnl0ZXMtLS0',
    ...(client === undefined ? {} : { client }),
    brand: {},
    expiresAt: '2030-01-01T00:00:00Z',
  };
}

async function page(body: unknown): Promise<string> {
  const app = createTestApp(() => json(200, body));
  const response = await app.fetch(START_PAGE);
  expect(response.status).toBe(200);
  return response.text();
}

function isElement(node: Node): node is Element {
  return 'tagName' in node;
}

function children(node: Node): Node[] {
  return 'childNodes' in node ? node.childNodes : [];
}

function* walk(node: Node): Generator<Node> {
  yield node;
  for (const child of children(node)) yield* walk(child);
}

function attribute(element: Element, name: string): string | undefined {
  return element.attrs.find((attr) => attr.name === name)?.value;
}

/** The elements of `html` that hold attribute `name`, in document order. */
function elementsWith(html: string, name: string): Element[] {
  return [...walk(parse(html))].filter(
    (node): node is Element =>
      isElement(node) && attribute(node, name) !== undefined
  );
}

/** The one element of `html` that holds attribute `name`. */
function only(html: string, name: string): Element {
  const found = elementsWith(html, name);
  expect(found, name).toHaveLength(1);
  return found[0] as Element;
}

/** The text of `node`, as a reader meets it, its runs of white space as one space. */
function textOf(node: Node): string {
  return [...walk(node)]
    .filter(
      (child): child is DefaultTreeAdapterMap['textNode'] =>
        child.nodeName === '#text'
    )
    .map((child) => child.value)
    .join('')
    .replace(/\s+/g, ' ')
    .trim();
}

/** The words of `node`, each block of it apart: its text nodes joined by a space. */
function wordsOf(node: Node): string {
  return [...walk(node)]
    .filter(
      (child): child is DefaultTreeAdapterMap['textNode'] =>
        child.nodeName === '#text'
    )
    .map((child) => child.value)
    .join(' ')
    .replace(/\s+/g, ' ')
    .trim();
}

/** The block that names the client, and the texts in it, in the order a reader meets them. */
function clientBlock(html: string): {
  readonly block: Element;
  readonly texts: string[];
} {
  const block = only(html, 'data-client');
  const texts = [...walk(block)]
    .filter(
      (child): child is DefaultTreeAdapterMap['textNode'] =>
        child.nodeName === '#text'
    )
    .map((child) => child.value.trim())
    .filter((text) => text !== '');
  return { block, texts };
}

/** The `<form>` elements of `html`, each as its markup. */
function forms(html: string): string[] {
  return [...html.matchAll(/<form[^>]*>.*?<\/form>/gs)].map(([form]) => form);
}

afterEach(() => {
  vi.unstubAllEnvs();
  vi.unstubAllGlobals();
});

describe('the consent screen', () => {
  it('leads the app block with the verified domain, its registrable part highlighted', async () => {
    const html = await page(read());
    expect(html).toContain('data-step="consent"');
    expect(html).toContain('>Allow access to your account?</h1>');
    expect(html).toContain('<title>Allow access</title>');
    const { block, texts } = clientBlock(html);
    expect(texts[0]).toBe('app.');
    expect(texts[1]).toBe('example.com');
    const lead = only(html, 'data-client-lead');
    expect(attribute(lead, 'data-client-lead')).toBe('verified');
    expect(textOf(lead)).toBe('app.example.com');
    // The registrable domain is the strong part of the line.
    expect(html).toMatch(
      /data-client-lead="verified">.*<strong[^>]*>example\.com<\/strong><\/p>/s
    );
    expect(textOf(block)).toContain(
      'The app publishes its details at this address.'
    );
    expect(textOf(block)).toContain(
      'After your choice you continue to app.example.com'
    );
    // No logo: none comes from a URL a client supplied.
    expect(html.slice(html.indexOf('data-client'))).not.toMatch(/<img/);
  });

  it('shows the whole client id URL under the domain when the read carries it, as text (#917)', async () => {
    const clientIdUrl = 'https://app.example.com:8443/~alice/client.json?v=2';
    const html = await page(
      read({ client: { ...VERIFIED_CLIENT, clientIdUrl } })
    );
    const { block, texts } = clientBlock(html);
    expect(texts.slice(0, 2)).toEqual(['app.', 'example.com']);
    expect(textOf(only(html, 'data-client-id-url'))).toBe(
      `The app publishes its details at ${clientIdUrl}`
    );
    expect(textOf(block)).not.toContain('at this address');
    // After the domain, before where the code goes and the name the app gave itself.
    expect(texts.indexOf(clientIdUrl)).toBeGreaterThan(
      texts.indexOf('example.com')
    );
    expect(texts.indexOf(clientIdUrl)).toBeLessThan(
      texts.indexOf('Example Notes')
    );
    // Never a link: whoever publishes the document chose the address.
    expect(html).not.toContain(`href="${clientIdUrl}`);
    expect(elementsWith(await page(read()), 'data-client-id-url')).toEqual([]);
  });

  it('keeps the shared-hosting warning above the client id URL, however long that is', async () => {
    const clientIdUrl = `https://app.example.com/client.json?${'x'.repeat(1900)}`;
    const verifiedDomain = {
      ...VERIFIED_CLIENT.verifiedDomain,
      sharedHosting: true,
    };
    const html = await page(
      read({ client: { ...VERIFIED_CLIENT, verifiedDomain, clientIdUrl } })
    );
    expect(html).toContain(clientIdUrl);
    expect(html.indexOf('data-shared-hosting')).toBeGreaterThan(
      html.indexOf('data-client-lead')
    );
    expect(html.indexOf('data-shared-hosting')).toBeLessThan(
      html.indexOf('data-client-id-url')
    );
  });

  it('renders a client id URL that breaks the contract as plain text', async () => {
    const html = await page(
      read({
        client: {
          ...VERIFIED_CLIENT,
          clientIdUrl: 'https://app.example.com/<img src=x>\u202Enosj.tneilc',
        },
      })
    );
    expect(textOf(only(html, 'data-client-id-url'))).toBe(
      'The app publishes its details at https://app.example.com/<img src=x>\\u{202E}nosj.tneilc'
    );
    expect(html).not.toMatch(/<img/);
    expect(html).not.toContain('\u202E');
  });

  it('shows no client id URL for a client of another class', async () => {
    const html = await page(
      read({
        client: {
          ...VERIFIED_CLIENT,
          kind: 'admin_registered',
          clientIdUrl: 'https://app.example.com/client.json',
        },
      })
    );
    expect(elementsWith(html, 'data-client-id-url')).toEqual([]);
    expect(html).not.toContain('client.json');
  });

  it('shows the declared name below the domain, marked as declared by the app', async () => {
    const html = await page(read());
    const { texts } = clientBlock(html);
    const domain = texts.indexOf('example.com');
    const name = texts.indexOf('Example Notes');
    expect(domain).toBe(1);
    expect(name).toBeGreaterThan(domain);
    expect(textOf(only(html, 'data-declared-name'))).toBe(
      'Name given by the app: Example Notes'
    );
    expect(html).toMatch(/<bdi[^>]*>Example Notes<\/bdi>/);
    // Never in the heading, nor in the tab's title.
    expect(html).not.toMatch(/<h1[^>]*>[^<]*Example Notes/);
    expect(html).not.toMatch(/<title>[^<]*Example Notes/);
  });

  it('names an admin-registered client as verified by the operator', async () => {
    const html = await page(
      read({
        client: {
          ...VERIFIED_CLIENT,
          kind: 'admin_registered',
          declaredName: undefined,
        },
      })
    );
    expect(textOf(clientBlock(html).block)).toContain(
      'The operator of this service verified this address.'
    );
    expect(elementsWith(html, 'data-declared-name')).toEqual([]);
  });

  it('says an unverified app is one, first, and shows the host that receives the code', async () => {
    const html = await page(
      read({
        client: {
          kind: 'unverified',
          redirect: { target: 'host', host: 'notes-helper.example.net' },
          declaredName: 'Notes Helper',
          newClient: false,
        },
      })
    );
    const { block, texts } = clientBlock(html);
    expect(texts[0]).toBe('Unverified app');
    expect(attribute(only(html, 'data-client-lead'), 'data-client-lead')).toBe(
      'unverified'
    );
    expect(textOf(block)).toContain(
      'This service could not verify who runs this app. Continue only if you trust where it sends you.'
    );
    expect(textOf(only(html, 'data-redirect'))).toBe(
      'After your choice you continue to notes-helper.example.net'
    );
    expect(texts.indexOf('Notes Helper')).toBeGreaterThan(
      texts.indexOf('notes-helper.example.net')
    );
  });

  it('shows a loopback redirect as "this device", with a warning', async () => {
    const html = await page(
      read({
        client: {
          kind: 'unverified',
          redirect: { target: 'this_device' },
          newClient: false,
        },
      })
    );
    const text = textOf(clientBlock(html).block);
    expect(textOf(only(html, 'data-redirect'))).toBe(
      'After your choice you continue to this device'
    );
    expect(text).toContain(
      'An app on this device gets your answer. Continue only if you started this yourself, on this device.'
    );
    expect(text).not.toContain('127.0.0.1');
  });

  it('names a native app by its scheme', async () => {
    const html = await page(
      read({
        client: {
          ...VERIFIED_CLIENT,
          redirect: { target: 'app', scheme: 'com.example.notes' },
        },
      })
    );
    expect(textOf(only(html, 'data-redirect'))).toBe(
      'After your choice you continue to the app com.example.notes'
    );
  });

  it('shows the "New app" badge while the read says it applies, never saying that an app known by its URL registered itself', async () => {
    const fresh = await page(
      read({ client: { ...VERIFIED_CLIENT, newClient: true } })
    );
    expect(wordsOf(only(fresh, 'data-new-client'))).toBe(
      'New app This service first saw it a short while ago. Check the address above before you allow it.'
    );
    expect(fresh).not.toContain('registered itself');
    const old = await page(read());
    expect(elementsWith(old, 'data-new-client')).toEqual([]);
  });

  it('flags a host on a shared-hosting suffix', async () => {
    const html = await page(
      read({
        client: {
          ...VERIFIED_CLIENT,
          verifiedDomain: {
            host: 'notes.example.pages.dev',
            registrableDomain: 'example.pages.dev',
            sharedHosting: true,
          },
        },
      })
    );
    expect(textOf(only(html, 'data-shared-hosting'))).toBe(
      'This address is on a shared hosting service, where anyone can publish an app. Check that the whole address is the one you expect.'
    );
    expect(elementsWith(await page(read()), 'data-shared-hosting')).toEqual([]);
  });

  it('shows a homograph host in its xn-- form', async () => {
    // As the read carries it: the ASCII form of a look-alike of apple.com whose first letter is Cyrillic.
    const ascii = await page(
      read({
        client: {
          ...VERIFIED_CLIENT,
          verifiedDomain: {
            host: 'login.xn--pple-43d.com',
            registrableDomain: 'xn--pple-43d.com',
            sharedHosting: false,
          },
        },
      })
    );
    expect(textOf(only(ascii, 'data-client-lead'))).toBe(
      'login.xn--pple-43d.com'
    );
    // A read that broke the contract and sent the Unicode form is shown in ASCII all the same.
    const unicode = await page(
      read({
        client: {
          ...VERIFIED_CLIENT,
          verifiedDomain: {
            host: 'login.\u0430pple.com',
            registrableDomain: '\u0430pple.com',
            sharedHosting: false,
          },
          redirect: { target: 'host', host: '\u0430pple.com' },
        },
      })
    );
    expect(textOf(only(unicode, 'data-client-lead'))).toBe(
      'login.xn--pple-43d.com'
    );
    expect(textOf(only(unicode, 'data-redirect'))).toContain(
      'xn--pple-43d.com'
    );
    expect(unicode).not.toContain('\u0430pple');
  });

  it('highlights the registrable domain only at a label boundary', async () => {
    const html = await page(
      read({
        client: {
          ...VERIFIED_CLIENT,
          verifiedDomain: {
            host: 'evilexample.com',
            registrableDomain: 'example.com',
            sharedHosting: false,
          },
        },
      })
    );
    const lead = only(html, 'data-client-lead');
    expect(textOf(lead)).toBe('evilexample.com');
    expect(
      [...walk(lead)].filter(isElement).map((element) => element.tagName)
    ).toEqual(['p']);
  });

  it('renders a name with markup or bidirectional characters as plain text', async () => {
    const name = '<img src=x onerror=alert(1)>Notes\u202Eexe.txt\u2066';
    const html = await page(
      read({ client: { ...VERIFIED_CLIENT, declaredName: name } })
    );
    const declared = only(html, 'data-declared-name');
    // The markup is text: no element came of it.
    expect(
      [...walk(declared)].filter(isElement).map((element) => element.tagName)
    ).toEqual(['p', 'bdi']);
    expect(html).not.toMatch(/<img/);
    // The override and the isolate are written out, so they reorder nothing.
    expect(textOf(declared)).toBe(
      'Name given by the app: <img src=x onerror=alert(1)>Notes\\u{202E}exe.txt\\u{2066}'
    );
    expect(html).not.toContain('\u202E');
    expect(html).not.toContain('\u2066');
  });

  it('names a federation client by its entity id and trust marks', async () => {
    const html = await page(
      read({
        client: {
          kind: 'federation',
          federation: {
            entityId: 'https://rp.example.org',
            trustMarks: [
              {
                id: 'https://trust.example.org/marks/certified',
                issuer: 'https://trust.example.org',
              },
            ],
          },
          redirect: { target: 'host', host: 'rp.example.org' },
          newClient: false,
        },
      })
    );
    const { block, texts } = clientBlock(html);
    expect(texts[0]).toBe('https://rp.example.org');
    expect(textOf(block)).toContain(
      'Verified through a federation this service trusts.'
    );
    expect(textOf(block)).toContain(
      'Trust mark https://trust.example.org/marks/certified from https://trust.example.org'
    );
  });

  it('shows a read with no client as an unverified app', async () => {
    const html = await page(read({ client: undefined }));
    expect(clientBlock(html).texts[0]).toBe('Unverified app');
  });

  it('lists the scopes with their descriptions, and marks a dangerous one', async () => {
    const html = await page(read());
    const scopes = elementsWith(html, 'data-scope');
    expect(scopes.map((scope) => attribute(scope, 'data-scope'))).toEqual([
      'openid',
      'notes:read',
      'write:notes',
    ]);
    expect(wordsOf(scopes[0] as Element)).toBe('Verify your identity openid');
    // A scope with no text shows its value, and the realm's flag.
    expect(wordsOf(scopes[1] as Element)).toBe('notes:read Sensitive');
    // The dangerous scope is marked in words, not by colour alone.
    expect(wordsOf(scopes[2] as Element)).toBe(
      'Change and delete your notes High risk write:notes'
    );
    expect(
      elementsWith(html, 'data-dangerous').map((scope) =>
        attribute(scope, 'data-scope')
      )
    ).toEqual(['write:notes']);
    expect(html).toContain(
      'High-risk access lets the app make changes or act for you. Allow it only if you expect it.'
    );
    const safe = await page(read({ params: { scopes: [PARAMS.scopes[0]] } }));
    expect(safe).not.toContain('High risk');
  });

  it('says so when no scope was asked for', async () => {
    const html = await page(read({ params: { scopes: [] } }));
    expect(html).toContain('The app asks for no particular access.');
    expect(elementsWith(html, 'data-scope')).toEqual([]);
  });

  it('shows the token audience: the resources named by the app, the operator’s, or the app', async () => {
    const resources = await page(
      read({ params: { resources: ['https://notes.example.com/'] } })
    );
    expect(elementsWith(resources, 'data-resource').map(textOf)).toEqual([
      'https://notes.example.com/ (named by the app)',
    ]);
    const audience = await page(
      read({
        params: {
          audience: ['https://api.example.com', 'urn:example:billing'],
        },
      })
    );
    expect(elementsWith(audience, 'data-audience').map(textOf)).toEqual([
      'https://api.example.com',
      'urn:example:billing',
    ]);
    const self = await page(read());
    expect(self).toContain('Only this app can use the access.');
  });

  it('says an AI agent is one, in QAuth’s words, and how long it may keep working', async () => {
    const lifespan = await page(
      read({ params: { agent: { max_lifespan: 93_600 } } })
    );
    expect(wordsOf(only(lifespan, 'data-agent'))).toBe(
      'This app is an AI agent. It may keep working until you revoke it, or until 1 day and 2 hours after you signed in, whichever comes first.'
    );
    const open = await page(read({ params: { agent: {} } }));
    expect(wordsOf(only(open, 'data-agent'))).toBe(
      'This app is an AI agent. It may keep working until you revoke it.'
    );
    expect(elementsWith(await page(read()), 'data-agent')).toEqual([]);
  });

  describe('of an agent whose approval starts a tree (#1714)', () => {
    /** A ceiling of which an operator and a request say the least. */
    const LEAST = { agents: [], max_depth: 4, continues: false, rights: [] };
    const TREE = {
      ...LEAST,
      agents: [
        { client_id: 'reviewer', name: 'Release reviewer' },
        { client_id: 'tester' },
      ],
      ends_at: '2027-01-31T09:30:12.345Z',
      binding_code: 'K7PX29QD',
      purpose: 'Open the release PR',
      task: 'pr-open',
      session_ref: 'session 7',
      rights: [
        {
          adapters: ['github'],
          locations: ['https://git.example.com/a', 'https://git.example.com/b'],
          actions: ['contents:read', 'pull_requests:write'],
        },
        {
          adapters: ['ci', 'deploys'],
          locations: ['https://ci.example.com'],
          actions: ['runs:read'],
        },
      ],
    };
    const withTree = (tree: object, params: object = {}) =>
      page(
        read({
          params: { agent: { max_lifespan: 2_592_000, tree }, ...params },
        })
      );
    const wordsIn = (html: string, name: string) =>
      elementsWith(html, name).map(wordsOf);

    it('draws every agent, right, action and place, each on a line of its own and by the system that gives it', async () => {
      const html = await withTree(TREE);

      expect(html).toContain('It may start these agents');
      expect(wordsIn(html, 'data-spawns')).toEqual([
        'reviewer , registered as Release reviewer',
        'tester',
      ]);
      expect(wordsIn(html, 'data-right')).toEqual([
        'Access through github It may do all of this: contents:read pull_requests:write In all of these places: https://git.example.com/a https://git.example.com/b',
        'Access through ci and deploys It may do all of this: runs:read In all of these places: https://ci.example.com',
      ]);
      expect(wordsIn(html, 'data-action')).toEqual([
        'contents:read',
        'pull_requests:write',
        'runs:read',
      ]);
      expect(wordsIn(html, 'data-location')).toEqual([
        'https://git.example.com/a',
        'https://git.example.com/b',
        'https://ci.example.com',
      ]);
    });

    describe('that roots in an agent of the person (#1696)', () => {
      const PRINCIPAL = {
        id: '019b2d4e-6f7a-7b8c-9d0e-1f2a3b4c5d6e',
        handle: 'release-bot',
        name: 'Release bot',
        avatar: {
          url: '/interaction/v1-rc.0/agent/019b2d4e-6f7a-7b8c-9d0e-1f2a3b4c5d6e/avatar/abc',
          width: 256,
          height: 128,
        },
      };
      const pictures = (html: string) =>
        [...walk(only(html, 'data-named-agent'))].filter(
          (node): node is Element => isElement(node) && node.tagName === 'img'
        );

      it('names it first in the note, as the person’s own, with its handle and its picture', async () => {
        const html = await withTree({ ...TREE, principal: PRINCIPAL });

        expect(wordsIn(html, 'data-named-agent')).toEqual([
          'Release bot , owned by you release-bot',
        ]);
        expect(wordsOf(only(html, 'data-agent'))).toMatch(
          /^This app is an AI agent\. Release bot , owned by you release-bot With/
        );
        const [picture] = pictures(html);
        expect(picture && attribute(picture, 'src')).toBe(PRINCIPAL.avatar.url);
        // The name beside it says the same.
        expect(picture && attribute(picture, 'alt')).toBe('');
      });

      it('names it without a picture where it has none, or one of another origin', async () => {
        const { avatar, ...named } = PRINCIPAL;
        for (const url of [
          undefined,
          'https://pictures.example.com/a.png',
          '//pictures.example.com/a.png',
          'data:image/png;base64,AAAA',
        ]) {
          const html = await withTree({
            ...LEAST,
            principal: {
              ...named,
              ...(url === undefined ? {} : { avatar: { ...avatar, url } }),
            },
          });
          expect(wordsIn(html, 'data-named-agent')).toEqual([
            'Release bot , owned by you release-bot',
          ]);
          expect(pictures(html), url).toEqual([]);
        }
      });

      it('draws a name with markup or bidi characters as plain text', async () => {
        const html = await withTree({
          ...LEAST,
          principal: {
            ...PRINCIPAL,
            avatar: undefined,
            name: '<b>Release</b>\u202E\u2066 bot',
          },
        });
        expect(wordsIn(html, 'data-named-agent')).toEqual([
          '<b>Release</b>\\u{202E}\\u{2066} bot , owned by you release-bot',
        ]);
        expect(html).not.toContain('<b>');
        expect(html).not.toMatch(/[\u202E\u2066]/);
      });

      it('says nothing of one where the request names none', async () => {
        for (const html of [
          await withTree(TREE),
          await page(read({ params: { agent: {} } })),
        ]) {
          expect(elementsWith(html, 'data-named-agent')).toEqual([]);
          expect(html).not.toContain('owned by you');
        }
      });
    });

    it('says in QAuth’s words how long it may work, for both answers, and how far it may pass the access on', async () => {
      expect(wordsIn(await withTree(TREE), 'data-agent')).toEqual([
        [
          'This app is an AI agent.',
          'With “Remember this decision” ticked, it may keep working until you revoke it, or until January 31, 2027 at 9:30 AM UTC, whichever comes first.',
          'Otherwise it may work only until its first access runs out, and then has to ask you again.',
          'It may pass this access on to other agents, and they to more, up to 4 levels deep, but none of them ever gets more than this page lists.',
        ].join(' '),
      ]);

      const [noEnd] = wordsIn(
        await withTree({ ...LEAST, max_depth: 1 }),
        'data-agent'
      );
      expect(noEnd).toContain(
        'With “Remember this decision” ticked, it may keep working until you revoke it. Otherwise'
      );
      // It may start none: the page does not say that it passes the access on.
      expect(noEnd).toContain(
        'Another agent that works for it, up to 1 level deep, never gets more than this page lists.'
      );
      expect(noEnd).not.toContain('It may pass this access on');
    });

    it('names an agent it may start once, and not as a place where the access works', async () => {
      const resource = 'https://notes.example.com/';
      const placesIn = (html: string) => [
        ...wordsIn(html, 'data-resource'),
        ...wordsIn(html, 'data-audience'),
      ];

      const html = await withTree(TREE, {
        resources: [resource],
        audience: ['lead', 'reviewer', 'tester'],
      });
      expect(placesIn(html)).toEqual([
        `${resource} (named by the app)`,
        'lead',
      ]);
      expect(html.match(/reviewer<\/code>/g)).toHaveLength(1);

      const alone = await withTree(TREE, { audience: ['reviewer', 'tester'] });
      expect(placesIn(alone)).toEqual([]);
      expect(alone).toContain(
        'Only this app and the agents it may start can use the access.'
      );
      expect(alone).not.toContain('Only this app can use the access.');
    });

    it('shows the binding code large, with what to compare it with, before anything the agent may do', async () => {
      const html = await withTree(TREE);
      const code = only(html, 'data-binding-code');
      expect(textOf(code)).toBe('K7PX29QD');
      expect(attribute(code, 'class')).toContain('text-3xl');
      expect(attribute(code, 'aria-describedby')).toBe(
        'consent-binding-code-compare'
      );
      expect(html).toContain(
        'The session you started shows a code too. Allow only if it is the same as this one.'
      );
      expect(html.indexOf('data-binding-code')).toBeLessThan(
        html.indexOf('data-scope')
      );
      expect(html).not.toContain('High risk</p>');
    });

    it('says that it continues a session the person allowed before, with the same ceiling and end', async () => {
      const html = await withTree({ ...TREE, continues: true });
      expect(wordsIn(html, 'data-continues')).toEqual([
        'This continues a session you already allowed. It may do what you allowed then and nothing more, and it still ends when it would have.',
      ]);
      const first = await withTree(TREE);
      expect(elementsWith(first, 'data-continues')).toEqual([]);
      for (const part of ['data-agent', 'data-spawns', 'data-right'])
        expect(wordsIn(html, part), part).toEqual(wordsIn(first, part));
    });

    it('draws only what there is', async () => {
      const html = await withTree(LEAST);
      for (const part of [
        'data-continues',
        'data-binding-code',
        'data-spawns',
        'data-right',
        'data-agent-says',
      ])
        expect(elementsWith(html, part), part).toEqual([]);
      for (const heading of [
        'Compare this code',
        'It may start these agents',
        'What the agent asks to do, and where',
      ])
        expect(html).not.toContain(heading);
      const session = await withTree({ ...LEAST, session_ref: 's' });
      expect(wordsIn(session, 'data-session-ref')).toEqual(['Session: s']);
      expect(elementsWith(session, 'data-purpose')).toEqual([]);
    });

    it('keeps the purpose and the session to one box, which says that the app wrote them', async () => {
      const html = await withTree(TREE);
      const says = only(html, 'data-agent-says');
      expect(wordsOf(says)).toBe(
        'The app wrote this itself. This service does not check it: Open the release PR Task: pr-open Session: session 7'
      );
      expect(attribute(says, 'role')).toBe('note');
      // Everything the agent may do comes before its words for it.
      for (const part of ['data-scope', 'data-spawns', 'data-right'])
        expect(html.lastIndexOf(part), part).toBeLessThan(
          html.indexOf('data-agent-says')
        );
      const inTheBox = new Set(walk(says));
      for (const words of [TREE.purpose, TREE.session_ref]) {
        const holding = [...walk(parse(html))].filter(
          (node) => node.nodeName === '#text' && textOf(node).includes(words)
        );
        expect(holding, words).toHaveLength(1);
        expect(
          [...inTheBox].filter(
            (node) => node.nodeName === '#text' && textOf(node).includes(words)
          ),
          words
        ).toHaveLength(1);
      }
    });

    it('shows markup and a bidi control character of every string as text (RFC 9396 §12)', async () => {
      const hostile = '<img/src=x/onerror=alert(1)>\u202Eexe';
      const plain = '<img/src=x/onerror=alert(1)>\\u{202E}exe';
      const html = await withTree({
        ...LEAST,
        agents: [{ client_id: hostile, name: `${hostile}!` }],
        binding_code: hostile,
        purpose: hostile,
        task: hostile,
        session_ref: hostile,
        rights: [
          { adapters: [hostile], locations: [hostile], actions: [hostile] },
        ],
      });
      for (const [part, words] of [
        ['data-spawns', `${plain} , registered as ${plain}!`],
        ['data-binding-code', plain],
        ['data-purpose', plain],
        ['data-task', `Task: ${plain}`],
        ['data-session-ref', `Session: ${plain}`],
        ['data-adapters', `Access through ${plain}`],
        ['data-action', plain],
        ['data-location', plain],
      ] as const)
        expect(wordsIn(html, part), part).toEqual([words]);
      expect(html).not.toMatch(/<img/);
      expect(html).not.toContain('\u202E');
    });
  });

  it('posts Allow and Deny from one form, with the step’s CSRF value and the remember box', async () => {
    const html = await page(read());
    const answering = forms(html).filter((form) =>
      form.includes(`value="${CONSENT}"`)
    );
    expect(answering).toHaveLength(1);
    const form = answering[0] as string;
    expect(form).toContain(`action="${ANSWER}"`);
    expect(form).toContain('method="post"');
    expect(form).toMatch(/enctype="application\/x-www-form-urlencoded"/i);
    expect(form).toContain(
      'name="csrf" value="Y3NyZi12YWx1ZS1vZi0zMi1yYW5kb20tYnl0ZXMtLS0"'
    );
    // Sent as a plain form, never by the script.
    expect(form).not.toContain('data-answer');
    const button = (value: string) =>
      new RegExp(
        `<button type="submit" value="${value}"[^>]*name="decision">`
      ).exec(form)?.[0];
    expect(form).toMatch(
      /<button type="submit" value="deny"[^>]*name="decision">Deny<\/button>/
    );
    expect(form).toMatch(
      /<button type="submit" value="allow"[^>]*name="decision">Allow<\/button>/
    );
    // The same size: neither is the smaller choice.
    expect(button('deny')).toContain('min-h-9 px-4 py-1.5 text-sm');
    expect(button('allow')).toContain('min-h-9 px-4 py-1.5 text-sm');
    // Deny comes first and has the same size as Allow: no smaller, hidden or disabled choice.
    expect(form.indexOf('value="deny"')).toBeLessThan(
      form.indexOf('value="allow"')
    );
    expect(form).not.toMatch(/<button[^>]*(disabled|hidden|size)=/);
    const box = /<input[^>]*name="remember"[^>]*>/.exec(form)?.[0] ?? '';
    expect(box).toContain('type="checkbox"');
    expect(box).toContain('value="true"');
    expect(box).toContain('checked=""');
    expect(form).toMatch(
      /<label[^>]*for="consent-remember"[^>]*>.*Remember this decision/s
    );
  });

  it('leaves "Remember this decision" unchecked when the read says so', async () => {
    const html = await page(read({ params: { remember_default: false } }));
    const box = /<input[^>]*name="remember"[^>]*>/.exec(html)?.[0] ?? '';
    expect(box).not.toContain('checked');
  });

  it('offers the account switches the read offers, and names the account once the script reads it', async () => {
    const html = await page(
      read({ alternatives: ['identifier', 'add_account'] })
    );
    expect(html).toMatch(
      /<p[^>]*data-personal-line=""[^>]*hidden=""[^>]*>Signed in as <strong/
    );
    const notYou = forms(html).filter((form) =>
      form.includes(`value="${urn('identifier')}"`)
    );
    expect(notYou).toHaveLength(1);
    expect(notYou[0]).toContain('>Not you? Sign out</button>');
    const another = forms(html).filter((form) =>
      form.includes(`value="${urn('add_account')}"`)
    );
    expect(another[0]).toContain('>Use another account</button>');
    // The script that fills in the account, from the realm origin.
    expect(html).toContain(
      '<script src="/ui/assets/sign-in-S1gN1nHa.js" defer=""></script>'
    );
    // And the one that holds Allow back while the page is not in front of the person.
    expect(html).toContain(
      '<script src="/ui/assets/consent-C0ns3ntA.js" defer=""></script>'
    );

    const none = await page(read());
    expect(none).not.toContain('Not you?');
    expect(none).not.toContain('Use another account');
  });

  it('draws a device grant’s consent, which names no redirect, without a redirect line', async () => {
    const client: Record<string, unknown> = { ...VERIFIED_CLIENT };
    delete client['redirect'];
    const html = await page(read({ client }));
    expect(clientBlock(html).texts[1]).toBe('example.com');
    expect(elementsWith(html, 'data-redirect')).toEqual([]);
    expect(forms(html).some((form) => form.includes('value="allow"'))).toBe(
      true
    );
  });

  it('shows the error page for a read that holds no params of its step', async () => {
    const html = await page({ ...read(), params: {} });
    expect(html).toContain('This sign-in step cannot be shown');
    expect(html).toContain('Step: consent');
    expect(html).not.toContain('value="allow"');
  });
});
