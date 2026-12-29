import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import { splitCommand } from './components/realms';
import { csrfValue } from './server/csrf';
import {
  EMPTY_REALM_ID,
  OPERATOR_REALM_ID,
  SECOND_ADMIN_SUBJECT,
  TENANT_REALM_ID,
} from './testing/fake-operator-realm';
import {
  ACME_SANDBOX_REALM_ID,
  GLOBEX_SANDBOX_REALM_ID,
} from './testing/fake-realm-files';
import { DISABLED_REALM_ID } from './testing/fake-realms';
import { readPage } from './testing/page-code';
import { CONSOLE_ORIGIN, NONCE } from './testing/render';
import { createSignedInApp, TEST_SESSION_SECRET } from './testing/signed-in';

/**
 * THE REALM SCREENS (#1505, ADR-019 Decisions 1 and 11, ADR-020 §3), signed
 * in to the fake operator realm: the realm list, the page that creates a
 * realm and a realm's page, and the admin operations they run through the
 * console's step-up function. An endpoint host and the enabled switch are
 * writes, which run at once; a realm, a sandbox and a deletion run only once
 * their approval is approved.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const en = translatorFor('en');

const SESSION_COOKIE = '__Host-qauth-session';

/** `text` as the server renderer writes it into a page. */
const escaped = (text: string) =>
  text
    .replaceAll('&', '&amp;')
    .replaceAll("'", '&#x27;')
    .replaceAll('"', '&quot;');

/** The realms a list page shows, by id, in its order. */
const listedOn = (html: string) =>
  [...html.matchAll(/data-realm="([^"]+)"/g)].map(([, id]) => id);

/** The realm's version, as its page holds it. */
const versionOf = (html: string, id: string) => {
  const version = new RegExp(`realm-${id}-(\\d+)`).exec(html)?.[1];
  expect(version, 'the page holds the realm’s version').toBeDefined();
  return `"realm-${id}-${String(version)}"`;
};

async function signedIn(
  options: Parameters<typeof createSignedInApp>[0] = {},
  subject?: string
) {
  const setup = await createSignedInApp(options);
  if (subject !== undefined) setup.realm.signInAs(subject);
  await setup.browser.signIn();
  const csrf = csrfValue(
    TEST_SESSION_SECRET,
    setup.browser.cookies.get(SESSION_COOKIE) ?? ''
  );
  const post = async (body: Record<string, unknown>) => {
    const response = await setup.browser.fetch('/actions/step-up', {
      method: 'POST',
      headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
      body: JSON.stringify({ csrf, returnTo: '/realms', ...body }),
    });
    return (await response.json()) as Record<string, unknown>;
  };
  /** Start `operation`, which the admin API answers at once, with no approval filed. */
  const atOnce = async (
    operation: string,
    request: Record<string, unknown>
  ) => {
    const asked = setup.realm.approvals().length;
    const answer = await post({ action: 'start', operation, request });
    expect(setup.realm.approvals(), operation).toHaveLength(asked);
    return answer;
  };
  /** Start `operation`, approve its approval as the approval page would, and run it. */
  const runApproved = async (
    operation: string,
    request: Record<string, unknown>
  ) => {
    const started = await post({ action: 'start', operation, request });
    expect(started['kind'], JSON.stringify(started)).toBe('approval');
    const approvalId = (started['approval'] as { approvalId: string })
      .approvalId;
    setup.realm.decide(approvalId, 'approved');
    return post({ action: 'continue', approvalId });
  };
  const page = async (path: string) => (await setup.browser.fetch(path)).text();
  /** The calls to `realms.list` the console made, as `<path><query>`. */
  const listCalls = () =>
    setup.realm.requests
      .filter(
        ({ method, url }) =>
          method === 'GET' && /\/realms$/.test(new URL(url).pathname)
      )
      .map(({ url }) => new URL(url).search);
  return { ...setup, post, atOnce, runApproved, page, listCalls };
}

const operatorPath = { realmId: OPERATOR_REALM_ID };

describe('the realm list', () => {
  it('lists the deployment’s realms, each linked to its page, with its kind, state and hosts', async () => {
    const { page } = await signedIn();
    const html = await page('/realms');
    expect(html).toContain('<title>Realms · Admin console</title>');
    expect(html).toContain('href="/realms" aria-current="page"');
    // Newest first, as the admin API answers.
    expect(listedOn(html)).toEqual([
      OPERATOR_REALM_ID,
      DISABLED_REALM_ID,
      GLOBEX_SANDBOX_REALM_ID,
      ACME_SANDBOX_REALM_ID,
      EMPTY_REALM_ID,
      TENANT_REALM_ID,
    ]);
    for (const id of listedOn(html))
      expect(html, id).toContain(`href="/realms/${String(id)}"`);
    expect(html).toContain('auth.acme.internal');
    expect(html).toContain(en.t('admin.realms.kind.operator'));
    expect(html).toContain(
      en.t('admin.realms.kind.sandbox-of', { realm: 'Acme' })
    );
    expect(html).toContain('href="/realms/new"');
    // Other realms exist: nothing to split.
    expect(html).not.toContain('data-split-first');
  });

  it('is searched by name, id, issuer and host, in any case, and narrowed by state', async () => {
    const { page, atOnce } = await signedIn();
    const matches = async (query: string) =>
      listedOn(await page(`/realms?${query}`));
    expect(await matches('q=GLOBEX')).toEqual([
      GLOBEX_SANDBOX_REALM_ID,
      EMPTY_REALM_ID,
    ]);
    expect(await matches('q=auth.acme')).toEqual([TENANT_REALM_ID]);
    expect(await matches(`q=${ACME_SANDBOX_REALM_ID.slice(0, 13)}`)).toEqual([
      ACME_SANDBOX_REALM_ID,
    ]);
    expect(await matches('q=acme-sandbox.example')).toEqual([
      ACME_SANDBOX_REALM_ID,
    ]);
    expect(await matches('state=disabled')).toEqual([DISABLED_REALM_ID]);
    expect(await matches('state=disabled&q=acme')).toEqual([]);
    expect(await page('/realms?q=nobody')).toContain(
      en.t('admin.realms.empty.filtered')
    );
    // A state the page does not know filters nothing.
    expect(await matches('state=gone')).toHaveLength(6);

    await atOnce('realms.disable', { path: { realmId: EMPTY_REALM_ID } });
    expect(await matches('state=disabled')).toEqual([
      DISABLED_REALM_ID,
      EMPTY_REALM_ID,
    ]);
    expect(await matches('state=enabled&q=globex')).toEqual([
      GLOBEX_SANDBOX_REALM_ID,
    ]);
  });

  it('shows a page at a time, and searches past the first', async () => {
    const { page, listCalls } = await signedIn({ realmPageSize: 2 });
    const first = await page('/realms');
    expect(listedOn(first)).toEqual([OPERATOR_REALM_ID, DISABLED_REALM_ID]);
    expect(first).toContain('href="/realms?cursor=2"');
    // A first page that is not the last says nothing of simple mode.
    expect(first).not.toContain('data-split-first');
    const second = await page('/realms?cursor=2');
    expect(listedOn(second)).toEqual([
      GLOBEX_SANDBOX_REALM_ID,
      ACME_SANDBOX_REALM_ID,
    ]);
    expect(second).toContain(en.t('admin.realms.first-page'));

    const before = listCalls().length;
    const found = await page('/realms?q=globex-sandbox');
    expect(listedOn(found)).toEqual([GLOBEX_SANDBOX_REALM_ID]);
    expect(found).not.toContain(en.t('admin.realms.search.more'));
    // The selector's page, then the three the search read.
    expect(listCalls().slice(before)).toHaveLength(4);
  });

  it('says a search did not read every realm, and goes on from where it stopped', async () => {
    // One realm a page: a search reads five, and Acme is the sixth realm.
    const { page } = await signedIn({ realmPageSize: 1 });
    const html = await page('/realms?q=auth.acme');
    expect(listedOn(html)).toEqual([]);
    expect(html).toContain(en.t('admin.realms.search.more'));
    expect(html).toContain('href="/realms?q=auth.acme&amp;cursor=5"');
    expect(listedOn(await page('/realms?q=auth.acme&cursor=5'))).toEqual([
      TENANT_REALM_ID,
    ]);
  });

  it('says so when the admin API refuses the list', async () => {
    const { page, realm } = await signedIn();
    realm.failAdminApi('the role lacks realms.read', {
      route: 'GET realms',
      status: 403,
      code: 'forbidden',
    });
    for (const path of ['/realms', '/realms/new']) {
      expect(await page(path), path).toContain(
        escaped(en.t('admin.realms.refused'))
      );
    }
  });
});

describe('simple mode', () => {
  it('explains the operator-realm split, with its command, on the list and in place of the form', async () => {
    const { page } = await signedIn({ simpleMode: true });
    for (const path of ['/realms', '/realms/new']) {
      const html = await page(path);
      expect(html, path).toContain('data-split-first');
      expect(html, path).toContain(escaped(en.t('admin.realms.split.heading')));
      expect(html, path).toContain(escaped(splitCommand(OPERATOR_REALM_ID)));
      expect(html, path).toContain(
        'https://docs.qauth.dev/operate/realm-file/#split-the-operator-realm'
      );
    }
    expect(await page('/realms/new')).not.toContain(
      escaped(en.t('admin.realms.create.heading'))
    );
  });

  it('is what an admin whose grant names the operator realm alone sees, who may open the form', async () => {
    const { page, runApproved } = await signedIn({}, SECOND_ADMIN_SUBJECT);
    expect(listedOn(await page('/realms'))).toEqual([OPERATOR_REALM_ID]);
    expect(await page('/realms/new')).toContain('href="/realms/new?form=open"');
    const form = await page('/realms/new?form=open');
    expect(form).toContain(escaped(en.t('admin.realms.create.heading')));
    expect(form).not.toContain('data-split-first');
    expect(
      await runApproved('realms.create', {
        path: operatorPath,
        body: { name: 'Initech', issuer: 'https://initech.example' },
      })
    ).toMatchObject({ kind: 'done', status: 201 });
  });

  it('is refused by the admin API, once approved, when a realm is created all the same', async () => {
    const { runApproved } = await signedIn({ simpleMode: true });
    expect(
      await runApproved('realms.create', {
        path: operatorPath,
        body: { name: 'Initech', issuer: 'https://initech.example' },
      })
    ).toMatchObject({ kind: 'refused', status: 409, code: 'conflict' });
  });
});

describe('a realm-local admin', () => {
  it('gets no realm list, no create page and no realm page, and the section is not in the navigation', async () => {
    const { page, realm } = await signedIn({ operator: false });
    expect(await page('/')).not.toContain('href="/realms"');
    const before = realm.requests.length;
    for (const path of [
      '/realms',
      '/realms/new',
      `/realms/${TENANT_REALM_ID}`,
    ]) {
      const html = await page(path);
      expect(html, path).toContain(escaped(en.t('admin.realms.operator-only')));
      expect(html, path).not.toContain('data-realm=');
      expect(html, path).not.toContain('<form aria-labelledby');
      expect(html, path).not.toContain('role="search"');
    }
    // The admin API was asked for the admin's own realm alone, which every page shows.
    for (const { url } of realm.requests.slice(before)) {
      expect(new URL(url).pathname).toBe(
        `/admin/v1-rc.0/realms/${TENANT_REALM_ID}`
      );
    }
  });
});

describe('the page that creates a realm', () => {
  it('says before saving that the host is permanent, and that DNS and TLS are the operator’s', async () => {
    const { page } = await signedIn();
    const html = await page('/realms/new');
    expect(html).toContain('<title>New realm · Admin console</title>');
    expect(html).toContain(escaped(en.t('admin.realms.before.permanent')));
    expect(html).toContain(escaped(en.t('admin.realms.before.dns-tls')));
    expect(html).toContain(escaped(en.t('admin.realms.create.heading')));
  });

  it('creates it only once approved, and the admin API names the issuer it refuses', async () => {
    const { page, post, runApproved } = await signedIn();
    const request = (name: string, issuer: string) => ({
      path: operatorPath,
      body: { name, issuer },
    });
    expect(
      await post({
        action: 'start',
        operation: 'realms.create',
        request: request('Initech', 'https://initech.example'),
      })
    ).toMatchObject({
      kind: 'approval',
      approval: { title: 'Create a realm' },
    });
    expect(await page('/realms')).not.toContain('Initech');

    const created = await runApproved(
      'realms.create',
      request('Initech', 'https://initech.example')
    );
    expect(created).toMatchObject({
      kind: 'done',
      status: 201,
      data: { name: 'Initech' },
    });
    const id = (created['data'] as { id: string }).id;
    const shown = await page(`/realms/${id}?done=created`);
    expect(shown).toContain(escaped(en.t('admin.realms.done.created')));
    expect(shown).toContain('initech.example');
    // The way to add its first admin, account or client.
    expect(shown).toContain(`href="/?realm=${id}"`);

    expect(
      await runApproved(
        'realms.create',
        request('Hooli', 'https://*.hooli.example')
      )
    ).toMatchObject({
      kind: 'refused',
      status: 422,
      issues: [
        {
          pointer: '/issuer',
          message: 'Realm host is a wildcard; a realm owns exact hosts only',
        },
      ],
    });
    expect(
      await runApproved(
        'realms.create',
        request('Hooli', 'https://acme.example')
      )
    ).toMatchObject({ kind: 'refused', status: 409, code: 'already_exists' });
  });
});

describe('a realm’s page', () => {
  it('shows its issuer host read-only, its endpoint hosts, its state and its sandbox', async () => {
    const { page } = await signedIn();
    const html = await page(`/realms/${TENANT_REALM_ID}`);
    expect(html).toContain('<title>Realm · Admin console</title>');
    expect(html).toContain('href="/realms" aria-current="page"');
    expect(html).toContain('https://acme.example');
    expect(html).toContain(escaped(en.t('admin.realms.issuer-host.note')));
    expect(html).toContain('data-host="auth.acme.internal"');
    expect(html).not.toContain('data-host="acme.example"');
    expect(html).toContain(en.t('admin.realms.disable.open'));
    // The pair links both ways, and the live realm is not deleted before its sandbox.
    expect(html).toContain(`data-paired="${ACME_SANDBOX_REALM_ID}"`);
    expect(html).toContain(`href="/realms/${ACME_SANDBOX_REALM_ID}"`);
    expect(html).toContain(escaped(en.t('admin.realms.delete.sandbox-first')));
    expect(html).not.toContain(`>${en.t('admin.realms.delete.open')}<`);

    const sandbox = await page(`/realms/${ACME_SANDBOX_REALM_ID}`);
    expect(sandbox).toContain(`data-paired="${TENANT_REALM_ID}"`);
    expect(sandbox).toContain(`href="/realms/${TENANT_REALM_ID}"`);
    expect(sandbox).toContain(`>${en.t('admin.realms.delete.open')}<`);
    expect(sandbox).not.toContain(escaped(en.t('admin.realms.sandbox.create')));
  });

  it('offers the operator realm no sandbox, no disable and no delete', async () => {
    const { page, atOnce } = await signedIn();
    const html = await page(`/realms/${OPERATOR_REALM_ID}`);
    expect(html).toContain(escaped(en.t('admin.realms.operator.body')));
    for (const text of [
      en.t('admin.realms.disable.open'),
      en.t('admin.realms.enable.open'),
      en.t('admin.realms.delete.open'),
      en.t('admin.realms.sandbox.create'),
    ]) {
      expect(html, text).not.toContain(`>${text}<`);
    }
    // The admin API refuses them too, before any approval.
    expect(
      await atOnce('realms.disable', { path: operatorPath })
    ).toMatchObject({
      kind: 'refused',
      status: 409,
    });
    expect(
      await atOnce('realms.delete', {
        path: operatorPath,
        headers: { 'if-match': '*' },
      })
    ).toMatchObject({ kind: 'refused', status: 409 });
  });

  it('is not found for an id no realm has, or one the admin’s grants do not cover', async () => {
    const heading = en.t('admin.realms.not-found.heading');
    const { page } = await signedIn();
    expect(await page('/realms/not-a-realm')).toContain(heading);
    expect(
      await page('/realms/00000000-0000-4000-8000-000000000000')
    ).toContain(heading);
    const { page: second } = await signedIn({}, SECOND_ADMIN_SUBJECT);
    expect(await second(`/realms/${TENANT_REALM_ID}`)).toContain(heading);
  });

  it('adds an endpoint host at once, and the admin API says why it refuses one', async () => {
    const { page, atOnce } = await signedIn();
    const path = { realmId: TENANT_REALM_ID };
    expect(
      await atOnce('realms.hosts.add', {
        path,
        body: { host: 'Auth-2.Acme.Internal:8443' },
      })
    ).toMatchObject({
      kind: 'done',
      status: 201,
      data: { host: 'auth-2.acme.internal' },
    });
    expect(await page(`/realms/${TENANT_REALM_ID}?done=host-added`)).toContain(
      'data-host="auth-2.acme.internal"'
    );
    expect(
      await atOnce('realms.hosts.add', {
        path,
        body: { host: '*.acme.internal' },
      })
    ).toMatchObject({
      kind: 'refused',
      status: 422,
      issues: [
        {
          pointer: '/host',
          message: 'Realm host is a wildcard; a realm owns exact hosts only',
        },
      ],
    });
    expect(
      await atOnce('realms.hosts.add', {
        path,
        body: { host: 'globex.example' },
      })
    ).toMatchObject({ kind: 'refused', status: 409, code: 'already_exists' });
    expect(
      await atOnce('realms.hosts.remove', {
        path: { ...path, host: 'auth-2.acme.internal' },
      })
    ).toMatchObject({ kind: 'done', status: 204 });
    expect(await page(`/realms/${TENANT_REALM_ID}`)).not.toContain(
      'auth-2.acme.internal'
    );
  });

  it('disables and enables it at once', async () => {
    const { page, atOnce } = await signedIn();
    const path = { realmId: EMPTY_REALM_ID };
    expect(await atOnce('realms.disable', { path })).toMatchObject({
      kind: 'done',
      status: 200,
    });
    const disabled = await page(`/realms/${EMPTY_REALM_ID}?done=disabled`);
    expect(disabled).toContain('data-enabled="false"');
    expect(disabled).toContain(escaped(en.t('admin.realms.realm.disabled')));
    expect(disabled).toContain(`>${en.t('admin.realms.enable.open')}<`);
    expect(await atOnce('realms.enable', { path })).toMatchObject({
      kind: 'done',
      status: 200,
    });
    expect(await page(`/realms/${EMPTY_REALM_ID}`)).toContain(
      'data-enabled="true"'
    );
  });

  it('creates its sandbox and deletes both, each once approved, the sandbox first', async () => {
    const { page, atOnce, runApproved } = await signedIn();
    const created = await runApproved('realms.create', {
      path: operatorPath,
      body: { name: 'Initech', issuer: 'https://initech.example' },
    });
    const live = (created['data'] as { id: string }).id;
    const paired = await runApproved('realms.sandbox.create', {
      path: { realmId: live },
      body: {
        name: 'Initech sandbox',
        issuer: 'https://sandbox.initech.example',
      },
    });
    expect(paired).toMatchObject({
      kind: 'done',
      status: 201,
      data: { sandboxOf: live },
    });
    const sandbox = (paired['data'] as { id: string }).id;
    const html = await page(`/realms/${live}`);
    expect(html).toContain(`href="/realms/${sandbox}"`);
    const etag = versionOf(await page(`/realms/${sandbox}`), sandbox);

    const deletion = (realmId: string, version: string) => ({
      path: { realmId },
      headers: { 'if-match': version },
    });
    expect(await atOnce('realms.delete', deletion(live, '*'))).toMatchObject({
      kind: 'refused',
      status: 409,
    });
    // A sandbox that changed since the page read it is not deleted.
    await atOnce('realms.disable', { path: { realmId: sandbox } });
    expect(
      await atOnce('realms.delete', deletion(sandbox, etag))
    ).toMatchObject({
      kind: 'refused',
      status: 412,
    });
    for (const realmId of [sandbox, live]) {
      const version = versionOf(await page(`/realms/${realmId}`), realmId);
      expect(
        await runApproved('realms.delete', deletion(realmId, version))
      ).toMatchObject({
        kind: 'done',
        status: 204,
      });
    }
    const list = await page('/realms?done=deleted');
    expect(list).toContain(en.t('admin.realms.done.deleted'));
    expect(listedOn(list)).toHaveLength(6);
  });

  it('opens the console’s other pages for the realm, and keeps the realm the selector picked', async () => {
    const { page } = await signedIn();
    const html = await page(
      `/realms/${EMPTY_REALM_ID}?realm=${TENANT_REALM_ID}`
    );
    expect(html).toContain(`href="/?realm=${EMPTY_REALM_ID}"`);
    expect(html).toContain(`href="/realms?realm=${TENANT_REALM_ID}"`);
    expect(await page(`/realms/${OPERATOR_REALM_ID}`)).toContain(
      `>${en.t('admin.realms.realm.open')}</a>`
    );
  });

  it('offers no other realm to pick in its header: the page changes the realm its address names', async () => {
    const { page } = await signedIn();
    const list = await page(`/realms?realm=${TENANT_REALM_ID}`);
    expect(list).toContain('name="realm"');
    expect(list).toContain('data-environment-switch="live"');
    const realm = await page(
      `/realms/${EMPTY_REALM_ID}?realm=${TENANT_REALM_ID}`
    );
    expect(realm).not.toContain('name="realm"');
    expect(realm).not.toContain('data-environment-switch');
  });

  it('runs only scripts the answer’s nonce allows', async () => {
    const { page } = await signedIn();
    for (const path of [
      '/realms',
      '/realms/new',
      `/realms/${TENANT_REALM_ID}`,
    ]) {
      const parsed = readPage(await page(path));
      for (const script of parsed.scripts)
        expect(script.nonce, path).toBe(NONCE);
      expect(parsed.scriptAttributes).toEqual([]);
      expect(parsed.inlineStyles).toEqual([]);
    }
  });
});
