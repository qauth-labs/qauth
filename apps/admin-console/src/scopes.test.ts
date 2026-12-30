import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import { csrfValue } from './server/csrf';
import {
  OPERATOR_REALM_ID,
  TENANT_REALM_ID,
} from './testing/fake-operator-realm';
import {
  CALENDAR_SCOPE_ID,
  CIMD_CLIENT_ID,
  INVOICES_SCOPE_ID,
  OPENID_SCOPE_ID,
  REPORTS_SCOPE_ID,
} from './testing/fake-scopes';
import { CONSOLE_ORIGIN } from './testing/render';
import { createSignedInApp, TEST_SESSION_SECRET } from './testing/signed-in';

/**
 * THE SCOPE CATALOG SCREENS (#702, ADR-020 §3), signed in to the fake
 * operator realm: the catalog page and a scope's page, and the admin
 * operations they run through the console's step-up function. Every change
 * of the catalog is a security operation that runs only once its approval is
 * approved; a scope's change is previewed first, and names the version its
 * page read.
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

/** A scope as the fake realm names its version. */
const versionOf = (html: string, id: string) => {
  const version = new RegExp(`scope-${id}-(\\d+)`).exec(html)?.[1];
  expect(version, 'the page holds the scope’s version').toBeDefined();
  return `"scope-${id}-${String(version)}"`;
};

async function signedIn() {
  const setup = await createSignedInApp();
  await setup.browser.signIn();
  const csrf = csrfValue(
    TEST_SESSION_SECRET,
    setup.browser.cookies.get(SESSION_COOKIE) ?? ''
  );
  const post = async (body: Record<string, unknown>) => {
    const response = await setup.browser.fetch('/actions/step-up', {
      method: 'POST',
      headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
      body: JSON.stringify({ csrf, returnTo: '/scopes', ...body }),
    });
    return (await response.json()) as Record<string, unknown>;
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
  /** Start `operation`, expecting it refused at once, with no approval filed. */
  const refusedAtOnce = async (
    operation: string,
    request: Record<string, unknown>
  ) => {
    const asked = setup.realm.approvals().length;
    const answer = await post({ action: 'start', operation, request });
    expect(setup.realm.approvals(), operation).toHaveLength(asked);
    return answer;
  };
  const page = async (path: string) => (await setup.browser.fetch(path)).text();
  return { ...setup, post, runApproved, refusedAtOnce, page };
}

describe('the scope catalog page', () => {
  it('lists the realm’s scopes, the system ones marked, each linked to its page', async () => {
    const { page } = await signedIn();
    const html = await page('/scopes');
    expect(html).toContain('<title>Scopes · Admin console</title>');
    expect(html).toContain('href="/scopes" aria-current="page"');
    for (const id of [OPENID_SCOPE_ID, INVOICES_SCOPE_ID, CALENDAR_SCOPE_ID]) {
      expect(html, id).toContain(`href="/scopes/${id}"`);
    }
    expect(html).toContain(en.t('admin.scopes.kind.system'));
    expect(html).toContain(en.t('admin.scopes.kind.added'));
    expect(html).toContain(CIMD_CLIENT_ID);
    // Another realm's scope is not this realm's.
    expect(html).not.toContain(REPORTS_SCOPE_ID);
    const acme = await page(`/scopes?realm=${TENANT_REALM_ID}`);
    expect(acme).toContain(
      `href="/scopes/${REPORTS_SCOPE_ID}?realm=${TENANT_REALM_ID}"`
    );
  });

  it('adds a scope only once approved, and refuses one QAuth owns at once', async () => {
    const { page, runApproved, refusedAtOnce, post } = await signedIn();
    const request = (body: Record<string, unknown>) => ({
      path: { realmId: OPERATOR_REALM_ID },
      body,
    });
    const added = {
      scope: 'files:read',
      text: { en: 'Read your files', fr: 'Lire vos fichiers' },
      sensitive: true,
      clients: ['docs-app', 'https://other.example/client.json'],
    };
    expect(
      await post({
        action: 'start',
        operation: 'scopes.create',
        request: request(added),
      })
    ).toMatchObject({
      kind: 'approval',
      approval: { title: 'Add a scope to the catalog' },
    });
    const created = await runApproved('scopes.create', request(added));
    expect(created).toMatchObject({
      kind: 'done',
      status: 201,
      data: { scope: 'files:read' },
    });
    const id = (created['data'] as { id: string }).id;
    expect(await page('/scopes')).toContain(`href="/scopes/${id}"`);
    const shown = await page(`/scopes/${id}?done=created`);
    expect(shown).toContain(en.t('admin.scopes.done.created'));
    expect(shown).toContain('Lire vos fichiers');
    expect(await runApproved('scopes.create', request(added))).toMatchObject({
      kind: 'refused',
      status: 409,
    });
    for (const scope of ['openid', 'agent:exec', 'qauth:admin', 'files:*']) {
      expect(
        await refusedAtOnce(
          'scopes.create',
          request({ ...added, scope, clients: 'any_client' })
        ),
        scope
      ).toMatchObject({ kind: 'refused', status: 400 });
    }
  });
});

describe('a scope’s page', () => {
  it('shows the scope with its version, its texts as plain text, and its form', async () => {
    const { page } = await signedIn();
    const html = await page(`/scopes/${INVOICES_SCOPE_ID}`);
    expect(html).toContain('<title>Settings · Scope · Admin console</title>');
    expect(html).toContain('href="/scopes" aria-current="page"');
    expect(html).toContain(`scope-${INVOICES_SCOPE_ID}-2`);
    expect(html).toContain('Ihre Rechnungen lesen');
    expect(html).toContain(en.t('admin.scopes.update.heading'));
    expect(html).toContain(en.t('admin.scopes.delete.open'));
    // The picker lists the realm's clients the scope is not open to yet.
    expect(html).toContain('billing-portal');
    // A client no operator registered says so, and comes after those an operator did.
    expect(html).toContain('data-unverified="document"');
    expect(html).toContain('data-unverified="developer"');
    const found = [...html.matchAll(/data-found="([^"]+)"/g)].map(
      (match) => match[1]
    );
    expect(found.at(-1)).toBe('billing-portal');
    expect(found).toContain('nightly-export');
    expect(await page(`/scopes/${REPORTS_SCOPE_ID}`)).toContain(
      en.t('admin.scopes.not-found.heading')
    );
    expect(await page('/scopes/not-a-scope')).toContain(
      en.t('admin.scopes.not-found.heading')
    );
  });

  it('keeps a system scope’s meaning: its text alone changes, and it is never deleted', async () => {
    const { page, runApproved } = await signedIn();
    const html = await page(`/scopes/${OPENID_SCOPE_ID}`);
    expect(html).toContain(escaped(en.t('admin.scopes.system-form')));
    expect(html).toContain(en.t('admin.scopes.update.system-heading'));
    expect(html).not.toContain(en.t('admin.scopes.delete.open'));
    const etag = versionOf(html, OPENID_SCOPE_ID);
    const path = { realmId: OPERATOR_REALM_ID, scopeId: OPENID_SCOPE_ID };
    expect(
      await runApproved('scopes.update', {
        path,
        headers: { 'if-match': etag },
        body: { sensitive: true },
      })
    ).toMatchObject({ kind: 'refused', status: 422 });
    expect(
      await runApproved('scopes.delete', {
        path,
        headers: { 'if-match': etag },
      })
    ).toMatchObject({ kind: 'refused', status: 422 });
    expect(
      await runApproved('scopes.update', {
        path,
        headers: { 'if-match': etag },
        body: {
          text: { en: 'Confirm who you are', de: 'Bestätigen, wer Sie sind' },
        },
      })
    ).toMatchObject({ kind: 'done', status: 200 });
    expect(await page(`/scopes/${OPENID_SCOPE_ID}?done=updated`)).toContain(
      'Bestätigen, wer Sie sind'
    );
  });

  it('previews a change, saves it once approved with the version read, and refuses a stale one', async () => {
    const { page, post, runApproved, refusedAtOnce } = await signedIn();
    const etag = versionOf(
      await page(`/scopes/${INVOICES_SCOPE_ID}`),
      INVOICES_SCOPE_ID
    );
    const path = { realmId: OPERATOR_REALM_ID, scopeId: INVOICES_SCOPE_ID };
    const body = { sensitive: false, clients: 'any_client' };
    const previewed = await post({
      action: 'preview',
      operation: 'scopes.update',
      request: { path, body },
    });
    expect(previewed).toMatchObject({
      kind: 'preview',
      preview: {
        etag,
        class: 'security',
        changes: [
          { path: 'sensitive', direction: 'loosening' },
          { path: 'clients', direction: 'loosening', after: 'any_client' },
        ],
      },
    });
    expect(await refusedAtOnce('scopes.update', { path, body })).toMatchObject({
      kind: 'refused',
      status: 428,
    });
    expect(
      await runApproved('scopes.update', {
        path,
        headers: { 'if-match': etag },
        body,
      })
    ).toMatchObject({
      kind: 'done',
      status: 200,
      data: { sensitive: false, clients: 'any_client' },
    });
    // The version it named moved.
    expect(
      await refusedAtOnce('scopes.update', {
        path,
        headers: { 'if-match': etag },
        body,
      })
    ).toMatchObject({ kind: 'refused', status: 412 });
    expect(await page(`/scopes/${INVOICES_SCOPE_ID}?done=updated`)).toContain(
      en.t('admin.scopes.done.updated')
    );
  });

  it('deletes a scope once approved, with the version read', async () => {
    const { page, post, runApproved } = await signedIn();
    const etag = versionOf(
      await page(`/scopes/${CALENDAR_SCOPE_ID}`),
      CALENDAR_SCOPE_ID
    );
    const request = {
      path: { realmId: OPERATOR_REALM_ID, scopeId: CALENDAR_SCOPE_ID },
      headers: { 'if-match': etag },
    };
    expect(
      await post({ action: 'start', operation: 'scopes.delete', request })
    ).toMatchObject({
      kind: 'approval',
      approval: { title: 'Remove a scope from the catalog' },
    });
    expect(await runApproved('scopes.delete', request)).toMatchObject({
      kind: 'done',
      status: 204,
    });
    const list = await page('/scopes?done=deleted');
    expect(list).toContain(en.t('admin.scopes.done.deleted'));
    expect(list).not.toContain(`href="/scopes/${CALENDAR_SCOPE_ID}"`);
    expect(await page(`/scopes/${CALENDAR_SCOPE_ID}`)).toContain(
      en.t('admin.scopes.not-found.heading')
    );
  });
});
