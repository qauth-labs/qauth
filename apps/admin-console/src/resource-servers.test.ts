import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import { csrfValue } from './server/csrf';
import {
  OPERATOR_REALM_ID,
  TENANT_REALM_ID,
} from './testing/fake-operator-realm';
import {
  CALENDAR_SERVER_ID,
  FILES_SERVER_ID,
  INVOICES_SERVER_ID,
  NOTES_SERVER_ID,
  REPORTS_SERVER_ID,
  TASKS_SERVER_ID,
} from './testing/fake-resource-servers';
import {
  ALAN_USER_ID,
  GRACE_USER_ID,
  MARY_USER_ID,
} from './testing/fake-users';
import { CONSOLE_ORIGIN } from './testing/render';
import { createSignedInApp, TEST_SESSION_SECRET } from './testing/signed-in';

/**
 * THE RESOURCE SERVER SCREENS (#705, ADR-020 §3), signed in to the fake
 * operator realm: the list with the queue of the ones that wait for an
 * admin, a resource server's page, the approval setting's page, and the
 * admin operations they run through the console's step-up function. Every
 * change of a resource server is a security operation that runs only once
 * its approval is approved: a decision and a change are previewed first, and
 * name the version their page read. The developer of one approved or
 * rejected is told by mail.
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

/** A resource server's version, as the fake realm names it in the page. */
const versionOf = (html: string, id: string) => {
  const version = new RegExp(`resource-server-${id}-(\\d+)`).exec(html)?.[1];
  expect(version, 'the page holds the resource server’s version').toBeDefined();
  return `"resource-server-${id}-${String(version)}"`;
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
      body: JSON.stringify({ csrf, returnTo: '/resource-servers', ...body }),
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

describe('the resource server list', () => {
  it('shows the queue of the ones waiting for an admin, then every one, each linked to its page', async () => {
    const { page } = await signedIn();
    const html = await page('/resource-servers');
    expect(html).toContain('<title>Resource servers · Admin console</title>');
    expect(html).toContain('href="/resource-servers" aria-current="page"');
    expect(html).toContain(en.t('admin.resource-servers.queue.heading'));
    expect(html).toContain(
      en.t('admin.resource-servers.queue.body', { count: 1 })
    );
    // The queue holds the pending one alone; the full list every state.
    const queue = html.slice(
      html.indexOf(en.t('admin.resource-servers.queue.list')),
      html.indexOf(en.t('admin.resource-servers.all.heading'))
    );
    expect(queue).toContain(`href="/resource-servers/${NOTES_SERVER_ID}"`);
    expect(queue).not.toContain(
      `href="/resource-servers/${CALENDAR_SERVER_ID}"`
    );
    for (const id of [
      NOTES_SERVER_ID,
      CALENDAR_SERVER_ID,
      FILES_SERVER_ID,
      TASKS_SERVER_ID,
    ]) {
      expect(html, id).toContain(`href="/resource-servers/${id}"`);
    }
    // Each one's developer, named as the account screens name them, or an operator.
    expect(html).toContain(`href="/users/${GRACE_USER_ID}"`);
    expect(html).toContain(`href="/users/${ALAN_USER_ID}"`);
    expect(html).toContain(en.t('admin.resource-servers.owner.operator'));
    expect(html).toContain('Grace Hopper');
    // The realm asks an admin to approve a developer's new one, and the page links the setting.
    expect(html).toContain(en.t('admin.resource-servers.approval.on'));
    expect(html).toContain('href="/settings/resource-servers"');
    // Another realm's resource servers are not this realm's.
    expect(html).not.toContain(REPORTS_SERVER_ID);
  });

  it('filters by status, and keeps the realm picked', async () => {
    const { page } = await signedIn();
    const rejected = await page('/resource-servers?status=rejected');
    const list = rejected.slice(
      rejected.indexOf(en.t('admin.resource-servers.all.heading'))
    );
    expect(list).toContain(`href="/resource-servers/${FILES_SERVER_ID}"`);
    expect(list).not.toContain(
      `href="/resource-servers/${CALENDAR_SERVER_ID}"`
    );
    expect(rejected).toContain('<option value="rejected" selected=""');
    // An unknown status filters nothing.
    const unknown = await page('/resource-servers?status=waiting');
    expect(unknown).toContain(`href="/resource-servers/${CALENDAR_SERVER_ID}"`);
    const acme = await page(`/resource-servers?realm=${TENANT_REALM_ID}`);
    expect(acme).toContain(
      en.t('admin.resource-servers.queue.body', { count: 2 })
    );
    expect(acme).toContain(
      `href="/resource-servers/${REPORTS_SERVER_ID}?realm=${TENANT_REALM_ID}"`
    );
    expect(acme).toContain(
      `href="/resource-servers/${INVOICES_SERVER_ID}?realm=${TENANT_REALM_ID}"`
    );
    expect(acme).toContain(
      `href="/users/${MARY_USER_ID}?realm=${TENANT_REALM_ID}"`
    );
    expect(acme).toContain(`name="realm" value="${TENANT_REALM_ID}"`);
  });
});

describe('a resource server’s page', () => {
  it('shows it with its version, its developer, its scopes and the decisions its state offers', async () => {
    const { page } = await signedIn();
    const pending = await page(`/resource-servers/${NOTES_SERVER_ID}`);
    expect(pending).toContain('<title>Resource server · Admin console</title>');
    expect(pending).toContain('href="/resource-servers" aria-current="page"');
    expect(pending).toContain(`resource-server-${NOTES_SERVER_ID}-1`);
    expect(pending).toContain('https://notes.example.com/mcp');
    expect(pending).toContain(`href="/users/${GRACE_USER_ID}"`);
    expect(pending).toContain(
      en.t('admin.resource-servers.scope-entry-sensitive', {
        scope: 'notes:delete',
        consent: 'Delete your notes',
      })
    );
    expect(pending).toContain(
      en.t('admin.resource-servers.scope.other-texts', { languages: 'de' })
    );
    expect(pending).toContain(en.t('admin.resource-servers.decision.pending'));
    expect(pending).toContain(
      `>${en.t('admin.resource-servers.approve.open')}</button>`
    );
    expect(pending).toContain(
      `>${en.t('admin.resource-servers.reject.open')}</button>`
    );
    expect(pending).not.toContain(
      `>${en.t('admin.resource-servers.disable.open')}</button>`
    );

    const approved = await page(`/resource-servers/${CALENDAR_SERVER_ID}`);
    // The details' row says "Registered by" once, and the owner without saying it again.
    expect(approved).toContain(
      `>${en.t('admin.resource-servers.owner.operator-alone')}<`
    );
    expect(approved).not.toContain(
      en.t('admin.resource-servers.owner.operator')
    );
    expect(
      pending.split(en.t('admin.resource-servers.owner.developer')).length - 1
    ).toBe(1);
    expect(approved).toContain('RS256');
    expect(approved).toContain(
      `>${en.t('admin.resource-servers.disable.open')}</button>`
    );
    expect(approved).not.toContain(
      `>${en.t('admin.resource-servers.reject.open')}</button>`
    );
    // The picker lists the realm's clients this one is not open to yet.
    expect(approved).toContain('billing-portal');

    const disabled = await page(`/resource-servers/${TASKS_SERVER_ID}`);
    expect(disabled).toContain(
      `>${en.t('admin.resource-servers.approve.open')}</button>`
    );

    // Another realm's, and one that is no resource server's id, are not found.
    for (const path of [
      `/resource-servers/${REPORTS_SERVER_ID}`,
      '/resource-servers/not-a-resource-server',
    ]) {
      expect(await page(path), path).toContain(
        en.t('admin.resource-servers.not-found.heading')
      );
    }
  });

  it('approves a pending one with a diff and a passkey approval, and its developer is told', async () => {
    const { page, post, runApproved, refusedAtOnce, realm } = await signedIn();
    const etag = versionOf(
      await page(`/resource-servers/${NOTES_SERVER_ID}`),
      NOTES_SERVER_ID
    );
    const path = {
      realmId: OPERATOR_REALM_ID,
      resourceServerId: NOTES_SERVER_ID,
    };
    const body = { status: 'approved' };
    expect(
      await post({
        action: 'preview',
        operation: 'resourceServers.update',
        request: { path, body },
      })
    ).toMatchObject({
      kind: 'preview',
      preview: {
        etag,
        class: 'security',
        approvalRequired: true,
        changes: [
          {
            path: 'status',
            before: 'pending',
            after: 'approved',
            direction: 'loosening',
          },
        ],
      },
    });
    // No approval is filed for a save that names no version.
    expect(
      await refusedAtOnce('resourceServers.update', { path, body })
    ).toMatchObject({
      kind: 'refused',
      status: 428,
    });
    expect(
      await post({
        action: 'start',
        operation: 'resourceServers.update',
        request: { path, headers: { 'if-match': etag }, body },
      })
    ).toMatchObject({
      kind: 'approval',
      approval: { title: 'Change a resource server' },
    });
    expect(realm.reviewNotices()).toEqual([]);
    expect(
      await runApproved('resourceServers.update', {
        path,
        headers: { 'if-match': etag },
        body,
      })
    ).toMatchObject({
      kind: 'done',
      status: 200,
      data: { status: 'approved' },
    });
    expect(realm.reviewNotices()).toEqual([
      {
        realmId: OPERATOR_REALM_ID,
        resourceServerId: NOTES_SERVER_ID,
        owner: GRACE_USER_ID,
        outcome: 'approved',
      },
    ]);
    const shown = await page(
      `/resource-servers/${NOTES_SERVER_ID}?done=approved`
    );
    expect(shown).toContain(
      escaped(en.t('admin.resource-servers.done.approved'))
    );
    expect(shown).toContain(
      `>${en.t('admin.resource-servers.disable.open')}</button>`
    );
    expect(await page('/resource-servers')).toContain(
      en.t('admin.resource-servers.queue.empty')
    );
    // The version it named moved.
    expect(
      await refusedAtOnce('resourceServers.update', {
        path,
        headers: { 'if-match': etag },
        body: { status: 'disabled' },
      })
    ).toMatchObject({ kind: 'refused', status: 412 });
  });

  it('rejects a pending one, and its developer is told; an operator’s is disabled with no mail', async () => {
    const { page, runApproved, realm } = await signedIn();
    const acmePage = await page(
      `/resource-servers/${REPORTS_SERVER_ID}?realm=${TENANT_REALM_ID}`
    );
    const rejected = await runApproved('resourceServers.update', {
      path: { realmId: TENANT_REALM_ID, resourceServerId: REPORTS_SERVER_ID },
      headers: { 'if-match': versionOf(acmePage, REPORTS_SERVER_ID) },
      body: { status: 'rejected' },
    });
    expect(rejected).toMatchObject({
      kind: 'done',
      status: 200,
      data: { status: 'rejected' },
    });
    const disabled = await runApproved('resourceServers.update', {
      path: {
        realmId: OPERATOR_REALM_ID,
        resourceServerId: CALENDAR_SERVER_ID,
      },
      headers: {
        'if-match': versionOf(
          await page(`/resource-servers/${CALENDAR_SERVER_ID}`),
          CALENDAR_SERVER_ID
        ),
      },
      body: { status: 'disabled' },
    });
    expect(disabled).toMatchObject({
      kind: 'done',
      status: 200,
      data: { status: 'disabled' },
    });
    expect(realm.reviewNotices()).toEqual([
      {
        realmId: TENANT_REALM_ID,
        resourceServerId: REPORTS_SERVER_ID,
        owner: MARY_USER_ID,
        outcome: 'rejected',
      },
    ]);
  });

  it('changes its scopes and who may ask once approved, and never its indicator', async () => {
    const { page, post, runApproved, refusedAtOnce } = await signedIn();
    const etag = versionOf(
      await page(`/resource-servers/${CALENDAR_SERVER_ID}`),
      CALENDAR_SERVER_ID
    );
    const path = {
      realmId: OPERATOR_REALM_ID,
      resourceServerId: CALENDAR_SERVER_ID,
    };
    const body = {
      scopes: [
        {
          scope: 'calendar:read',
          text: { en: 'See your calendar' },
          sensitive: false,
        },
        {
          scope: 'calendar:write',
          text: { en: 'Change your calendar' },
          sensitive: true,
        },
      ],
      clients: 'any_client',
      name: 'Calendar',
    };
    expect(
      await post({
        action: 'preview',
        operation: 'resourceServers.update',
        request: { path, body },
      })
    ).toMatchObject({
      kind: 'preview',
      preview: {
        changes: [
          { path: 'scopes', direction: 'loosening' },
          { path: 'clients', direction: 'loosening', after: 'any_client' },
          { path: 'name', before: 'Calendar API', after: 'Calendar' },
        ],
      },
    });
    expect(
      await refusedAtOnce('resourceServers.update', {
        path,
        headers: { 'if-match': etag },
        body: { resource: 'https://moved.example.com/api' },
      })
    ).toMatchObject({ kind: 'refused', status: 422 });
    expect(
      await refusedAtOnce('resourceServers.update', {
        path,
        headers: { 'if-match': etag },
        body: { scopes: [{ scope: 'openid', text: { en: 'Who you are' } }] },
      })
    ).toMatchObject({ kind: 'refused', status: 400 });
    expect(
      await runApproved('resourceServers.update', {
        path,
        headers: { 'if-match': etag },
        body,
      })
    ).toMatchObject({
      kind: 'done',
      status: 200,
      data: { clients: 'any_client', name: 'Calendar' },
    });
    const shown = await page(
      `/resource-servers/${CALENDAR_SERVER_ID}?done=updated`
    );
    expect(shown).toContain(en.t('admin.resource-servers.done.updated'));
    expect(shown).toContain('calendar:write');
  });

  it('deletes one once approved, with the version read', async () => {
    const { page, post, runApproved } = await signedIn();
    const etag = versionOf(
      await page(`/resource-servers/${FILES_SERVER_ID}`),
      FILES_SERVER_ID
    );
    const request = {
      path: { realmId: OPERATOR_REALM_ID, resourceServerId: FILES_SERVER_ID },
      headers: { 'if-match': etag },
    };
    expect(
      await post({
        action: 'start',
        operation: 'resourceServers.delete',
        request,
      })
    ).toMatchObject({
      kind: 'approval',
      approval: { title: 'Delete a resource server' },
    });
    expect(await runApproved('resourceServers.delete', request)).toMatchObject({
      kind: 'done',
      status: 204,
    });
    const list = await page('/resource-servers?done=deleted');
    expect(list).toContain(en.t('admin.resource-servers.done.deleted'));
    expect(list).not.toContain(`href="/resource-servers/${FILES_SERVER_ID}"`);
    expect(await page(`/resource-servers/${FILES_SERVER_ID}`)).toContain(
      en.t('admin.resource-servers.not-found.heading')
    );
  });
});
