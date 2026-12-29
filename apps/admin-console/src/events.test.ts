import type { AdminSchemas } from '@qauth-labs/admin';
import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import {
  EVENT_READS_MAX,
  eventQueryOf,
  EVENTS_PAGE_SIZE,
  filtersOf,
  readEventPage,
  shownEventOf,
} from './server/events';
import {
  ADMIN_PASSKEY_ID,
  ALAN_CONSENT_EVENT_ID,
  ALAN_DISABLED_EVENT_ID,
  ALAN_EVENT_USER_ID,
  ALAN_REFUSED_EVENT_ID,
  CLIENT_CHANGE_EVENT_ID,
  GRACE_SIGNED_IN_EVENT_ID,
  GRACE_SIGNED_OUT_EVENT_ID,
  GRACE_TOKENS_EVENT_ID,
  POLICY_CHANGE_EVENT_ID,
  SECOND_ADMIN_PASSKEY_ID,
} from './testing/fake-events';
import {
  ADMIN_SUBJECT,
  OPERATOR_REALM_ID,
  TENANT_REALM_ID,
} from './testing/fake-operator-realm';
import { createSignedInApp } from './testing/signed-in';

/**
 * THE EVENT VIEWERS (#706, ADR-020 §3, ADR-019 Decision 7), signed in to the
 * fake operator realm: the user events page and the admin events page, each
 * a table of the realm's events with its filters, the readable title of each
 * type beside the raw type, the detail drawer, the realm's retention and the
 * empty state; and what their loader reads.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const en = translatorFor('en');

/** `text` as the server renderer writes it into a page. */
const escaped = (text: string) =>
  text
    .replaceAll('&', '&amp;')
    .replaceAll("'", '&#x27;')
    .replaceAll('"', '&quot;');

async function signedIn() {
  const setup = await createSignedInApp();
  await setup.browser.signIn();
  const page = async (path: string) => (await setup.browser.fetch(path)).text();
  return { ...setup, page };
}

/** The ids of the events a page's table lists, in order: each row's link to its drawer. */
function listed(html: string): string[] {
  return [...html.matchAll(/[?&;]event=([0-9a-f-]{36})"/g)].map(
    (match) => match[1] as string
  );
}

describe('the user events page', () => {
  it('lists the realm’s user events, oldest first, each by its title and raw type', async () => {
    const { page } = await signedIn();
    const html = await page('/user-events');
    expect(html).toContain('<title>User events · Admin console</title>');
    expect(html).toContain('href="/user-events" aria-current="page"');
    expect(listed(html)).toEqual([
      GRACE_SIGNED_IN_EVENT_ID,
      GRACE_TOKENS_EVENT_ID,
      ALAN_REFUSED_EVENT_ID,
      ALAN_CONSENT_EVENT_ID,
      GRACE_SIGNED_OUT_EVENT_ID,
    ]);
    for (const [title, type] of [
      ['Signed in', 'urn:qauth:event:user.signed_in:v1-rc.0'],
      ['Sign-in refused', 'urn:qauth:event:user.sign_in_failed:v1-rc.0'],
      ['Tokens issued', 'urn:qauth:event:token.issued:v1-rc.0'],
    ]) {
      expect(html, title).toContain(`>${title}</a>`);
      expect(html, type).toContain(type);
    }
    expect(html).toContain(en.t('admin.events.table.user'));
    expect(html).toContain('203.0.113.7');
    expect(html).toContain('2001:db8::5');
    // How long the realm keeps them, and the oldest it holds.
    expect(html).toContain(
      escaped(en.t('admin.events.retention.user', { days: 90 }))
    );
    expect(html).toContain('December 1, 2026 at 8:00 AM');
  });

  // Acceptance criterion of #706: filter user events by client, and open one.
  it('narrows by client, and opens an event of the filtered page in the drawer', async () => {
    const { page } = await signedIn();
    const byClient = await page('/user-events?client=notes-app');
    expect(listed(byClient)).toEqual([
      ALAN_REFUSED_EVENT_ID,
      ALAN_CONSENT_EVENT_ID,
    ]);
    expect(byClient).toContain('value="notes-app"');

    const opened = await page(
      `/user-events?client=notes-app&event=${ALAN_CONSENT_EVENT_ID}`
    );
    expect(opened).toContain(`data-event-drawer="${ALAN_CONSENT_EVENT_ID}"`);
    expect(opened).toContain('Consent granted');
    expect(opened).toContain(
      'A user granted a client the scopes it asked for.'
    );
    expect(opened).toContain(en.t('admin.events.severity.info'));
    expect(opened).toContain('Safari/605.1.15');
    expect(opened).toContain('&quot;remembered&quot;: true');
    // Its close link keeps the filters, and the table still lists the filtered page.
    expect(opened).toContain('href="/user-events?client=notes-app"');
    expect(listed(opened)).toEqual([
      ALAN_REFUSED_EVENT_ID,
      ALAN_CONSENT_EVENT_ID,
    ]);

    const elsewhere = await page(
      `/user-events?client=notes-app&event=${GRACE_SIGNED_IN_EVENT_ID}`
    );
    expect(elsewhere).toContain(escaped(en.t('admin.events.detail.missing')));
  });

  it('shows in the drawer all the event recorded, the members the page does not show included', async () => {
    const { page } = await signedIn();
    const opened = await page(`/user-events?event=${GRACE_TOKENS_EVENT_ID}`);
    expect(opened).toContain(`data-event-drawer="${GRACE_TOKENS_EVENT_ID}"`);
    // The agent that acted for the user through the client, which no field of the drawer names.
    expect(opened).toContain('&quot;delegationChain&quot;: [');
    expect(opened).toContain('&quot;research-agent&quot;');
    expect(opened).toContain(
      `&quot;id&quot;: &quot;${GRACE_TOKENS_EVENT_ID}&quot;`
    );
    expect(opened).toContain(
      '&quot;grantType&quot;: &quot;authorization_code&quot;'
    );
  });

  it('narrows by IP address, in any spelling, and by type', async () => {
    const { page } = await signedIn();
    expect(listed(await page('/user-events?ip=2001%3ADB8%3A0%3A%3A5'))).toEqual(
      [ALAN_REFUSED_EVENT_ID, ALAN_CONSENT_EVENT_ID]
    );
    expect(
      listed(
        await page(
          '/user-events?type=urn%3Aqauth%3Aevent%3Auser.signed_in%3Av1-rc.0'
        )
      )
    ).toEqual([GRACE_SIGNED_IN_EVENT_ID]);
  });

  it('narrows by user, and by a range of days that holds both its days', async () => {
    const { page } = await signedIn();
    expect(
      listed(await page(`/user-events?user=${ALAN_EVENT_USER_ID}`))
    ).toEqual([ALAN_REFUSED_EVENT_ID, ALAN_CONSENT_EVENT_ID]);
    expect(
      listed(await page('/user-events?from=2026-12-02&to=2026-12-02'))
    ).toEqual([ALAN_CONSENT_EVENT_ID, GRACE_SIGNED_OUT_EVENT_ID]);
  });

  it('marks a filter the admin API would refuse, and reads no event while it is there', async () => {
    const { page, realm } = await signedIn();
    const eventReads = () =>
      realm.requests.filter((request) =>
        new URL(request.url).pathname.endsWith('/events')
      ).length;
    const before = eventReads();
    const html = await page('/user-events?ip=not-an-address&to=2026-12');
    expect(html).toContain(escaped(en.t('admin.events.invalid.ip')));
    expect(html).toContain(escaped(en.t('admin.events.invalid.to')));
    expect(html).toContain('aria-invalid="true"');
    expect(html).toContain(escaped(en.t('admin.events.empty.invalid')));
    expect(listed(html)).toEqual([]);
    expect(eventReads()).toBe(before);
    // A valid read does call the admin API.
    await page('/user-events');
    expect(eventReads()).toBeGreaterThan(before);
  });

  it('says why it cannot read on from an old address, and leads back to the oldest events', async () => {
    const { page } = await signedIn();
    // A cursor before events the retention deleted: the admin API answers 410.
    const expired = Buffer.from(
      JSON.stringify({ r: OPERATOR_REALM_ID, i: -1 })
    ).toString('base64url');
    const gone = await page(`/user-events?client=notes-app&cursor=${expired}`);
    expect(gone).toContain(escaped(en.t('admin.events.empty.cursor-expired')));
    expect(gone).toContain(escaped(en.t('admin.events.first-page')));
    expect(gone).toContain('href="/user-events?client=notes-app"');
    expect(gone).not.toContain(escaped(en.t('admin.administration.failed')));
    // A cursor the realm never handed out: the admin API answers 400.
    const strange = await page('/user-events?cursor=bm90LWEtY3Vyc29y');
    expect(strange).toContain(
      escaped(en.t('admin.events.empty.cursor-invalid'))
    );
    expect(strange).toContain('href="/user-events"');
  });

  it('sends an admin whose session the admin API no longer takes to the signed-out page', async () => {
    const { browser, realm } = await signedIn();
    // The page's own reads: no event is read while a filter is marked, so the retention's 401 decides.
    realm.failAdminApi('the token was revoked', {
      route: 'GET event-retention',
      status: 401,
      code: 'invalid_token',
    });
    const response = await browser.fetch('/user-events?ip=zz');
    expect(response.status).toBe(307);
    expect(response.headers.get('location')).toBe('/signed-out');
  });

  it('explains what QAuth records in a realm with no event yet', async () => {
    const { page } = await signedIn();
    const html = await page(`/user-events?realm=${TENANT_REALM_ID}`);
    expect(html).toContain(en.t('admin.events.empty.user.heading'));
    expect(html).toContain(escaped(en.t('admin.events.empty.user.body')));
    expect(html).toContain('href="https://docs.qauth.dev/reference/events/"');
    expect(html).toContain(escaped(en.t('admin.events.retention.none')));
  });
});

describe('the admin events page', () => {
  it('lists the realm’s admin events with who made each change and what it changed', async () => {
    const { page } = await signedIn();
    const html = await page('/admin-events');
    expect(html).toContain('<title>Admin events · Admin console</title>');
    expect(html).toContain('href="/admin-events" aria-current="page"');
    expect(listed(html)).toEqual([
      POLICY_CHANGE_EVENT_ID,
      ALAN_DISABLED_EVENT_ID,
      CLIENT_CHANGE_EVENT_ID,
    ]);
    expect(html).toContain('realms.policies.update');
    expect(html).toContain('ci-deployer');
    expect(html).toContain(
      escaped(en.t('admin.events.retention.admin', { days: 365 }))
    );
    expect(
      listed(await page(`/admin-events?target=${ALAN_EVENT_USER_ID}`))
    ).toEqual([ALAN_DISABLED_EVENT_ID]);
    expect(listed(await page('/admin-events?target=docs-app'))).toEqual([
      CLIENT_CHANGE_EVENT_ID,
    ]);
    expect(listed(await page(`/admin-events?actor=${ADMIN_SUBJECT}`))).toEqual([
      POLICY_CHANGE_EVENT_ID,
      ALAN_DISABLED_EVENT_ID,
    ]);
  });

  // Acceptance criteria of #706: the diff always, a secret masked; the approvals with
  // the requester, the approver and both credential ids.
  it('opens a change with its diff, the secret masked, and its approvals', async () => {
    const { page } = await signedIn();
    const html = await page(`/admin-events?event=${POLICY_CHANGE_EVENT_ID}`);
    expect(html).toContain(`data-event-drawer="${POLICY_CHANGE_EVENT_ID}"`);
    expect(html).toContain(en.t('admin.events.diff.heading'));
    expect(html).toContain('/email/smtp/host');
    expect(html).toContain('&quot;mail.example.com&quot;');
    expect(html).toContain('data-masked');
    expect(html).toContain(en.t('admin.events.diff.masked'));
    expect(html).toContain(en.t('admin.events.diff.absent'));
    expect(html).toContain(en.t('admin.events.approvals.requester'));
    expect(html).toContain(
      escaped(en.t('admin.events.approvals.own', { number: 1 }))
    );
    expect(html).toContain(
      en.t('admin.events.approvals.approval', { number: 2 })
    );
    expect(html).toContain(ADMIN_PASSKEY_ID);
    expect(html).toContain(SECOND_ADMIN_PASSKEY_ID);
    expect(html).toContain(ADMIN_SUBJECT);
  });

  it('opens an admin event that names a subject as its target, with no diff', async () => {
    const { page } = await signedIn();
    const html = await page(`/admin-events?event=${ALAN_DISABLED_EVENT_ID}`);
    expect(html).toContain('Account disabled');
    expect(html).toContain(ALAN_EVENT_USER_ID);
    expect(html).not.toContain(en.t('admin.events.diff.heading'));
  });

  // The admin log is append-only (ADR-019 Decision 7): the viewers offer no change.
  it('offers no way to change or delete an event', async () => {
    const { page } = await signedIn();
    for (const path of [
      '/admin-events',
      `/admin-events?event=${POLICY_CHANGE_EVENT_ID}`,
      '/user-events',
      `/user-events?event=${GRACE_SIGNED_IN_EVENT_ID}`,
    ]) {
      const html = await page(path);
      // The one form that posts is the shell's sign-out.
      expect(html.match(/method="post"/g), path).toHaveLength(1);
      expect(html, path).toContain('action="/auth/logout"');
      expect(html, path).not.toMatch(/>Delete</);
    }
  });
});

describe('what the event viewers load', () => {
  it('takes each viewer’s own filters, as typed, and marks those the admin API refuses', () => {
    const params = new URLSearchParams({
      user: ' grace ',
      client: 'notes-app',
      ip: '2001:db8::5',
      actor: 'an-admin',
      type: 'urn:qauth:event:user.signed_in:v1-rc.0',
      from: '2026-12-01',
      to: '2026-12-02',
    });
    expect(filtersOf('user', params)).toEqual({
      filters: {
        user: 'grace',
        client: 'notes-app',
        ip: '2001:db8::5',
        type: 'urn:qauth:event:user.signed_in:v1-rc.0',
        from: '2026-12-01',
        to: '2026-12-02',
      },
      invalid: [],
    });
    expect(filtersOf('admin', params).filters).toEqual({
      actor: 'an-admin',
      type: 'urn:qauth:event:user.signed_in:v1-rc.0',
      from: '2026-12-01',
      to: '2026-12-02',
    });
    expect(
      filtersOf(
        'user',
        new URLSearchParams({
          ip: 'local host',
          type: 'signed_in',
          from: '2026-02-30',
        })
      ).invalid
    ).toEqual(['ip', 'type', 'from']);
    expect(
      filtersOf(
        'admin',
        new URLSearchParams({ from: '2026-12-02', to: '2026-12-01' })
      ).invalid
    ).toEqual(['to']);
  });

  it('refuses exactly the addresses, types and days the admin API refuses', () => {
    const ipAccepted = (ip: string) =>
      filtersOf('user', new URLSearchParams({ ip })).invalid.length === 0;
    for (const ip of [
      '203.0.113.7',
      '2001:DB8::5',
      '::1',
      '::ffff:203.0.113.7',
      '::ffff:cb00:7107',
      '0:0:0:0:0:ffff:203.0.113.7',
    ]) {
      expect(ipAccepted(ip), ip).toBe(true);
    }
    for (const ip of [
      '10.0.0',
      '010.0.0.1',
      '1.2.3.4.5',
      '256.0.0.1',
      'abc:',
      'fe80::1%eth0',
    ]) {
      expect(ipAccepted(ip), ip).toBe(false);
    }
    const typeAccepted = (type: string) =>
      filtersOf('user', new URLSearchParams({ type })).invalid.length === 0;
    expect(typeAccepted('urn:qauth:event:user.signed_in:v1-rc.0')).toBe(true);
    expect(typeAccepted('urn:qauth:event:user.signed_in:v1-rc.01')).toBe(false);
    expect(typeAccepted('urn:qauth:event:user.signed_in:v01')).toBe(false);
    // The day after the last "to" day must still be a time the admin API reads.
    expect(
      filtersOf('user', new URLSearchParams({ to: '9999-12-30' })).invalid
    ).toEqual([]);
    expect(
      filtersOf('user', new URLSearchParams({ to: '9999-12-31' })).invalid
    ).toEqual(['to']);
  });

  it('asks the admin API for the category, the filters, and a range of whole days in UTC', () => {
    expect(
      eventQueryOf('user', {
        user: 'grace',
        client: 'notes-app',
        ip: '203.0.113.7',
        type: 'urn:qauth:event:user.signed_in:v1-rc.0',
        from: '2026-12-01',
        to: '2026-12-31',
      })
    ).toEqual({
      category: 'user',
      subject: 'grace',
      client: 'notes-app',
      ip: '203.0.113.7',
      type: ['urn:qauth:event:user.signed_in:v1-rc.0'],
      from: '2026-12-01T00:00:00.000Z',
      to: '2027-01-01T00:00:00.000Z',
    });
    expect(
      eventQueryOf('admin', { actor: 'an-admin', target: 'docs-app' })
    ).toEqual({
      category: 'admin',
      actor: 'an-admin',
      target: 'docs-app',
    });
    // A user's id pasted in upper case reads as events record it; a client id keeps its case,
    // and so do the actor and the target, which may name a client.
    const id = 'E1000000-0000-4000-8000-00000000000A';
    expect(eventQueryOf('user', { user: id, client: 'Notes-App' })).toEqual({
      category: 'user',
      subject: id.toLowerCase(),
      client: 'Notes-App',
    });
    expect(eventQueryOf('admin', { actor: id, target: id })).toEqual({
      category: 'admin',
      actor: id,
      target: id,
    });
  });

  const event = (n: number): AdminSchemas.AdminEvent => ({ id: `event-${n}` });

  it('reads on while a filtered call comes back short, asking only for what the page lacks', async () => {
    const asked: { limit?: number; cursor?: string }[] = [];
    const answers = [
      // A stretch the filters do not match: an empty answer before the page holds an event.
      { items: [], nextCursor: 'c1' },
      {
        items: Array.from({ length: 21 }, (_, n) => event(n + 1)),
        nextCursor: 'c2',
      },
      {
        items: Array.from({ length: EVENTS_PAGE_SIZE - 21 }, (_, n) =>
          event(n + 22)
        ),
        nextCursor: 'c3',
      },
    ];
    const page = await readEventPage(
      async (query) => {
        asked.push({ limit: query.limit, cursor: query.cursor });
        return answers[asked.length - 1] as (typeof answers)[number];
      },
      { category: 'user' },
      undefined
    );
    expect(asked).toEqual([
      { limit: EVENTS_PAGE_SIZE, cursor: undefined },
      { limit: EVENTS_PAGE_SIZE, cursor: 'c1' },
      { limit: EVENTS_PAGE_SIZE - 21, cursor: 'c2' },
    ]);
    expect(asked.length).toBeLessThanOrEqual(EVENT_READS_MAX);
    expect(page.events).toHaveLength(EVENTS_PAGE_SIZE);
    expect(page.nextCursor).toBe('c3');
  });

  it('stops at the first empty answer once the page holds an event: the next page reads on', async () => {
    let calls = 0;
    const page = await readEventPage(
      async () => {
        calls += 1;
        return {
          items: calls === 1 ? [event(1), event(2)] : [],
          nextCursor: `c${calls}`,
        };
      },
      { category: 'admin' },
      undefined
    );
    expect(calls).toBe(2);
    expect(page).toEqual({ events: [event(1), event(2)], nextCursor: 'c2' });
  });

  it('stops where the cursor no longer moves, and after a bounded number of calls', async () => {
    let calls = 0;
    const end = await readEventPage(
      async (query) => {
        calls += 1;
        return {
          items: calls === 1 ? [event(1)] : [],
          nextCursor: query.cursor ?? 'c1',
        };
      },
      { category: 'admin' },
      undefined
    );
    expect(end).toEqual({ events: [event(1)], nextCursor: null });
    expect(calls).toBe(2);

    calls = 0;
    const busy = await readEventPage(
      async () => {
        calls += 1;
        return { items: [], nextCursor: `c${calls}` };
      },
      { category: 'user' },
      'c0'
    );
    expect(calls).toBe(EVENT_READS_MAX);
    expect(busy).toEqual({ events: [], nextCursor: `c${EVENT_READS_MAX}` });
  });

  it('shows of an event only members of the shape it expects', () => {
    expect(shownEventOf({ id: 'x', type: 't' })).toBeNull();
    expect(
      shownEventOf({
        id: 'x',
        type: 't',
        time: '2026-12-01T00:00:00Z',
        category: 'system',
      })
    ).toBeNull();
    const shown = shownEventOf({
      id: 'x',
      type: 'urn:qauth:event:admin.change_applied:v1-rc.0',
      time: '2026-12-01T00:00:00Z',
      category: 'admin',
      actor: { type: 'user', id: 'requester' },
      request: { ip: 42 },
      data: {
        operation: 'clients.update',
        target: { type: 'client', id: 'docs-app' },
        diff: [
          { path: '/name', before: 'Docs', after: 'Docs app' },
          { path: '/secret', before: '***', after: '***' },
          { path: '/added', after: { a: 1 } },
          { before: 'no path' },
        ],
        approvals: [
          {
            approverId: 'requester',
            credentialId: 'own-passkey',
            approverCreatedBy: { type: 'system' },
          },
          { approverId: 'second', credentialId: 'their-passkey' },
          { approverId: 'no-credential' },
        ],
      },
    });
    expect(shown).toMatchObject({
      ip: null,
      operation: 'clients.update',
      target: { type: 'client', id: 'docs-app' },
      diff: [
        {
          path: '/name',
          before: { text: '"Docs"', masked: false },
          after: { text: '"Docs app"', masked: false },
        },
        {
          path: '/secret',
          before: { text: '***', masked: true },
          after: { text: '***', masked: true },
        },
        {
          path: '/added',
          before: null,
          after: { text: '{"a":1}', masked: false },
        },
      ],
      approvals: [
        {
          approverId: 'requester',
          credentialId: 'own-passkey',
          approverCreatedBy: { type: 'system', id: null },
          requester: true,
        },
        {
          approverId: 'second',
          credentialId: 'their-passkey',
          requester: false,
        },
      ],
    });
  });
});
