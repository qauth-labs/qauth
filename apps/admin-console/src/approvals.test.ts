import type { AdminClient, AdminSchemas } from '@qauth-labs/admin';
import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import { ruleMovedSince, setChangeNeeds } from './components/approvals';
import {
  approvalLinkOf,
  loadApproverCount,
  statusOf,
  tabOf,
} from './server/approvals';
import { csrfValue } from './server/csrf';
import {
  ADMIN_SUBJECT,
  CI_SERVICE_ACCOUNT_USER,
  OPERATOR_REALM_ID,
  SERVICE_ACCOUNT_IMPORT_APPROVAL_ID,
  TENANT_REALM_ID,
} from './testing/fake-operator-realm';
import { readPage } from './testing/page-code';
import { CONSOLE_ORIGIN, NONCE } from './testing/render';
import {
  createSignedInApp,
  TEST_ISSUER,
  TEST_SESSION_SECRET,
} from './testing/signed-in';

/**
 * THE APPROVALS INBOX AND THE TWO-ADMIN RULE (#680), signed in to the fake
 * operator realm: the approvals page's two tabs as the server renders them,
 * with each request's rendered operation, its requester's note as quoted
 * text, and why the admin may not approve it; withdrawing a request through
 * the step-up function; and the two-admin rule page, whose changes the admin
 * API previews as one admin's or two.
 */

vi.mock('./styles/stylesheet', () => ({
  STYLESHEET_URL: '/assets/app-T3sTHa5h.css',
}));

const en = translatorFor('en');

/** The session cookie's name: `__Host-` on an https origin. */
const SESSION_COOKIE = '__Host-qauth-session';

/** `text` as the server renderer writes it into a page. */
const escaped = (text: string) =>
  text
    .replaceAll('&', '&amp;')
    .replaceAll("'", '&#x27;')
    .replaceAll('"', '&quot;');

/** The requests the fake realm files before the run. */
const SEEDED = {
  /** Another admin's passkey removal, which the signed-in admin may approve; its note is markup. */
  waiting: 'e6000000-0000-4000-8000-000000000001',
  /** Another admin's, filed in the week after the signed-in admin was granted their role. */
  recent: 'e6000000-0000-4000-8000-000000000002',
  /** Another admin's, whose every passkey the signed-in admin holds is the requester's. */
  passkey: 'e6000000-0000-4000-8000-000000000003',
  /** The signed-in admin's own, pending, with one approval of two. */
  own: 'e6000000-0000-4000-8000-000000000004',
  /** The signed-in admin's own, approved and run. */
  used: 'e6000000-0000-4000-8000-000000000005',
  /** A realm-file import the service account `ci-deployer` filed from CI (#707), the newest. */
  serviceImport: SERVICE_ACCOUNT_IMPORT_APPROVAL_ID,
} as const;

/** The operations a server-rendered list of checkboxes has checked, in its order. */
const checkedOperations = (html: string) => {
  const checked = new Set(
    [
      ...html.matchAll(/<input id="([^"]+)" type="checkbox"[^>]* checked=""/g),
    ].map((match) => match[1])
  );
  return [
    ...html.matchAll(/<label for="([^"]+)"[^>]*><code[^>]*>([^<]+)<\/code>/g),
  ]
    .filter((match) => checked.has(match[1]))
    .map((match) => match[2]);
};

/** The approval request cards a page shows, by id, in its order. */
const cards = (html: string) =>
  [...html.matchAll(/data-approval="([^"]+)"/g)].map((match) => match[1]);

async function signedIn(options: Parameters<typeof createSignedInApp>[0] = {}) {
  const setup = await createSignedInApp(options);
  await setup.browser.signIn();
  const csrf = csrfValue(
    TEST_SESSION_SECRET,
    setup.browser.cookies.get(SESSION_COOKIE) ?? ''
  );
  const post = async (body: Record<string, unknown>) => {
    const response = await setup.browser.fetch('/actions/step-up', {
      method: 'POST',
      headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
      body: JSON.stringify({ csrf, returnTo: '/approvals', ...body }),
    });
    return {
      status: response.status,
      body: (await response.json()) as Record<string, unknown>,
    };
  };
  /** Start `operation`, approve its approval as the approval page would, and run it. */
  const runApproved = async (
    operation: string,
    request: Record<string, unknown>
  ) => {
    const started = await post({ action: 'start', operation, request });
    expect(started.body['kind'], JSON.stringify(started.body)).toBe('approval');
    const approvalId = (started.body['approval'] as { approvalId: string })
      .approvalId;
    setup.realm.decide(approvalId, 'approved');
    return (await post({ action: 'continue', approvalId })).body;
  };
  const page = async (path: string) => (await setup.browser.fetch(path)).text();
  return { ...setup, csrf, post, runApproved, page };
}

describe('the approvals page', () => {
  it('opens on the admin’s own requests, each with its status, approvals and why they cannot approve it', async () => {
    const { page } = await signedIn();
    const html = await page('/approvals');
    expect(html).toContain('<title>Approvals · Admin console</title>');
    expect(html).toMatch(
      /<a href="\/approvals" aria-current="page">Approvals<\/a>/
    );
    // The tabs, the admin's own requests current.
    expect(html).toMatch(
      /<a href="\/approvals" aria-current="page"[^>]*>My requests<\/a>/
    );
    expect(html).toMatch(
      /<a href="\/approvals\?tab=waiting"[^>]*>Waiting for me<\/a>/
    );
    // Their own requests, newest first, and no one else's.
    expect(cards(html)).toEqual([SEEDED.own, SEEDED.used]);
    expect(html).toContain(`${ADMIN_SUBJECT} ${en.t('admin.admins.you')}`);
    expect(html).toContain(
      en.t('admin.approvals.count', { given: 1, required: 2 })
    );
    expect(html).toContain(
      escaped(en.t('admin.approvals.refusal.own-request'))
    );
    expect(html).toContain(en.t('admin.approvals.status.pending'));
    expect(html).toContain(en.t('admin.approvals.status.consumed'));
    // Each is shown in UTC; the used one by when it ran.
    expect(html).toContain('December 2, 2026 at 10:00 AM (UTC)');
    expect(html).toContain(en.t('admin.approvals.field.used'));
    // The requester withdraws the pending one alone; no one approves their own.
    expect(html).toContain(
      escaped(
        en.t('admin.approvals.cancel.label', {
          operation: 'Change the realm policies',
        })
      )
    );
    expect(html.match(/aria-label="Withdraw the request/g)).toHaveLength(1);
    expect(html).not.toContain(en.t('admin.approvals.approve'));
    // A closed request no longer carries its rendered operation.
    expect(html).toContain(en.t('admin.approvals.details.closed'));
  });

  it('keeps the admin’s own requests of the status the filter names', async () => {
    const { page } = await signedIn();
    const html = await page('/approvals?status=consumed');
    expect(cards(html)).toEqual([SEEDED.used]);
    expect(html).toMatch(/<option value="consumed" selected="">/);
    expect(cards(await page('/approvals?status=denied'))).toEqual([]);
    expect(await page('/approvals?status=denied')).toContain(
      en.t('admin.approvals.none.mine-status')
    );
    // A status the admin API does not hold is no filter.
    expect(cards(await page('/approvals?status=bogus'))).toEqual([
      SEEDED.own,
      SEEDED.used,
    ]);
  });

  it('lists on Waiting for me the requests the admin may approve, linking each to its approval page', async () => {
    const { page } = await signedIn();
    const html = await page('/approvals?tab=waiting');
    expect(html).toMatch(
      /<a href="\/approvals\?tab=waiting" aria-current="page"/
    );
    const [serviceImport, waiting, ...blocked] = cards(html);
    // A service account's request, filed from CI, waits for a person's approval like any other,
    // its requester marked as a service account (#707).
    expect(serviceImport).toBe(SEEDED.serviceImport);
    expect(html).toContain('Apply a realm-file import');
    expect(html).toContain(
      `${CI_SERVICE_ACCOUNT_USER} ${en.t('admin.approvals.service-account')}`
    );
    expect(waiting).toBe(SEEDED.waiting);
    expect(html).toContain(
      `data-approval="${SEEDED.waiting}" data-status="pending" data-standing="may-approve"`
    );
    expect(html).toContain(en.t('admin.approvals.may-approve'));
    // Approve opens the ceremony app's approval page, in a new tab.
    const approve = html
      .match(new RegExp(`<a [^>]*>${en.t('admin.approvals.approve')}</a>`, 'g'))
      ?.find((link) => link.includes(SEEDED.waiting));
    expect(approve).toContain(
      `href="${TEST_ISSUER}/approvals/${OPERATOR_REALM_ID}/${SEEDED.waiting}"`
    );
    expect(approve).toContain('target="_blank"');
    expect(approve).toContain('rel="noopener noreferrer"');
    // The operation as the admin API rendered it: its title, then each line, typed.
    expect(html).toContain('Remove a passkey');
    expect(html).toMatch(
      /<th scope="row"[^>]*>Account<\/th><td[^>]*>8e9f0a1b-2c3d-4e4f-8a5b-6c7d8e9f0a1b<\/td>/
    );
    expect(html).toMatch(
      /<th scope="row"[^>]*>Passkey<\/th><td[^>]*>7d5e6f7a-8b9c-4d0e-8f1a-3b4c5d6e7f80<\/td>/
    );
    // The requester's note is quoted text, never markup.
    expect(html).toContain(
      'Lost the &lt;b&gt;security key&lt;/b&gt; on the train'
    );
    expect(html).not.toContain('<b>security key</b>');
    expect(html).toMatch(
      /<blockquote data-note="true"[^>]*>Lost the &lt;b&gt;/
    );
    // Beneath, the other admins' requests the two-admin rule keeps them from approving, with why.
    expect(blocked).toEqual([SEEDED.passkey, SEEDED.recent]);
    expect(html).toContain(en.t('admin.approvals.blocked.heading'));
    expect(html).toContain(
      `data-approval="${SEEDED.recent}" data-status="pending" data-standing="recent_change"`
    );
    expect(html).toContain(
      escaped(en.t('admin.approvals.refusal.recent-change'))
    );
    expect(html).toContain(
      escaped(en.t('admin.approvals.refusal.requester-passkey'))
    );
    // Their own requests are not waiting for them.
    expect(html).not.toContain(`data-approval="${SEEDED.own}"`);
    expect(html.match(/>Approve on the approval page<\/a>/g)).toHaveLength(2);
  });

  it('warns that fewer than two admins can approve, with the break-glass runbook', async () => {
    const { page, realm } = await signedIn();
    // The operator realm: the second security admin approves only from 2030.
    const html = await page('/approvals');
    expect(html).toContain('data-approvers="1"');
    expect(html).toContain(en.t('admin.approvers.title'));
    expect(html).toContain(
      escaped(en.t('admin.approvers.few', { count: 1, realm: 'Operator' }))
    );
    expect(html).toContain(
      'href="https://docs.qauth.dev/operate/break-glass/"'
    );
    // A role that cannot read the admins: the console says it cannot count them.
    realm.failAdminApi('the role lacks admins.read', {
      route: 'GET admins',
      status: 403,
      code: 'forbidden',
    });
    const unknown = await page('/approvals');
    expect(unknown).toContain('data-approvers="unknown"');
    expect(unknown).toContain(escaped(en.t('admin.approvers.unknown')));
    expect(cards(unknown)).toEqual([SEEDED.own, SEEDED.used]);
  });

  it('shows another realm’s requests when that realm is picked, and keeps the realm in its links', async () => {
    const { page } = await signedIn();
    const html = await page(`/approvals?realm=${TENANT_REALM_ID}`);
    expect(cards(html)).toEqual([]);
    expect(html).toContain(en.t('admin.approvals.none.mine'));
    expect(html).toContain(
      `href="/approvals?realm=${TENANT_REALM_ID}&amp;tab=waiting"`
    );
    expect(html).toContain(
      `<input type="hidden" name="realm" value="${TENANT_REALM_ID}"/>`
    );
  });

  it('says so when the admin API refuses or fails the list', async () => {
    const { page, realm } = await signedIn();
    realm.failAdminApi('the role lacks approvals.read', {
      route: 'GET approvals',
      status: 403,
      code: 'forbidden',
    });
    expect(await page('/approvals')).toContain(
      escaped(en.t('admin.approvals.refused'))
    );
    realm.failAdminApi('the database is down', {
      route: 'GET approvals',
      status: 500,
    });
    const failed = await page('/approvals?tab=waiting');
    expect(failed).toContain(en.t('admin.administration.failed'));
    expect(failed).not.toContain('the database is down');
  });
});

describe('withdrawing a request', () => {
  const cancel = (approvalId: string, version: string) => ({
    path: { realmId: OPERATOR_REALM_ID, approvalId },
    headers: { 'if-match': version },
  });

  it('withdraws the admin’s own pending request at the version the list read, and no other', async () => {
    const { post, page } = await signedIn();
    // A version the request has moved on from is refused, not applied.
    expect(
      (
        await post({
          action: 'start',
          operation: 'approvals.cancel',
          request: cancel(SEEDED.own, '"pending.0"'),
        })
      ).body
    ).toMatchObject({ kind: 'refused', status: 412 });
    // It needs no approval of its own.
    const done = await post({
      action: 'start',
      operation: 'approvals.cancel',
      request: cancel(SEEDED.own, '"pending.1"'),
    });
    expect(done.body).toMatchObject({ kind: 'done', status: 200 });
    expect(cards(await page('/approvals?status=cancelled'))).toEqual([
      SEEDED.own,
    ]);
    // Withdrawn once, it is withdrawn: a second try names a version it no longer has.
    expect(
      (
        await post({
          action: 'start',
          operation: 'approvals.cancel',
          request: cancel(SEEDED.own, '"pending.1"'),
        })
      ).body
    ).toMatchObject({ kind: 'refused', status: 412 });
  });

  it('refuses to withdraw another admin’s request', async () => {
    const { post, page } = await signedIn();
    expect(
      (
        await post({
          action: 'start',
          operation: 'approvals.cancel',
          request: cancel(SEEDED.waiting, '"pending.1"'),
        })
      ).body
    ).toMatchObject({ kind: 'refused', status: 403 });
    expect(cards(await page('/approvals?tab=waiting'))).toContain(
      SEEDED.waiting
    );
  });

  it('asks the admin to sign in again when their sign-in is older than five minutes', async () => {
    const { post, realm } = await signedIn();
    realm.ageSignIn(600);
    expect(
      (
        await post({
          action: 'start',
          operation: 'approvals.cancel',
          request: cancel(SEEDED.own, '"pending.1"'),
        })
      ).body
    ).toMatchObject({ kind: 'signInAgain' });
  });
});

describe('the two-admin rule page', () => {
  const update = (twoAdminMandatoryOperations: string[]) => ({
    path: { realmId: OPERATOR_REALM_ID },
    body: { admin: { twoAdminMandatoryOperations } },
  });

  it('shows the realm’s mandatory set, its explanation and docs, and every security operation to pick from', async () => {
    const { page } = await signedIn();
    const html = await page('/two-admin');
    expect(html).toContain('<title>Two-admin rule · Admin console</title>');
    expect(html).toMatch(
      /<a href="\/two-admin" aria-current="page">Two-admin rule<\/a>/
    );
    expect(html).toContain(
      'data-mandatory="users.passkeys.delete users.totp.delete"'
    );
    expect(html).toContain(
      'The admin operations that need a second admin approval in this realm, by operation id.'
    );
    expect(html).toContain(
      'href="https://docs.qauth.dev/reference/realm-policies/#admin"'
    );
    expect(checkedOperations(html)).toEqual([
      'users.passkeys.delete',
      'users.totp.delete',
    ]);
    for (const operation of [
      'realms.policies.update',
      'admins.create',
      'adminGrants.delete',
    ]) {
      expect(html).toContain(`data-operation="${operation}"`);
    }
    expect(html).toContain('data-needs="none"');
    expect(html).toContain(escaped(en.t('admin.two-admin.rule')));
    // The rule's realm has one admin who approves now.
    expect(html).toContain('data-approvers="1"');
  });

  it('shows an empty set as none, on a realm that makes no operation two-admin', async () => {
    const { page } = await signedIn();
    const html = await page(`/two-admin?realm=${TENANT_REALM_ID}`);
    expect(html).toContain('data-mandatory=""');
    expect(html).toContain(`>${en.t('admin.two-admin.none')}</output>`);
    expect(checkedOperations(html)).toEqual([]);
  });

  it('previews an addition as one admin’s and a removal as a second admin’s too, and saves at the ETag read', async () => {
    const { post, runApproved, page } = await signedIn();
    const added = await post({
      action: 'preview',
      operation: 'realms.policies.update',
      request: update([
        'users.passkeys.delete',
        'users.totp.delete',
        'realms.delete',
      ]),
    });
    expect(added.body).toMatchObject({
      kind: 'preview',
      preview: {
        twoAdmin: 'recommended',
        changes: [
          {
            path: 'admin.twoAdminMandatoryOperations',
            direction: 'tightening',
          },
        ],
      },
    });
    const removed = await post({
      action: 'preview',
      operation: 'realms.policies.update',
      request: update(['users.passkeys.delete']),
    });
    expect(removed.body).toMatchObject({
      kind: 'preview',
      preview: {
        twoAdmin: 'mandatory',
        changes: [
          { path: 'admin.twoAdminMandatoryOperations', direction: 'loosening' },
        ],
      },
    });
    const etag = (added.body['preview'] as { etag: string }).etag;
    expect(
      await runApproved('realms.policies.update', {
        ...update([
          'users.passkeys.delete',
          'users.totp.delete',
          'realms.delete',
        ]),
        headers: { 'if-match': etag },
      })
    ).toMatchObject({ kind: 'done', status: 200 });
    expect(await page('/two-admin')).toContain(
      'data-mandatory="users.passkeys.delete users.totp.delete realms.delete"'
    );
    // The realm moved on: a save against the old preview is refused.
    expect(
      await runApproved('realms.policies.update', {
        ...update([]),
        headers: { 'if-match': etag },
      })
    ).toMatchObject({ kind: 'refused', status: 412 });
  });

  it('says so when the admin API refuses the security operations', async () => {
    const { page, realm } = await signedIn();
    realm.failAdminApi('the role lacks realms.read', {
      route: 'GET security-operations',
      status: 403,
      code: 'forbidden',
    });
    expect(await page('/two-admin')).toContain(
      escaped(en.t('admin.two-admin.refused'))
    );
  });
});

describe('the approvals screens', () => {
  it('are in every admin’s navigation', async () => {
    const { page } = await signedIn({ operator: false });
    const html = await page('/');
    expect(html).toContain('<a href="/approvals"');
    expect(html).toContain('<a href="/two-admin"');
  });

  it('run only scripts the answer’s nonce allows', async () => {
    const { page } = await signedIn();
    for (const path of ['/approvals', '/approvals?tab=waiting', '/two-admin']) {
      const parsed = readPage(await page(path));
      for (const script of parsed.scripts)
        expect(script.nonce, path).toBe(NONCE);
      expect(parsed.scriptAttributes).toEqual([]);
      expect(parsed.inlineStyles).toEqual([]);
    }
  });
});

describe('the approvals screens’ rules', () => {
  it('link an approval page only over https, or http on a loopback host', () => {
    expect(approvalLinkOf('https://id.example/approvals/r/a')).toBe(
      'https://id.example/approvals/r/a'
    );
    expect(approvalLinkOf('http://127.0.0.1:4452/approvals/r/a')).toBe(
      'http://127.0.0.1:4452/approvals/r/a'
    );
    expect(approvalLinkOf('http://id.example/approvals/r/a')).toBeNull();
    expect(approvalLinkOf('javascript:alert(1)')).toBeNull();
    expect(approvalLinkOf('/approvals/r/a')).toBeNull();
  });

  it('read the tab and the status from the address, and nothing else', () => {
    const at = (search: string) =>
      new URL(`https://console.example/approvals${search}`);
    expect(tabOf(at(''))).toBe('mine');
    expect(tabOf(at('?tab=waiting'))).toBe('waiting');
    expect(tabOf(at('?tab=other'))).toBe('mine');
    expect(statusOf(at('?status=expired'))).toBe('expired');
    expect(statusOf(at('?status=toString'))).toBeNull();
  });

  it('count an operator-realm admin on another realm only through a grant there whose role approves, and only one with a credential', async () => {
    const OPERATOR = {
      id: 'op',
      name: 'Operator',
      issuer: null,
      operator: true,
      sandboxOf: null,
    };
    const ACME = {
      id: 'acme',
      name: 'Acme',
      issuer: null,
      operator: false,
      sandboxOf: null,
    };
    const grant = (builtIn: string, targetRealmId: string | null) => ({
      id: `${builtIn}-${targetRealmId}`,
      role: { builtIn },
      targetRealmId,
      createdAt: '2026-11-01T00:00:00.000Z',
    });
    const account = (
      id: string,
      grants: ReturnType<typeof grant>[],
      approvesFrom: string | null,
      credentials = [{ id: `${id}-passkey`, type: 'webauthn' }]
    ): AdminSchemas.AdminAccount =>
      ({
        id,
        realmId: 'op',
        kind: 'person',
        enabled: true,
        createdAt: '2026-11-01T00:00:00.000Z',
        credentials,
        grants,
        approvesFrom,
      }) as AdminSchemas.AdminAccount;
    const lists: Record<string, AdminSchemas.AdminAccount[]> = {
      op: [
        // Approves on the operator realm, but on Acme holds a role that approves nothing.
        account(
          'viewer-on-acme',
          [grant('security-admin', 'op'), grant('viewer', 'acme')],
          '2026-11-08T00:00:00.000Z'
        ),
        // Approves on every realm.
        account(
          'everywhere',
          [grant('security-admin', null)],
          '2026-11-08T00:00:00.000Z'
        ),
        // Approves on every realm, but only from 2999.
        account(
          'later',
          [grant('security-admin', null)],
          '2999-01-01T00:00:00.000Z'
        ),
        // Approves on every realm by its grant and its age, but never enrolled a passkey.
        account(
          'never-enrolled',
          [grant('security-admin', null)],
          '2026-11-08T00:00:00.000Z',
          []
        ),
      ],
      acme: [],
    };
    const admin = {
      admins: {
        list: async ({ path }: { path: { realmId: string } }) => ({
          data: { items: lists[path.realmId] ?? [], nextCursor: null },
        }),
      },
    } as unknown as AdminClient;
    expect(await loadApproverCount(admin, ACME, OPERATOR)).toBe(1);
    expect(await loadApproverCount(admin, OPERATOR, OPERATOR)).toBe(2);
  });

  it('say an addition takes one admin and any removal two', () => {
    const saved = ['users.passkeys.delete'];
    expect(setChangeNeeds(saved, new Set(saved))).toBe('none');
    expect(setChangeNeeds(saved, new Set([...saved, 'realms.delete']))).toBe(
      'one'
    );
    expect(setChangeNeeds(saved, new Set(['realms.delete']))).toBe('two');
    expect(setChangeNeeds(saved, new Set())).toBe('two');
    expect(setChangeNeeds([], new Set(['realms.delete']))).toBe('one');
  });

  it('tell a rule another admin changed since the page loaded from the one the page shows', () => {
    const change = (before: unknown) => [
      { path: 'admin.twoAdminMandatoryOperations', before },
    ];
    const saved = ['users.passkeys.delete'];
    // The preview's set as stored is the page's: no other admin changed it.
    expect(
      ruleMovedSince(
        saved,
        ['users.passkeys.delete', 'realms.delete'],
        change(saved)
      )
    ).toBe(false);
    expect(ruleMovedSince([], ['realms.delete'], change(null))).toBe(false);
    // Another admin added an operation: sending the page's set would remove it.
    expect(
      ruleMovedSince(
        saved,
        ['users.passkeys.delete', 'realms.delete'],
        change(['users.passkeys.delete', 'keys.rotate'])
      )
    ).toBe(true);
    // No change of the set: what is stored is the set sent, which is not the page's.
    expect(ruleMovedSince(saved, ['realms.delete'], [])).toBe(true);
    expect(ruleMovedSince(saved, saved, [])).toBe(false);
    // A set the preview names in a shape the page does not know.
    expect(ruleMovedSince(saved, saved, change('users.passkeys.delete'))).toBe(
      true
    );
  });
});
