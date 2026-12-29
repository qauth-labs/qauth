import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import { csrfValue } from './server/csrf';
import { COMPROMISED_KEY_ID } from './testing/fake-keys';
import {
  EMPTY_REALM_ID,
  OPERATOR_REALM_ID,
  TENANT_REALM_ID,
} from './testing/fake-operator-realm';
import {
  ENDED_SESSION_IDS,
  RETIREMENT_SIGN_OUT_ID,
  RUNNING_SIGN_OUT_ID,
} from './testing/fake-realm-sessions';
import {
  ANNIE_SESSION_ID,
  CHRISTINE_SESSION_ID,
  GRACE_LOGOUT_SESSION_ID,
  GRACE_SESSION_ID,
  GRACE_USER_ID,
} from './testing/fake-users';
import { CONSOLE_ORIGIN } from './testing/render';
import { createSignedInApp, TEST_SESSION_SECRET } from './testing/signed-in';

/**
 * THE REALM SESSIONS SCREEN (#1510, ADR-020 Appendix "Active sessions"),
 * signed in to the fake operator realm: the live sessions, the ended ones with
 * where each back-channel logout stands, the sign-out of the whole realm, a
 * security operation that runs only once approved, and its progress.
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
  const csrf = csrfValue(
    TEST_SESSION_SECRET,
    setup.browser.cookies.get('__Host-qauth-session') ?? ''
  );
  const post = async (body: Record<string, unknown>) => {
    const response = await setup.browser.fetch('/actions/step-up', {
      method: 'POST',
      headers: { origin: CONSOLE_ORIGIN, 'content-type': 'application/json' },
      body: JSON.stringify({ csrf, returnTo: '/sessions', ...body }),
    });
    return (await response.json()) as Record<string, unknown>;
  };
  const page = async (path: string) => (await setup.browser.fetch(path)).text();
  /** Sign `realmId` out with `body`, approved: the record of the sign-out. */
  const signOut = async (realmId: string, body: Record<string, unknown>) => {
    const started = await post({
      action: 'start',
      operation: 'realms.sessions.revokeAll',
      request: { path: { realmId }, body },
    });
    expect(started).toMatchObject({
      kind: 'approval',
      approval: { title: 'Sign a whole realm out' },
    });
    const approvalId = (started['approval'] as { approvalId: string })
      .approvalId;
    setup.realm.decide(approvalId, 'approved');
    const done = await post({ action: 'continue', approvalId });
    expect(done).toMatchObject({ kind: 'done', status: 202 });
    return done['data'] as { id: string; total: number };
  };
  return { ...setup, post, page, signOut };
}

describe('the live sessions', () => {
  it('are listed with whose each is and the apps it signed in to', async () => {
    const { page } = await signedIn();
    const html = await page('/sessions');
    expect(html).toContain(
      `data-session="${GRACE_SESSION_ID}" data-state="live"`
    );
    expect(html).toContain(
      `data-session="${GRACE_LOGOUT_SESSION_ID}" data-state="live"`
    );
    expect(html).toContain(`href="/users/${GRACE_USER_ID}?tab=sessions"`);
    expect(html).toContain('Grace Hopper');
    // A client nothing verified is never shown by the name it declared.
    expect(html).toContain('data-client="notes"');
    expect(html).toContain(en.t('admin.users.client.unverified'));
    // Another realm's sessions are not here, and no session shows an address or a browser.
    expect(html).not.toContain(ANNIE_SESSION_ID);
    expect(html).not.toContain('192.0.2.10');
    expect(html).not.toContain('Mozilla/5.0');
  });

  it('are none in a realm no one is signed in to', async () => {
    const { page } = await signedIn();
    const html = await page(`/sessions?realm=${EMPTY_REALM_ID}`);
    expect(html).toContain(en.t('admin.realm-sessions.empty.live'));
    expect(
      await page(`/sessions?realm=${EMPTY_REALM_ID}&state=ended`)
    ).toContain(en.t('admin.realm-sessions.empty.ended'));
  });
});

describe('the ended sessions', () => {
  it('say why each ended and where its back-channel logouts stand', async () => {
    const { page } = await signedIn();
    const html = await page('/sessions?state=ended');
    const itemOf = (id: string) =>
      new RegExp(
        `data-session="${id}"(.*?)(?=data-session=|</main>)`,
        's'
      ).exec(html)?.[1] ?? '';
    const pending = itemOf(ENDED_SESSION_IDS.pending);
    expect(pending).toContain('data-end-reason="admin"');
    expect(pending).toContain('data-client="notes" data-delivery="delivered"');
    expect(pending).toContain('data-client="mail" data-delivery="pending"');
    expect(pending).toContain(
      en.t('admin.realm-sessions.delivery.pending-next', {
        attempts: 2,
        time: 'November 19, 2026 at 5:00 PM',
      })
    );
    expect(pending).toContain(
      en.t('admin.realm-sessions.delivery.status-code', { status: '503' })
    );
    const failed = itemOf(ENDED_SESSION_IDS.failed);
    expect(failed).toContain('data-end-reason="key_retired"');
    expect(failed).toContain('data-delivery="failed"');
    expect(failed).toContain(
      en.t('admin.realm-sessions.delivery.error', { error: 'timeout' })
    );
    expect(itemOf(ENDED_SESSION_IDS.none)).toContain(
      en.t('admin.realm-sessions.delivery.none')
    );
    // The sign-out is on the Live tab alone.
    expect(html).not.toContain(en.t('admin.realm-sessions.sign-out.open'));
  });
});

describe('the sign-out of the realm', () => {
  it('ends every session once approved, and shows how far it is', async () => {
    const { page, signOut } = await signedIn();
    const { id, total } = await signOut(OPERATOR_REALM_ID, {});
    expect(total).toBe(2);
    const html = await page(`/sessions?revocation=${id}`);
    expect(html).toContain(
      `data-sign-out="${id}" data-sign-out-state="completed"`
    );
    expect(html).toContain(en.t('admin.realm-sessions.empty.live'));
    const ended = await page('/sessions?state=ended');
    expect(ended).toContain(
      `data-session="${GRACE_SESSION_ID}" data-state="ended"`
    );
    expect(ended).toContain('data-client="notes" data-delivery="queued"');
  });

  it('ends only what was used since the time it is given', async () => {
    const { page, signOut } = await signedIn();
    await signOut(TENANT_REALM_ID, { activeSince: '2026-11-22T00:00:00.000Z' });
    const html = await page(`/sessions?realm=${TENANT_REALM_ID}`);
    expect(html).toContain(`data-session="${ANNIE_SESSION_ID}"`);
    expect(html).not.toContain(`data-session="${CHRISTINE_SESSION_ID}"`);
  });

  it('warns the admin of the realm they signed in to', async () => {
    const { page } = await signedIn();
    const own = escaped(en.t('admin.realm-sessions.sign-out.own-realm'));
    expect(await page('/sessions')).toContain(own);
    expect(await page(`/sessions?realm=${TENANT_REALM_ID}`)).not.toContain(own);
  });

  it('shows one that goes on with its progress, and one a key’s retirement started', async () => {
    const { page } = await signedIn();
    const running = await page(`/sessions?revocation=${RUNNING_SIGN_OUT_ID}`);
    expect(running).toContain('data-sign-out-state="running"');
    expect(running).toMatch(
      /<progress[^>]*value="300"[^>]*max="1200"|max="1200"[^>]*value="300"/
    );
    expect(running).toContain(en.t('admin.realm-sessions.progress.read-again'));
    const retirement = await page(
      `/sessions?revocation=${RETIREMENT_SIGN_OUT_ID}`
    );
    expect(retirement).toContain('data-sign-out-state="completed"');
    expect(retirement).toContain(`href="/keys/${COMPROMISED_KEY_ID}"`);
  });

  it('does not find an unknown sign-out, or another realm’s, and still lists the sessions', async () => {
    const { page } = await signedIn();
    const unknown = await page(
      '/sessions?revocation=f3000000-0000-4000-8000-0000000000ff'
    );
    expect(unknown).toContain(en.t('admin.realm-sessions.progress.not-found'));
    expect(unknown).toContain(`data-session="${GRACE_SESSION_ID}"`);
    expect(
      await page(
        `/sessions?realm=${TENANT_REALM_ID}&revocation=${RUNNING_SIGN_OUT_ID}`
      )
    ).toContain(en.t('admin.realm-sessions.progress.not-found'));
  });
});
