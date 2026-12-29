import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import { keyPath, keyRefusalOf } from './components/realm-keys';
import { csrfValue } from './server/csrf';
import { revocationIdOf } from './server/realm-keys';
import {
  ACME_TOKEN_KEY_ID,
  COMPROMISED_KEY_ID,
  COOKIE_KEY_ID,
  EVENT_KEY_ID,
  NEXT_EVENT_KEY_ID,
  RETIRED_KEY_ID,
  TOKEN_KEY_ID,
  TOKEN_KEY_PARTNER_ID,
  WEBHOOK_KEY_ID,
} from './testing/fake-keys';
import {
  OPERATOR_REALM_ID,
  TENANT_REALM_ID,
} from './testing/fake-operator-realm';
import { CONSOLE_ORIGIN } from './testing/render';
import { createSignedInApp, TEST_SESSION_SECRET } from './testing/signed-in';

/**
 * THE KEYS SCREENS (#1510, ADR-019 Decisions 7 and 9, ADR-020 Appendix
 * "Keys"), signed in to the fake operator realm: what the list and a key's
 * page show, with no private key in either, and the two operations they run
 * through the console's step-up function. Both are security operations, so
 * nothing runs before the approval, and each names the key's version.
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
      body: JSON.stringify({ csrf, returnTo: '/keys', ...body }),
    });
    return (await response.json()) as Record<string, unknown>;
  };
  const page = async (path: string) => (await setup.browser.fetch(path)).text();
  /** The key's page on `realmId`, with its version as the page holds it. */
  const keyPage = async (realmId: string, kid: string) => {
    const html = await page(
      `${keyPath(kid)}${realmId === OPERATOR_REALM_ID ? '' : `?realm=${realmId}`}`
    );
    const version = new RegExp(`key-${kid}-\\d+`).exec(html)?.[0];
    expect(version, 'the page holds the key’s version').toBeDefined();
    return { html, etag: `"${String(version)}"` };
  };
  return { ...setup, post, page, keyPage };
}

describe('the keys page', () => {
  it('lists the keys by purpose, with their state, algorithm and dates', async () => {
    const { page } = await signedIn();
    const html = await page('/keys');
    for (const purpose of [
      'token_signing',
      'event_signing',
      'cookie_hmac',
      'webhook_signing',
    ]) {
      expect(html).toContain(`data-purpose="${purpose}"`);
    }
    for (const [kid, status] of [
      [TOKEN_KEY_ID, 'active'],
      [TOKEN_KEY_PARTNER_ID, 'active'],
      [RETIRED_KEY_ID, 'retired'],
      [COMPROMISED_KEY_ID, 'compromised'],
      [EVENT_KEY_ID, 'active'],
      [NEXT_EVENT_KEY_ID, 'next'],
      [COOKIE_KEY_ID, 'active'],
      [WEBHOOK_KEY_ID, 'active'],
    ] as const) {
      expect(html).toContain(`data-key="${kid}" data-status="${status}"`);
      expect(html).toContain(`href="/keys/${kid}"`);
    }
    expect(html).toContain('ML-DSA-87, Active');
    expect(html).toContain(escaped(en.t('admin.realm-keys.rotation.none')));
  });

  it('says when each rotation is due, and names a next key that waits', async () => {
    const { page } = await signedIn();
    const html = await page('/keys');
    expect(html).toContain(
      en.t('admin.realm-keys.rotation.planned', {
        active: `${TOKEN_KEY_ID}, ${TOKEN_KEY_PARTNER_ID}`,
        published: 'January 11, 2027 at 8:00 AM',
        takesOver: 'January 18, 2027 at 8:00 AM',
      })
    );
    expect(html).toContain(
      en.t('admin.realm-keys.rotation.waiting', {
        active: EVENT_KEY_ID,
        next: NEXT_EVENT_KEY_ID,
        published: 'December 2, 2026 at 8:00 AM',
        takesOver: 'December 9, 2026 at 8:00 AM',
      })
    );
  });

  it('previews the JWKS and shows the hybrid-signing state read only', async () => {
    const { page } = await signedIn();
    const html = await page('/keys');
    const jwks = /data-jwks=""(.*?)<\/details>/s.exec(html)?.[1] ?? '';
    for (const kid of [
      TOKEN_KEY_ID,
      TOKEN_KEY_PARTNER_ID,
      EVENT_KEY_ID,
      NEXT_EVENT_KEY_ID,
    ]) {
      expect(jwks).toContain(kid);
    }
    for (const kid of [
      RETIRED_KEY_ID,
      COMPROMISED_KEY_ID,
      COOKIE_KEY_ID,
      WEBHOOK_KEY_ID,
    ]) {
      expect(jwks).not.toContain(kid);
    }
    expect(html).toContain('ecdsa-p384+ml-dsa-87+slh-dsa-sha2-128f');
    expect(html).toContain(escaped(en.t('admin.realm-keys.signing.hybrid-on')));
    // Nothing on the page sets it: the only forms are the shell's own.
    expect(html).not.toContain('name="hybrid');
  });

  it('says that the KEK is rotated by a host command and by no page', async () => {
    const { page } = await signedIn();
    const html = await page('/keys');
    expect(html).toContain(escaped(en.t('admin.realm-keys.kek.body')));
    expect(html).toContain('auth-server:keys:rewrap');
    expect(html).toContain(
      'href="https://docs.qauth.dev/operate/keys/#rotating-the-kek-auth-serverkeysrewrap"'
    );
  });
});

describe('a key’s page', () => {
  it('says before a retirement what it ends', async () => {
    const { keyPage } = await signedIn();
    const { html } = await keyPage(OPERATOR_REALM_ID, TOKEN_KEY_ID);
    expect(html).toContain('data-retirement="offered"');
    expect(html).toContain(escaped(en.t('admin.realm-keys.retire.effect')));
    // Both keys of the hybrid set go, since the moment they began to sign.
    expect(html).toContain(`${TOKEN_KEY_ID}, ${TOKEN_KEY_PARTNER_ID}`);
    expect(html).toContain('October 20, 2026 at 8:00 AM');
    expect(html).toMatch(
      new RegExp(
        `${en.t('admin.realm-keys.impact.sessions')}</dt><dd[^>]*>2</dd>`
      )
    );
    expect(html).toContain(en.t('admin.realm-keys.impact.replaced'));
  });

  it('offers a retirement of token keys alone, and a rotation of active keys a schedule rotates', async () => {
    const { keyPage } = await signedIn();
    const cookie = (await keyPage(OPERATOR_REALM_ID, COOKIE_KEY_ID)).html;
    expect(cookie).toContain(en.t('admin.realm-keys.retire.not-offered'));
    expect(cookie).toContain(en.t('admin.realm-keys.rotate.open'));
    const webhook = (await keyPage(OPERATOR_REALM_ID, WEBHOOK_KEY_ID)).html;
    expect(webhook).toContain(en.t('admin.realm-keys.rotate.unscheduled'));
    expect(webhook).not.toContain(en.t('admin.realm-keys.rotate.open'));
    const waiting = (await keyPage(OPERATOR_REALM_ID, EVENT_KEY_ID)).html;
    expect(waiting).toContain(en.t('admin.realm-keys.rotate.waiting'));
    expect(waiting).not.toContain(en.t('admin.realm-keys.rotate.open'));
    const compromised = (await keyPage(OPERATOR_REALM_ID, COMPROMISED_KEY_ID))
      .html;
    expect(compromised).toContain(en.t('admin.realm-keys.retire.already'));
    expect(compromised).toContain(en.t('admin.realm-keys.rotate.not-active'));
  });

  it('does not find an unknown key, or another realm’s', async () => {
    const { page } = await signedIn();
    for (const path of ['/keys/no-such-key', `/keys/${ACME_TOKEN_KEY_ID}`]) {
      expect(await page(path)).toContain(
        en.t('admin.realm-keys.not-found.heading')
      );
    }
  });

  it('rotates a key only once approved, against its version', async () => {
    const { post, page, keyPage, realm } = await signedIn();
    const path = { realmId: TENANT_REALM_ID, kid: ACME_TOKEN_KEY_ID };
    const { etag } = await keyPage(TENANT_REALM_ID, ACME_TOKEN_KEY_ID);
    const asked = realm.approvals().length;
    // Without the key's version it is refused at once, and no approval is asked.
    expect(
      await post({
        action: 'start',
        operation: 'keys.rotate',
        request: { path },
      })
    ).toMatchObject({ kind: 'refused', status: 428 });
    expect(realm.approvals()).toHaveLength(asked);

    const started = await post({
      action: 'start',
      operation: 'keys.rotate',
      request: { path, headers: { 'if-match': etag } },
    });
    expect(started).toMatchObject({
      kind: 'approval',
      approval: {
        title: 'Rotate a key of the realm before its rotation is due',
      },
    });
    expect(await page(`/keys?realm=${TENANT_REALM_ID}`)).not.toContain(
      'data-status="next"'
    );
    const approvalId = (started['approval'] as { approvalId: string })
      .approvalId;
    realm.decide(approvalId, 'approved');
    expect(await post({ action: 'continue', approvalId })).toMatchObject({
      kind: 'done',
      data: { purpose: 'token_signing', rotations: [{ created: true }] },
    });
    // The next key waits beside the one that goes on signing.
    const after = await page(`/keys?realm=${TENANT_REALM_ID}`);
    expect(after).toContain(
      `data-key="${ACME_TOKEN_KEY_ID}" data-status="active"`
    );
    expect(after).toContain('data-status="next"');
    // The version the first request named is gone.
    expect(
      await post({
        action: 'start',
        operation: 'keys.retire',
        request: { path, headers: { 'if-match': etag } },
      })
    ).toMatchObject({ kind: 'refused', status: 412 });
  });

  it('retires a key only once approved, and leads to the sign-out it started', async () => {
    const { post, page, keyPage, realm } = await signedIn();
    const path = { realmId: TENANT_REALM_ID, kid: ACME_TOKEN_KEY_ID };
    const { etag } = await keyPage(TENANT_REALM_ID, ACME_TOKEN_KEY_ID);
    const started = await post({
      action: 'start',
      operation: 'keys.retire',
      request: { path, headers: { 'if-match': etag } },
    });
    const approvalId = (started['approval'] as { approvalId: string })
      .approvalId;
    realm.decide(approvalId, 'approved');
    const done = await post({ action: 'continue', approvalId });
    expect(done).toMatchObject({
      kind: 'done',
      data: {
        retired: [{ kid: ACME_TOKEN_KEY_ID }],
        sessionRevocation: { state: 'running' },
      },
    });
    const { id } = (done['data'] as { sessionRevocation: { id: string } })
      .sessionRevocation;
    const html = await page(
      `/keys/${ACME_TOKEN_KEY_ID}?realm=${TENANT_REALM_ID}&done=retired&revocation=${id}`
    );
    expect(html).toContain(en.t('admin.realm-keys.done.retired'));
    expect(html).toContain(
      `/sessions?realm=${TENANT_REALM_ID}&amp;revocation=${id}`
    );
    expect(html).toContain('data-retirement="none"');
  });
});

describe('what a refused change means', () => {
  it('is a key that moved, a server without the keys, or the review’s own words', () => {
    expect(keyRefusalOf({ status: 412 })).toBe('moved');
    expect(keyRefusalOf({ status: 503 })).toBe('no-signer');
    expect(keyRefusalOf({ status: 409 })).toBeNull();
    expect(keyRefusalOf({ status: 403 })).toBeNull();
  });

  it('reads only a UUID as the sign-out an address names', () => {
    const id = 'F3000000-0000-4000-8000-000000000001';
    expect(revocationIdOf(new URLSearchParams({ revocation: id }))).toBe(
      id.toLowerCase()
    );
    expect(
      revocationIdOf(new URLSearchParams({ revocation: '../keys' }))
    ).toBeNull();
    expect(revocationIdOf(undefined)).toBeNull();
  });
});
