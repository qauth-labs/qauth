import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import { csrfValue } from './server/csrf';
import { OPERATOR_REALM_ID } from './testing/fake-operator-realm';
import { ALAN_USER_ID } from './testing/fake-users';
import { CONSOLE_ORIGIN } from './testing/render';
import { createSignedInApp, TEST_SESSION_SECRET } from './testing/signed-in';

/**
 * THE USER PROFILE SCHEMA (#697), signed in to the fake operator realm: a
 * field added on the user profile page is a write that saves at once, after
 * its preview, and the next edit form of an account shows it; an admin edits
 * a field an admin edits, and no admin operation edits one the person does;
 * a field named after a claim the server sets is refused.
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

const COST_CENTER = {
  name: 'costCenter',
  label: 'Cost center',
  help: null,
  type: 'text',
  required: true,
  editor: 'admin',
  validators: [{ kind: 'length', min: 2, max: 16 }],
} as const;

const NICKNAME = {
  name: 'nickname',
  label: 'Nickname',
  help: 'What the team calls you.',
  type: 'text',
  required: false,
  editor: 'user',
  validators: [],
} as const;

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
      body: JSON.stringify({
        csrf,
        returnTo: '/settings/user-profile',
        ...body,
      }),
    });
    return (await response.json()) as Record<string, unknown>;
  };
  const policiesRequest = (
    body: unknown,
    headers?: Record<string, string>
  ) => ({
    path: { realmId: OPERATOR_REALM_ID },
    body,
    ...(headers === undefined ? {} : { headers }),
  });
  /** The preview of a policy change, then its save at the ETag the preview read. */
  const saveFields = async (fields: readonly unknown[]) => {
    const body = { userProfile: { fields } };
    const preview = await post({
      action: 'preview',
      operation: 'realms.policies.update',
      request: policiesRequest(body),
    });
    if (preview['kind'] !== 'preview') return { preview, saved: preview };
    const { etag } = preview['preview'] as { etag: string };
    const saved = await post({
      action: 'start',
      operation: 'realms.policies.update',
      request: policiesRequest(body, { 'if-match': etag }),
    });
    return { preview, saved };
  };
  const page = async (path: string) => (await setup.browser.fetch(path)).text();
  /** The account's ETag, as its page holds it for the changes it sends. */
  const etagOf = async (userId: string) => {
    const version = new RegExp(`user-${userId}-(\\d+)`).exec(
      await page(`/users/${userId}`)
    )?.[1];
    expect(version, 'the page holds the account’s version').toBeDefined();
    return `"user-${userId}-${String(version)}"`;
  };
  /** An admin's edit of the account's profile values, at its version. */
  const editProfile = async (
    userId: string,
    profile: Record<string, string | null>
  ) =>
    post({
      action: 'start',
      operation: 'users.update',
      request: {
        path: { realmId: OPERATOR_REALM_ID, userId },
        headers: { 'if-match': await etagOf(userId) },
        body: { profile },
      },
    });
  return { ...setup, post, saveFields, page, editProfile };
}

describe('the user profile page', () => {
  it('shows the realm’s fields under its own navigation entry, none in a realm from before the display name (#1094)', async () => {
    const { page } = await signedIn();
    const html = await page('/settings/user-profile');
    expect(html).toContain(
      `<title>${escaped(en.t('admin.user-profile.title'))} · Admin console</title>`
    );
    expect(html).toContain('data-setting="userProfile.fields"');
    expect(html).toContain(escaped(en.t('admin.user-profile.none')));
    // The default, a new realm's display name, is named by its label, never shown as JSON.
    expect(html).toContain(
      escaped(en.t('ui.setting-row.default', { defaultValue: 'Name' }))
    );
    expect(html).not.toContain(escaped('"validators"'));
  });

  it('adds a required field as a write that saves at once, and the next edit form of an account shows it', async () => {
    const { saveFields, page } = await signedIn();
    const before = await page(`/users/${ALAN_USER_ID}`);
    expect(before).not.toContain('data-profile-value="costCenter"');

    const { preview, saved } = await saveFields([COST_CENTER]);
    expect(preview).toMatchObject({
      kind: 'preview',
      preview: {
        class: 'write',
        approvalRequired: false,
        changes: [
          {
            path: 'userProfile.fields',
            before: [],
            after: [COST_CENTER],
            class: 'write',
          },
        ],
      },
    });
    expect(saved).toMatchObject({ kind: 'done', status: 200 });

    const settings = await page('/settings/user-profile');
    expect(settings).toContain('data-profile-field="costCenter"');
    const form = await page(`/users/${ALAN_USER_ID}`);
    expect(form).toContain('data-profile-value="costCenter"');
    expect(form).toContain(
      escaped(
        en.t('admin.users.profile-field.required-label', {
          label: COST_CENTER.label,
        })
      )
    );
  });

  it('refuses a field named after a claim the server sets', async () => {
    const { saveFields } = await signedIn();
    for (const name of ['email', 'sub', 'authTime']) {
      const { saved } = await saveFields([{ ...NICKNAME, name }]);
      expect(saved, name).toMatchObject({ kind: 'refused', status: 422 });
    }
  });

  it('marks the fields some account holds a value of, so removing one asks first', async () => {
    const { saveFields, editProfile, page, realm } = await signedIn();
    await saveFields([COST_CENTER, NICKNAME]);
    expect(
      await editProfile(ALAN_USER_ID, { costCenter: 'R&D-7' })
    ).toMatchObject({
      kind: 'done',
    });
    const html = await page('/settings/user-profile');
    expect(html).toMatch(/data-profile-field="costCenter" data-has-values=""/);
    expect(html).not.toMatch(
      /data-profile-field="nickname" data-has-values=""/
    );
    // One account of each field: enough to tell.
    const queries = realm.requests
      .filter(
        (request) => request.method === 'GET' && /\/users\?/.test(request.url)
      )
      .map((request) => Object.fromEntries(new URL(request.url).searchParams));
    expect(queries).toContainEqual({ attribute: 'costCenter', limit: '1' });
    expect(queries).toContainEqual({ attribute: 'nickname', limit: '1' });
  });
});

describe('an account’s profile values', () => {
  it('are edited by an admin in a field an admin edits, and never in one the person edits', async () => {
    const { saveFields, editProfile, page } = await signedIn();
    await saveFields([COST_CENTER, NICKNAME]);
    expect(
      await editProfile(ALAN_USER_ID, { costCenter: 'R&D-7' })
    ).toMatchObject({
      kind: 'done',
      status: 200,
    });
    expect(await editProfile(ALAN_USER_ID, { nickname: 'Al' })).toMatchObject({
      kind: 'refused',
      status: 422,
    });
    expect(await editProfile(ALAN_USER_ID, { costCenter: null })).toMatchObject(
      {
        kind: 'refused',
        status: 422,
      }
    );
    const html = await page(`/users/${ALAN_USER_ID}`);
    expect(html).toContain('value="R&amp;D-7"');
    // The person's field is shown, with no control.
    expect(html).toContain('data-profile-value="nickname"');
    expect(html).toContain(
      escaped(en.t('admin.users.profile-field.person-edits'))
    );
  });

  it('stay when their field is removed, and show again when it is added back', async () => {
    const { saveFields, editProfile, page } = await signedIn();
    await saveFields([COST_CENTER]);
    await editProfile(ALAN_USER_ID, { costCenter: 'R&D-7' });
    await saveFields([]);
    expect(await page(`/users/${ALAN_USER_ID}`)).not.toContain(
      'data-profile-value="costCenter"'
    );
    await saveFields([COST_CENTER]);
    expect(await page(`/users/${ALAN_USER_ID}`)).toContain('value="R&amp;D-7"');
  });
});
