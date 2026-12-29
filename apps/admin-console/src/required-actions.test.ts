import { translatorFor } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';

import { csrfValue } from './server/csrf';
import { jobIdOf } from './server/roles-groups';
import { userTabOf } from './server/users';
import {
  ADMIN_SUBJECT,
  OPERATOR_REALM_ID,
  TENANT_REALM_ID,
} from './testing/fake-operator-realm';
import {
  AUDITORS_GROUP_ID,
  EVERYONE_GROUP_ID,
  SUPPORT_COMPLETED_JOB_ID,
  SUPPORT_GROUP_ID,
  SUPPORT_RUNNING_JOB_ID,
} from './testing/fake-roles-groups';
import {
  ALAN_USER_ID,
  ANNIE_USER_ID,
  GRACE_USER_ID,
  SERVICE_ACCOUNT_USER_ID,
} from './testing/fake-users';
import { CONSOLE_ORIGIN } from './testing/render';
import { createSignedInApp, TEST_SESSION_SECRET } from './testing/signed-in';

/**
 * REQUIRED ACTIONS (#700), signed in to the fake operator realm: the Required
 * actions tab of an account's page, which lists what the account's next
 * sign-in asks of the person and who asked for each, requires another and
 * clears one an admin asked for; and a group's page, which requires an action
 * of every member as a job and shows the job's progress. Each change is a
 * write the admin API answers at once, through the console's step-up
 * function, with no approval.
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
      body: JSON.stringify({ csrf, returnTo: '/users', ...body }),
    });
    return (await response.json()) as Record<string, unknown>;
  };
  /** Start a write: it runs at once, and files no approval. */
  const write = async (operation: string, request: Record<string, unknown>) => {
    const asked = setup.realm.approvals().length;
    const answer = await post({ action: 'start', operation, request });
    expect(setup.realm.approvals(), operation).toHaveLength(asked);
    return answer;
  };
  /** Start a security operation, approve it as the approval page would, and run it. */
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
  /** The account's Required actions tab. */
  const tab = (realmId: string, userId: string) =>
    page(
      `/users/${userId}?${realmId === OPERATOR_REALM_ID ? '' : `realm=${realmId}&`}tab=required-actions`
    );
  return { ...setup, post, write, runApproved, page, tab };
}

describe('the Required actions tab', () => {
  it('is the tab ?tab=required-actions names, after the credentials tab', async () => {
    expect(
      userTabOf(new URL('https://console.example/users/x?tab=required-actions'))
    ).toBe('required-actions');
    const { tab } = await signedIn();
    const html = await tab(OPERATOR_REALM_ID, GRACE_USER_ID);
    const at = (name: string) =>
      html.indexOf(`<a href="/users/${GRACE_USER_ID}?tab=${name}"`);
    expect(at('credentials')).toBeGreaterThan(0);
    expect(at('required-actions')).toBeGreaterThan(at('credentials'));
    expect(at('sessions')).toBeGreaterThan(at('required-actions'));
    expect(html).toContain(
      `<a href="/users/${GRACE_USER_ID}?tab=required-actions" aria-current="page"`
    );
  });

  it('lists what the account owes, who asked for each and when, oldest first', async () => {
    const { tab } = await signedIn();
    const html = await tab(OPERATOR_REALM_ID, GRACE_USER_ID);
    const reported = html.indexOf('data-required-action="update_password"');
    const asked = html.indexOf('data-required-action="setup_passkey"');
    expect(reported).toBeGreaterThan(0);
    expect(asked).toBeGreaterThan(reported);
    expect(html).toContain(
      escaped(en.t('admin.users.required-actions.help.setup-passkey'))
    );
    // The person's own report: only a new password clears it, and nothing here offers to.
    expect(html).toContain(
      escaped(
        en.t('admin.users.required-actions.asked.report', {
          time: 'November 23, 2026 at 8:15 AM',
        })
      )
    );
    expect(html).toMatch(
      /data-required-action="update_password"(?:(?!<\/li>).)*data-reported=""(?:(?!<\/li>).)*<\/li>/s
    );
    expect(html).not.toMatch(
      /data-required-action="update_password"(?:(?!<\/li>).)*<button/s
    );
    // The signed-in admin asked for the passkey: "you", and a button that clears it.
    expect(html).toContain(
      en.t('admin.users.required-actions.asked.you', {
        time: 'November 24, 2026 at 10:00 AM',
      })
    );
    expect(html).toContain(
      `aria-label="${en.t('admin.users.required-actions.clear-label', {
        action: en.t('admin.users.required-actions.action.setup-passkey'),
      })}"`
    );
    // The form offers only what the account does not owe yet.
    expect(html).toContain('<option value="setup_mfa"');
    expect(html).not.toContain('<option value="setup_passkey"');
    expect(html).not.toContain('<option value="update_password"');
    expect(html).toContain('<option value="complete_profile"');
    expect(html).toContain(
      escaped(en.t('admin.users.required-actions.help.complete-profile'))
    );
  });

  it('names a service account that asked by its client ID', async () => {
    const { tab } = await signedIn();
    expect(await tab(TENANT_REALM_ID, ANNIE_USER_ID)).toContain(
      en.t('admin.users.required-actions.asked.client', {
        clientId: 'acme-provisioner',
        time: 'November 25, 2026 at 9:00 AM',
      })
    );
  });

  it('says an account that owes nothing owes nothing, and offers each action', async () => {
    const { tab } = await signedIn();
    const html = await tab(OPERATOR_REALM_ID, ALAN_USER_ID);
    expect(html).toContain(escaped(en.t('admin.users.required-actions.none')));
    for (const action of [
      'update_password',
      'setup_mfa',
      'setup_passkey',
      'complete_profile',
    ]) {
      expect(html, action).toContain(`<option value="${action}"`);
    }
  });

  it('offers nothing to require of a service account’s account', async () => {
    const { tab } = await signedIn();
    const html = await tab(OPERATOR_REALM_ID, SERVICE_ACCOUNT_USER_ID);
    expect(html).toContain(escaped(en.t('admin.users.required-actions.none')));
    expect(html).not.toContain(
      en.t('admin.users.required-actions.add.heading')
    );
    expect(html).not.toContain('<option value="setup_mfa"');
  });

  it('says what the change before the page load did', async () => {
    const { page } = await signedIn();
    for (const done of [
      'required-action-added',
      'required-action-owed',
      'required-action-cleared',
    ] as const) {
      const html = await page(
        `/users/${GRACE_USER_ID}?tab=required-actions&done=${done}`
      );
      expect(html, done).toContain(escaped(en.t(`admin.users.done.${done}`)));
    }
  });

  it('requires an action at once, a write, and keeps the first request of one owed already', async () => {
    const { write, tab } = await signedIn();
    const path = { realmId: OPERATOR_REALM_ID, userId: ALAN_USER_ID };
    expect(
      await write('users.requiredActions.add', {
        path,
        body: { action: 'setup_mfa' },
      })
    ).toMatchObject({
      kind: 'done',
      status: 200,
      data: {
        action: 'setup_mfa',
        source: 'admin',
        requestedBy: { type: 'user', userId: ADMIN_SUBJECT },
        userId: ALAN_USER_ID,
        changed: true,
      },
    });
    const html = await tab(OPERATOR_REALM_ID, ALAN_USER_ID);
    expect(html).toContain('data-required-action="setup_mfa"');
    expect(html).not.toContain('<option value="setup_mfa"');
    // Asked again: nothing changes, and the first request stands.
    expect(
      await write('users.requiredActions.add', {
        path,
        body: { action: 'setup_mfa' },
      })
    ).toMatchObject({ kind: 'done', status: 200, data: { changed: false } });
  });

  it('refuses profile completion where the person edits no field, an admin’s account and a service account’s', async () => {
    const { write } = await signedIn();
    expect(
      await write('users.requiredActions.add', {
        path: { realmId: OPERATOR_REALM_ID, userId: ALAN_USER_ID },
        body: { action: 'complete_profile' },
      })
    ).toMatchObject({
      kind: 'refused',
      status: 409,
      code: 'profile_schema_missing',
    });
    expect(
      await write('users.requiredActions.add', {
        path: { realmId: OPERATOR_REALM_ID, userId: ADMIN_SUBJECT },
        body: { action: 'setup_mfa' },
      })
    ).toMatchObject({
      kind: 'refused',
      status: 409,
      code: 'administrator_required_actions',
    });
    expect(
      await write('users.requiredActions.add', {
        path: { realmId: OPERATOR_REALM_ID, userId: SERVICE_ACCOUNT_USER_ID },
        body: { action: 'setup_mfa' },
      })
    ).toMatchObject({ kind: 'refused', status: 409, code: 'service_account' });
  });

  it('requires profile completion in a realm whose schema has a field the person edits (#1506)', async () => {
    const { write } = await signedIn();
    expect(
      await write('users.requiredActions.add', {
        path: { realmId: TENANT_REALM_ID, userId: ANNIE_USER_ID },
        body: { action: 'complete_profile' },
      })
    ).toMatchObject({
      kind: 'done',
      status: 200,
      data: { action: 'complete_profile', source: 'admin', changed: true },
    });
  });

  it('clears an action an admin asked for, a write, and never one the person reported', async () => {
    const { write, tab } = await signedIn();
    const path = { realmId: OPERATOR_REALM_ID, userId: GRACE_USER_ID };
    expect(
      await write('users.requiredActions.delete', {
        path: { ...path, action: 'setup_passkey' },
      })
    ).toMatchObject({ kind: 'done', status: 204 });
    const html = await tab(OPERATOR_REALM_ID, GRACE_USER_ID);
    expect(html).not.toContain('data-required-action="setup_passkey"');
    expect(html).toContain('data-required-action="update_password"');
    // Cleared already: not found.
    expect(
      await write('users.requiredActions.delete', {
        path: { ...path, action: 'setup_passkey' },
      })
    ).toMatchObject({ kind: 'refused', status: 404 });
    // Only a new password clears what the person reported.
    expect(
      await write('users.requiredActions.delete', {
        path: { ...path, action: 'update_password' },
      })
    ).toMatchObject({
      kind: 'refused',
      status: 409,
      code: 'required_action_reported',
    });
  });
});

describe('a group’s required actions', () => {
  it('offers each action to require of every member', async () => {
    const { page } = await signedIn();
    const html = await page(`/groups/${SUPPORT_GROUP_ID}`);
    expect(html).toContain(en.t('admin.groups.required-actions.heading'));
    for (const action of [
      'update_password',
      'setup_mfa',
      'setup_passkey',
      'complete_profile',
    ]) {
      expect(html, action).toContain(`<option value="${action}"`);
    }
    // No job is named: none is shown.
    expect(html).not.toContain('data-job=');
  });

  it('shows the job ?job= names, as read once, with a link that reads it again', async () => {
    expect(
      jobIdOf(
        new URLSearchParams(`job=${SUPPORT_RUNNING_JOB_ID.toUpperCase()}`)
      )
    ).toBe(SUPPORT_RUNNING_JOB_ID);
    expect(jobIdOf(new URLSearchParams('job=not-a-job'))).toBeNull();
    const { page } = await signedIn();
    const running = await page(
      `/groups/${SUPPORT_GROUP_ID}?job=${SUPPORT_RUNNING_JOB_ID}`
    );
    expect(running).toContain(`data-job="${SUPPORT_RUNNING_JOB_ID}"`);
    expect(running).toContain('data-job-state="running"');
    expect(running).toContain(
      escaped(en.t('admin.groups.job.state.running-body'))
    );
    expect(running).toContain(
      en.t('admin.users.required-actions.action.setup-mfa')
    );
    expect(running).toContain(
      `href="/groups/${SUPPORT_GROUP_ID}?job=${SUPPORT_RUNNING_JOB_ID}"`
    );
    expect(running).toContain(en.t('admin.groups.job.read-again'));
    expect(running).toContain(en.t('admin.groups.job.not-finished'));

    const completed = await page(
      `/groups/${SUPPORT_GROUP_ID}?job=${SUPPORT_COMPLETED_JOB_ID}`
    );
    expect(completed).toContain('data-job-state="completed"');
    expect(completed).toContain(
      en.t('admin.users.required-actions.asked.client', {
        clientId: 'ci-deployer',
        time: 'November 25, 2026 at 2:00 PM',
      })
    );
  });

  it('says another group’s job is not found, and shows the rest of the page', async () => {
    const { page } = await signedIn();
    const html = await page(
      `/groups/${EVERYONE_GROUP_ID}?job=${SUPPORT_RUNNING_JOB_ID}`
    );
    expect(html).toContain(en.t('admin.groups.job.not-found'));
    expect(html).not.toContain(`data-job="${SUPPORT_RUNNING_JOB_ID}"`);
    expect(html).toContain(en.t('admin.groups.required-actions.heading'));
  });

  it('requires an action of every member as a job, a write, skipping service accounts and admins', async () => {
    const { write, runApproved, page, tab } = await signedIn();
    const group = { realmId: OPERATOR_REALM_ID, groupId: SUPPORT_GROUP_ID };
    // Alan, the service account's account and the admin's own join Grace in the group.
    for (const userId of [
      ALAN_USER_ID,
      SERVICE_ACCOUNT_USER_ID,
      ADMIN_SUBJECT,
    ]) {
      expect(
        await runApproved('groups.members.add', {
          path: { ...group, userId },
          headers: { 'if-match': '*' },
        }),
        userId
      ).toMatchObject({ kind: 'done' });
    }
    const started = await write('groups.requiredActionJobs.create', {
      path: group,
      body: { action: 'setup_passkey' },
    });
    expect(started).toMatchObject({
      kind: 'done',
      status: 202,
      data: {
        groupId: SUPPORT_GROUP_ID,
        action: 'setup_passkey',
        state: 'completed',
        requestedBy: { type: 'user', userId: ADMIN_SUBJECT },
        total: 4,
        processed: 4,
        // Alan; Grace owed it already; the service account's account and the admin's are skipped.
        added: 1,
        alreadyPending: 1,
        skipped: 2,
      },
    });
    const jobId = (started['data'] as { id: string }).id;
    const html = await page(
      `/groups/${SUPPORT_GROUP_ID}?job=${jobId}&done=job-started`
    );
    expect(html).toContain(escaped(en.t('admin.groups.done.job-started')));
    expect(html).toContain(`data-job="${jobId}"`);
    expect(html).toContain('data-job-state="completed"');
    expect(await tab(OPERATOR_REALM_ID, ALAN_USER_ID)).toContain(
      'data-required-action="setup_passkey"'
    );
  });

  it('answers the job that runs already for the same action, and starts none', async () => {
    const { write } = await signedIn();
    expect(
      await write('groups.requiredActionJobs.create', {
        path: { realmId: OPERATOR_REALM_ID, groupId: SUPPORT_GROUP_ID },
        body: { action: 'setup_mfa' },
      })
    ).toMatchObject({
      kind: 'done',
      status: 202,
      data: { id: SUPPORT_RUNNING_JOB_ID, state: 'running' },
    });
  });

  it('refuses profile completion where the person edits no field, and another realm’s group', async () => {
    const { write } = await signedIn();
    expect(
      await write('groups.requiredActionJobs.create', {
        path: { realmId: OPERATOR_REALM_ID, groupId: SUPPORT_GROUP_ID },
        body: { action: 'complete_profile' },
      })
    ).toMatchObject({
      kind: 'refused',
      status: 409,
      code: 'profile_schema_missing',
    });
    expect(
      await write('groups.requiredActionJobs.create', {
        path: { realmId: OPERATOR_REALM_ID, groupId: AUDITORS_GROUP_ID },
        body: { action: 'setup_mfa' },
      })
    ).toMatchObject({ kind: 'refused', status: 404 });
  });
});
