import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import type { ReactNode } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import type { ConsoleView } from '../server/console-data';
import {
  createFakeRealmPolicies,
  type FakeRealmPolicies,
} from '../testing/fake-realm-policies';
import {
  draftOf,
  EMPTY_DRAFT,
  fieldOf,
  type ShownUserProfile,
  UserProfileScreen,
} from './user-profile-settings';
import {
  type AccountProfileField,
  profileChangeOf,
  profileChangeProblems,
  profileDraftsOf,
} from './user-profile-values';

/**
 * THE USER PROFILE SCREEN (#697), mounted over the fake realm's policies: a
 * field added through its form, the schema's rules checked as the admin
 * types, a value tried against the field, the preview before the save, and
 * the question before a field some account holds values of is removed.
 */

const en = translatorFor('en');
const REALM_ID = '0b9c4f6e-6c3e-4c84-9d0e-5f3b7d2a1c01';
const REALM = {
  id: REALM_ID,
  name: 'Operator',
  issuer: null,
  operator: true,
  sandboxOf: null,
};
const VIEW: ConsoleView = {
  displayName: 'Ada Operator',
  subject: 'a-1',
  csrf: 'csrf-1',
  realm: REALM,
  operator: true,
  realms: [REALM],
  selected: REALM,
};

const DEPARTMENT = {
  name: 'department',
  label: 'Department',
  help: null,
  type: 'choice',
  required: false,
  editor: 'admin',
  validators: [
    {
      kind: 'options',
      options: [
        { value: 'eng', label: 'Engineering' },
        { value: 'ops', label: 'Operations' },
      ],
    },
  ],
} as const;

/** The step-up function over the fake realm's policies: a preview, then a write that runs at once. */
function stepUpOver(store: FakeRealmPolicies) {
  const posted: Record<string, unknown>[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (_url: string, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
      posted.push(body);
      const request = body['request'] as { body?: unknown } | undefined;
      const answer = (value: unknown) =>
        new Response(JSON.stringify(value), { status: 200 });
      const diff = store.diff(REALM_ID, request?.body);
      if (diff.kind === 'refused') {
        return answer({
          kind: 'refused',
          status: diff.status,
          code: diff.code,
        });
      }
      if (body['action'] === 'preview') {
        return answer({
          kind: 'preview',
          preview: {
            etag: '"realm-1"',
            class: diff.class,
            effects: [],
            permissions: [],
            scopes: [],
            approvalRequired: false,
            twoAdmin: null,
            eligibleApprovers: null,
            changes: diff.changes,
          },
        });
      }
      diff.apply();
      return answer({
        kind: 'done',
        status: 200,
        data: { id: REALM_ID, policies: store.representation(REALM_ID) },
      });
    })
  );
  return posted;
}

async function mount(node: ReactNode): Promise<HTMLElement> {
  const { container } = await render(
    <I18nProvider locale="en">{node}</I18nProvider>
  );
  return container;
}

/** The control labelled `label`. */
const control = (label: string) => page.getByLabelText(label, { exact: true });
const fill = (label: string, value: string) =>
  userEvent.fill(control(label), value);
const choose = (label: string, value: string) =>
  userEvent.selectOptions(control(label), value);
const button = (name: string) => page.getByRole('button', { name });
const press = (name: string) => userEvent.click(button(name));
/** A field's remove button, found by its accessible name. */
const removeOf = (label: string) =>
  button(en.t('admin.user-profile.remove-label', { field: label }));
const alertdialog = page.getByRole('alertdialog');
const text = () => document.body.textContent;

function shown(
  store: FakeRealmPolicies,
  stored: readonly string[] | null = []
): ShownUserProfile {
  return {
    kind: 'shown',
    realm: REALM,
    policies: store.representation(REALM_ID),
    facts: { passkeyRelyingParty: null, botChallenge: null },
    stored,
  };
}

const newStore = () =>
  createFakeRealmPolicies({ realmIds: [REALM_ID], securityOperations: [] });

describe('the user profile screen', () => {
  it('adds a required field through its form, previews the change, and saves it as a write', async () => {
    const store = newStore();
    // A realm from before the default display name (#1094) has no field.
    store.seed(REALM_ID, 'userProfile.fields', []);
    const posted = stepUpOver(store);
    const container = await mount(
      <UserProfileScreen data={shown(store)} view={VIEW} />
    );
    expect(container.textContent).toContain(en.t('admin.user-profile.none'));

    await press(en.t('admin.user-profile.add'));
    await fill(en.t('admin.user-profile.form.name'), 'costCenter');
    await fill(en.t('admin.user-profile.form.label'), 'Cost center');
    await choose(en.t('admin.user-profile.form.editor'), 'admin');
    await userEvent.click(control(en.t('admin.user-profile.form.required')));
    await fill(en.t('admin.user-profile.form.max-length'), '16');
    await press(en.t('admin.user-profile.form.save-add'));
    await expect
      .poll(() => container.querySelector('[data-profile-field="costCenter"]'))
      .not.toBeNull();

    await press(en.t('admin.administration.review'));
    const change = () =>
      container.querySelector('tr[data-path="userProfile.fields"]');
    await expect.poll(change).not.toBeNull();
    expect(posted[0]).toMatchObject({
      action: 'preview',
      request: {
        body: {
          userProfile: {
            fields: [
              {
                name: 'costCenter',
                label: 'Cost center',
                help: null,
                type: 'text',
                required: true,
                editor: 'admin',
                validators: [{ kind: 'length', min: 0, max: 16 }],
              },
            ],
          },
        },
      },
    });
    expect(change()?.getAttribute('data-class')).toBe('write');

    await press(en.t('ui.diff-before-save.save'));
    await expect.poll(text).toContain(en.t('admin.realm-settings.saved'));
    expect(posted[1]).toMatchObject({
      action: 'start',
      operation: 'realms.policies.update',
    });
    expect(store.valueOf(REALM_ID, 'userProfile.fields')).toEqual([
      expect.objectContaining({ name: 'costCenter', required: true }),
    ]);
  });

  it('shows a new realm’s own field, the person’s display name, optional (#1094)', async () => {
    const container = await mount(
      <UserProfileScreen data={shown(newStore())} view={VIEW} />
    );
    expect(container.textContent).not.toContain(
      en.t('admin.user-profile.none')
    );
    const fields = [...container.querySelectorAll('[data-profile-field]')];
    expect(
      fields.map((field) => field.getAttribute('data-profile-field'))
    ).toEqual(['name']);
    expect(fields[0]?.textContent).toContain(
      en.t('admin.user-profile.optional')
    );
  });

  it('refuses a name the server sets a claim of, or one another field holds, before anything is sent', async () => {
    const store = newStore();
    store.seed(REALM_ID, 'userProfile.fields', [DEPARTMENT]);
    await mount(<UserProfileScreen data={shown(store)} view={VIEW} />);
    await press(en.t('admin.user-profile.add'));
    await fill(en.t('admin.user-profile.form.label'), 'Mail');
    for (const name of ['email', 'emailVerified', 'authTime', 'sub']) {
      await fill(en.t('admin.user-profile.form.name'), name);
      await expect
        .poll(text, { message: name })
        .toContain(en.t('admin.user-profile.problem.reserved'));
      await expect
        .element(button(en.t('admin.user-profile.form.save-add')), {
          message: name,
        })
        .toBeDisabled();
    }
    await fill(en.t('admin.user-profile.form.name'), 'Department');
    await expect.poll(text).toContain(en.t('admin.user-profile.problem.name'));
    await fill(en.t('admin.user-profile.form.name'), 'department');
    await expect
      .poll(text)
      .toContain(en.t('admin.user-profile.problem.duplicate'));
  });

  it('tries a value against the field as the server’s check would', async () => {
    await mount(<UserProfileScreen data={shown(newStore())} view={VIEW} />);
    await press(en.t('admin.user-profile.add'));
    await fill(en.t('admin.user-profile.form.name'), 'workMail');
    await fill(en.t('admin.user-profile.form.label'), 'Work mail');
    await choose(en.t('admin.user-profile.form.format'), 'email');
    await fill(en.t('admin.user-profile.preview.label'), 'not a mail address');
    await expect.poll(text).toContain(
      en.t('admin.user-profile.preview.refused', {
        reason: en.t('admin.user-profile.value.invalid-format'),
      })
    );
    await fill(en.t('admin.user-profile.preview.label'), 'ada@example.com');
    await expect
      .poll(text)
      .toContain(en.t('admin.user-profile.preview.accepted'));
  });

  it('asks before removing a field accounts hold values of, and removes one they hold none of at once', async () => {
    const store = newStore();
    const nickname = {
      ...DEPARTMENT,
      name: 'nickname',
      label: 'Nickname',
      type: 'text',
      validators: [],
    };
    store.seed(REALM_ID, 'userProfile.fields', [DEPARTMENT, nickname]);
    const container = await mount(
      <UserProfileScreen data={shown(store, ['department'])} view={VIEW} />
    );
    await userEvent.click(removeOf('Nickname'));
    await expect
      .poll(() => container.querySelector('[data-profile-field="nickname"]'))
      .toBeNull();
    await expect.element(alertdialog).not.toBeInTheDocument();

    await userEvent.click(removeOf('Department'));
    await expect.element(alertdialog).toMatchTextContent(
      en.t('admin.user-profile.confirm-remove.body-stored', {
        field: 'department',
      })
    );
    expect(
      container.querySelector('[data-profile-field="department"]')
    ).not.toBeNull();
  });

  it('asks before removing a field saved since the page loaded, which the console never asked about', async () => {
    const store = newStore();
    stepUpOver(store);
    await mount(<UserProfileScreen data={shown(store, [])} view={VIEW} />);
    await press(en.t('admin.user-profile.add'));
    await fill(en.t('admin.user-profile.form.name'), 'nickname');
    await fill(en.t('admin.user-profile.form.label'), 'Nickname');
    await press(en.t('admin.user-profile.form.save-add'));
    // Not saved yet: it holds no value, and goes at once.
    await userEvent.click(removeOf('Nickname'));
    await expect.element(removeOf('Nickname')).not.toBeInTheDocument();
    await expect.element(alertdialog).not.toBeInTheDocument();

    await press(en.t('admin.user-profile.add'));
    await fill(en.t('admin.user-profile.form.name'), 'nickname');
    await fill(en.t('admin.user-profile.form.label'), 'Nickname');
    await press(en.t('admin.user-profile.form.save-add'));
    await press(en.t('admin.administration.review'));
    await press(en.t('ui.diff-before-save.save'));
    await expect.poll(text).toContain(en.t('admin.realm-settings.saved'));
    // Saved: values written under the name before, by a field removed earlier, may show again.
    await userEvent.click(removeOf('Nickname'));
    await expect.element(alertdialog).toMatchTextContent(
      en.t('admin.user-profile.confirm-remove.body-unknown', {
        field: 'nickname',
      })
    );
  });

  it('holds the list and Review while a field’s form is open', async () => {
    const store = newStore();
    const nickname = {
      ...DEPARTMENT,
      name: 'nickname',
      label: 'Nickname',
      type: 'text',
      validators: [],
    };
    store.seed(REALM_ID, 'userProfile.fields', [DEPARTMENT, nickname]);
    await mount(<UserProfileScreen data={shown(store)} view={VIEW} />);
    await userEvent.click(removeOf('Nickname'));
    const edit = button(
      en.t('admin.user-profile.edit-label', { field: 'Department' })
    );
    const review = button(en.t('admin.administration.review'));
    await userEvent.click(edit);
    await expect.element(removeOf('Department')).toBeDisabled();
    await expect.element(edit).toBeDisabled();
    await expect.element(review).toBeDisabled();
    await press(en.t('admin.user-profile.form.cancel'));
    await expect.element(removeOf('Department')).toBeEnabled();
    await expect.element(review).toBeEnabled();
  });

  it('asks before removing any saved field when the console could not tell which hold values', async () => {
    const store = newStore();
    store.seed(REALM_ID, 'userProfile.fields', [DEPARTMENT]);
    await mount(<UserProfileScreen data={shown(store, null)} view={VIEW} />);
    await userEvent.click(removeOf('Department'));
    await expect.element(alertdialog).toMatchTextContent(
      en.t('admin.user-profile.confirm-remove.body-unknown', {
        field: 'department',
      })
    );
  });
});

describe('a field’s form', () => {
  it('describes the field it was filled from', () => {
    expect(fieldOf(draftOf(DEPARTMENT))).toEqual(DEPARTMENT);
    expect(
      fieldOf({ ...EMPTY_DRAFT, name: ' nickname ', label: 'Nickname' })
    ).toEqual({
      name: 'nickname',
      label: 'Nickname',
      help: null,
      type: 'text',
      required: false,
      editor: 'user',
      validators: [],
    });
    // A bound that is not a whole number is kept as one the schema's rules refuse.
    const loose = fieldOf({ ...EMPTY_DRAFT, minLength: 'two' });
    expect(loose.validators).toEqual([
      { kind: 'length', min: Number.NaN, max: 255 },
    ]);
  });
});

describe('an account’s profile values on its page', () => {
  const department: AccountProfileField = {
    name: 'department',
    label: 'Department',
    help: null,
    type: 'choice',
    required: false,
    editor: 'admin',
    validators: [
      {
        kind: 'options',
        options: [
          { value: 'eng', label: 'Engineering' },
          { value: 'ops', label: 'Operations' },
        ],
      },
    ],
    value: 'eng',
    source: 'admin_reported',
  };
  const profile: AccountProfileField[] = [
    department,
    {
      name: 'nickname',
      label: 'Nickname',
      help: null,
      type: 'text',
      required: false,
      editor: 'user',
      validators: [],
      value: 'Al',
      source: 'self_reported',
    },
  ];

  it('change only the fields an admin edits, and only those whose value moved', () => {
    const drafts = profileDraftsOf(profile);
    expect(drafts).toEqual({ department: 'eng' });
    expect(profileChangeOf(profile, drafts)).toEqual({});
    expect(profileChangeOf(profile, { ...drafts, nickname: 'Bob' })).toEqual(
      {}
    );
    expect(profileChangeOf(profile, { department: ' ' })).toEqual({
      department: null,
    });
    expect(profileChangeOf(profile, { department: 'ops' })).toEqual({
      department: 'ops',
    });
  });

  it('hold a changed value to the server’s check', () => {
    expect(
      profileChangeProblems(profile, { department: 'sales' }).get('department')
    ).toBe('not_allowed');
    expect(profileChangeProblems(profile, { department: 'ops' }).size).toBe(0);
    const required: AccountProfileField[] = [{ ...department, required: true }];
    expect(
      profileChangeProblems(required, { department: null }).get('department')
    ).toBe('required');
  });
});
