// @vitest-environment jsdom
import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import { act, type ReactNode } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';

import type { ConsoleView } from '../server/console-data';
import { createFakeRealmPolicies, type FakeRealmPolicies } from '../testing/fake-realm-policies';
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

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

/**
 * THE USER PROFILE SCREEN (#697), mounted over the fake realm's policies: a
 * field added through its form, the schema's rules checked as the admin
 * types, a value tried against the field, the preview before the save, and
 * the question before a field some account holds values of is removed.
 */

const en = translatorFor('en');
const REALM_ID = '0b9c4f6e-6c3e-4c84-9d0e-5f3b7d2a1c01';
const REALM = { id: REALM_ID, name: 'Operator', issuer: null, operator: true, sandboxOf: null };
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

const roots: Root[] = [];

afterEach(async () => {
  act(() => {
    for (const root of roots.splice(0)) root.unmount();
  });
  await act(async () => {
    await new Promise((resolve) => setTimeout(resolve, 20));
  });
  vi.unstubAllGlobals();
  document.body.innerHTML = '';
});

/** The step-up function over the fake realm's policies: a preview, then a write that runs at once. */
function stepUpOver(store: FakeRealmPolicies) {
  const posted: Record<string, unknown>[] = [];
  vi.stubGlobal(
    'fetch',
    vi.fn(async (_url: string, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
      posted.push(body);
      const request = body['request'] as { body?: unknown } | undefined;
      const answer = (value: unknown) => new Response(JSON.stringify(value), { status: 200 });
      const diff = store.diff(REALM_ID, request?.body);
      if (diff.kind === 'refused') {
        return answer({ kind: 'refused', status: diff.status, code: diff.code });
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

function mount(node: ReactNode): HTMLElement {
  const container = document.createElement('div');
  document.body.append(container);
  const root = createRoot(container);
  roots.push(root);
  act(() => {
    root.render(<I18nProvider locale="en">{node}</I18nProvider>);
  });
  return container;
}

/** The control labelled `label`. */
function control(label: string): HTMLElement {
  const found = [...document.querySelectorAll('label')].find((l) => l.textContent === label);
  const element = found === undefined ? null : document.getElementById(found.htmlFor);
  if (element === null) throw new Error(`no control labelled ${label}`);
  return element;
}

/** Type `value` into a field, as React reads a change. */
function type(element: HTMLElement, value: string) {
  const prototype =
    element instanceof HTMLTextAreaElement
      ? HTMLTextAreaElement.prototype
      : element instanceof HTMLSelectElement
        ? HTMLSelectElement.prototype
        : HTMLInputElement.prototype;
  const setter = Object.getOwnPropertyDescriptor(prototype, 'value')?.set;
  act(() => {
    setter?.call(element, value);
    element.dispatchEvent(
      new Event(element instanceof HTMLSelectElement ? 'change' : 'input', { bubbles: true })
    );
  });
}

function click(element: Element | null | undefined) {
  if (!(element instanceof HTMLElement)) throw new Error('nothing to click');
  act(() => element.click());
}

const button = (text: string) =>
  [...document.querySelectorAll('button')].find((candidate) => candidate.textContent === text);

async function settle() {
  for (let round = 0; round < 5; round += 1) {
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
  }
}

function shown(store: FakeRealmPolicies, stored: readonly string[] | null = []): ShownUserProfile {
  return {
    kind: 'shown',
    realm: REALM,
    policies: store.representation(REALM_ID),
    facts: { passkeyRelyingParty: null, botChallenge: null },
    stored,
  };
}

const newStore = () => createFakeRealmPolicies({ realmIds: [REALM_ID], securityOperations: [] });

describe('the user profile screen', () => {
  it('adds a required field through its form, previews the change, and saves it as a write', async () => {
    const store = newStore();
    // A realm from before the default display name (#1094) has no field.
    store.seed(REALM_ID, 'userProfile.fields', []);
    const posted = stepUpOver(store);
    const container = mount(<UserProfileScreen data={shown(store)} view={VIEW} />);
    expect(container.textContent).toContain(en.t('admin.user-profile.none'));

    click(button(en.t('admin.user-profile.add')));
    type(control(en.t('admin.user-profile.form.name')), 'costCenter');
    type(control(en.t('admin.user-profile.form.label')), 'Cost center');
    type(control(en.t('admin.user-profile.form.editor')), 'admin');
    click(control(en.t('admin.user-profile.form.required')));
    type(control(en.t('admin.user-profile.form.max-length')), '16');
    click(button(en.t('admin.user-profile.form.save-add')));
    expect(container.querySelector('[data-profile-field="costCenter"]')).not.toBeNull();

    click(button(en.t('admin.administration.review')));
    await settle();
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
    const change = container.querySelector('tr[data-path="userProfile.fields"]');
    expect(change?.getAttribute('data-class')).toBe('write');

    click(button(en.t('ui.diff-before-save.save')));
    await settle();
    expect(posted[1]).toMatchObject({ action: 'start', operation: 'realms.policies.update' });
    expect(store.valueOf(REALM_ID, 'userProfile.fields')).toEqual([
      expect.objectContaining({ name: 'costCenter', required: true }),
    ]);
  });

  it('shows a new realm’s own field, the person’s display name, optional (#1094)', () => {
    const container = mount(<UserProfileScreen data={shown(newStore())} view={VIEW} />);
    expect(container.textContent).not.toContain(en.t('admin.user-profile.none'));
    const fields = [...container.querySelectorAll('[data-profile-field]')];
    expect(fields.map((field) => field.getAttribute('data-profile-field'))).toEqual(['name']);
    expect(fields[0]?.textContent).toContain(en.t('admin.user-profile.optional'));
  });

  it('refuses a name the server sets a claim of, or one another field holds, before anything is sent', () => {
    const store = newStore();
    store.seed(REALM_ID, 'userProfile.fields', [DEPARTMENT]);
    mount(<UserProfileScreen data={shown(store)} view={VIEW} />);
    click(button(en.t('admin.user-profile.add')));
    type(control(en.t('admin.user-profile.form.label')), 'Mail');
    for (const name of ['email', 'emailVerified', 'authTime', 'sub']) {
      type(control(en.t('admin.user-profile.form.name')), name);
      expect(document.body.textContent, name).toContain(
        en.t('admin.user-profile.problem.reserved')
      );
      expect(button(en.t('admin.user-profile.form.save-add'))?.disabled, name).toBe(true);
    }
    type(control(en.t('admin.user-profile.form.name')), 'Department');
    expect(document.body.textContent).toContain(en.t('admin.user-profile.problem.name'));
    type(control(en.t('admin.user-profile.form.name')), 'department');
    expect(document.body.textContent).toContain(en.t('admin.user-profile.problem.duplicate'));
  });

  it('tries a value against the field as the server’s check would', () => {
    mount(<UserProfileScreen data={shown(newStore())} view={VIEW} />);
    click(button(en.t('admin.user-profile.add')));
    type(control(en.t('admin.user-profile.form.name')), 'workMail');
    type(control(en.t('admin.user-profile.form.label')), 'Work mail');
    type(control(en.t('admin.user-profile.form.format')), 'email');
    const sample = control(en.t('admin.user-profile.preview.label'));
    type(sample, 'not a mail address');
    expect(document.body.textContent).toContain(
      en.t('admin.user-profile.preview.refused', {
        reason: en.t('admin.user-profile.value.invalid-format'),
      })
    );
    type(sample, 'ada@example.com');
    expect(document.body.textContent).toContain(en.t('admin.user-profile.preview.accepted'));
  });

  it('asks before removing a field accounts hold values of, and removes one they hold none of at once', () => {
    const store = newStore();
    const nickname = {
      ...DEPARTMENT,
      name: 'nickname',
      label: 'Nickname',
      type: 'text',
      validators: [],
    };
    store.seed(REALM_ID, 'userProfile.fields', [DEPARTMENT, nickname]);
    const container = mount(<UserProfileScreen data={shown(store, ['department'])} view={VIEW} />);
    click(removeOf('Nickname'));
    expect(container.querySelector('[data-profile-field="nickname"]')).toBeNull();
    expect(document.querySelector('[role="alertdialog"]')).toBeNull();

    click(removeOf('Department'));
    const dialog = document.querySelector('[role="alertdialog"]');
    expect(dialog?.textContent).toContain(
      en.t('admin.user-profile.confirm-remove.body-stored', { field: 'department' })
    );
    expect(container.querySelector('[data-profile-field="department"]')).not.toBeNull();
  });

  it('asks before removing a field saved since the page loaded, which the console never asked about', async () => {
    const store = newStore();
    stepUpOver(store);
    mount(<UserProfileScreen data={shown(store, [])} view={VIEW} />);
    click(button(en.t('admin.user-profile.add')));
    type(control(en.t('admin.user-profile.form.name')), 'nickname');
    type(control(en.t('admin.user-profile.form.label')), 'Nickname');
    click(button(en.t('admin.user-profile.form.save-add')));
    // Not saved yet: it holds no value, and goes at once.
    click(removeOf('Nickname'));
    expect(document.querySelector('[role="alertdialog"]')).toBeNull();

    click(button(en.t('admin.user-profile.add')));
    type(control(en.t('admin.user-profile.form.name')), 'nickname');
    type(control(en.t('admin.user-profile.form.label')), 'Nickname');
    click(button(en.t('admin.user-profile.form.save-add')));
    click(button(en.t('admin.administration.review')));
    await settle();
    click(button(en.t('ui.diff-before-save.save')));
    await settle();
    // Saved: values written under the name before, by a field removed earlier, may show again.
    click(removeOf('Nickname'));
    expect(document.querySelector('[role="alertdialog"]')?.textContent).toContain(
      en.t('admin.user-profile.confirm-remove.body-unknown', { field: 'nickname' })
    );
  });

  it('holds the list and Review while a field’s form is open', () => {
    const store = newStore();
    const nickname = {
      ...DEPARTMENT,
      name: 'nickname',
      label: 'Nickname',
      type: 'text',
      validators: [],
    };
    store.seed(REALM_ID, 'userProfile.fields', [DEPARTMENT, nickname]);
    mount(<UserProfileScreen data={shown(store)} view={VIEW} />);
    click(removeOf('Nickname'));
    const edit = [...document.querySelectorAll('button')].find(
      (candidate) =>
        candidate.getAttribute('aria-label') ===
        en.t('admin.user-profile.edit-label', { field: 'Department' })
    );
    click(edit);
    expect(removeOf('Department').hasAttribute('disabled')).toBe(true);
    expect(edit?.hasAttribute('disabled')).toBe(true);
    expect(button(en.t('admin.administration.review'))?.disabled).toBe(true);
    click(button(en.t('admin.user-profile.form.cancel')));
    expect(removeOf('Department').hasAttribute('disabled')).toBe(false);
    expect(button(en.t('admin.administration.review'))?.disabled).toBe(false);
  });

  it('asks before removing any saved field when the console could not tell which hold values', () => {
    const store = newStore();
    store.seed(REALM_ID, 'userProfile.fields', [DEPARTMENT]);
    mount(<UserProfileScreen data={shown(store, null)} view={VIEW} />);
    click(removeOf('Department'));
    expect(document.querySelector('[role="alertdialog"]')?.textContent).toContain(
      en.t('admin.user-profile.confirm-remove.body-unknown', { field: 'department' })
    );
  });
});

/** A field's remove button, found by its accessible name. */
function removeOf(label: string): HTMLElement {
  const name = en.t('admin.user-profile.remove-label', { field: label });
  const found = [...document.querySelectorAll('button')].find(
    (candidate) => candidate.getAttribute('aria-label') === name
  );
  if (found === undefined) throw new Error(`no remove button for ${label}`);
  return found;
}

describe('a field’s form', () => {
  it('describes the field it was filled from', () => {
    expect(fieldOf(draftOf(DEPARTMENT))).toEqual(DEPARTMENT);
    expect(fieldOf({ ...EMPTY_DRAFT, name: ' nickname ', label: 'Nickname' })).toEqual({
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
    expect(loose.validators).toEqual([{ kind: 'length', min: Number.NaN, max: 255 }]);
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
    expect(profileChangeOf(profile, { ...drafts, nickname: 'Bob' })).toEqual({});
    expect(profileChangeOf(profile, { department: ' ' })).toEqual({ department: null });
    expect(profileChangeOf(profile, { department: 'ops' })).toEqual({ department: 'ops' });
  });

  it('hold a changed value to the server’s check', () => {
    expect(profileChangeProblems(profile, { department: 'sales' }).get('department')).toBe(
      'not_allowed'
    );
    expect(profileChangeProblems(profile, { department: 'ops' }).size).toBe(0);
    const required: AccountProfileField[] = [{ ...department, required: true }];
    expect(profileChangeProblems(required, { department: null }).get('department')).toBe(
      'required'
    );
  });
});
