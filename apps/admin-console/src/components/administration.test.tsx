// @vitest-environment jsdom
import { I18nProvider } from '@qauth-labs/ui/i18n';
import { act } from 'react';
import { createRoot } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';

import type { StepUpResult } from '../server/step-up';
import {
  ChangeReview,
  describedChange,
  type DoneResult,
  type RefusedResult,
} from './administration';
import { publicKeysOf } from './public-keys';
import { previewOperation } from './step-up';

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

afterEach(() => {
  vi.unstubAllGlobals();
  document.body.innerHTML = '';
});

const REALM_ID = '7d1e2f3a-4b5c-4d6e-8f70-81a2b3c4d5e6';

describe('the public keys of a new service account', () => {
  const publicKey = { kty: 'OKP', crv: 'Ed25519', x: 'abc', kid: 'ci-1' };

  it('are taken when every key is public', () => {
    expect(publicKeysOf(JSON.stringify({ keys: [publicKey] }))).toEqual({ keys: [publicKey] });
  });

  it('are refused, never sent, when any key holds a private or a symmetric member', () => {
    for (const member of ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k', 'priv']) {
      expect(
        publicKeysOf(JSON.stringify({ keys: [publicKey, { ...publicKey, [member]: 'x' }] })),
        member
      ).toEqual({
        problem: 'private',
      });
    }
  });

  it('are refused when they are no key set', () => {
    expect(publicKeysOf('not json')).toEqual({ problem: 'json' });
    expect(publicKeysOf('{"keys":[]}')).toEqual({ problem: 'empty' });
    expect(publicKeysOf('{"kty":"OKP"}')).toEqual({ problem: 'empty' });
    expect(publicKeysOf('{"keys":["ci-1"]}')).toEqual({ problem: 'json' });
  });
});

describe('a change the console describes itself', () => {
  it('is a security change that needs an approval when the admin API document says so', () => {
    const change = describedChange(
      'admins.create',
      { path: { realmId: REALM_ID } },
      { 'admins.create': true },
      [
        {
          path: 'account',
          label: 'Admin account',
          before: null,
          after: 'A new account',
          direction: 'loosening',
        },
      ]
    );
    expect(change.preview).toEqual({
      class: 'security',
      approvalRequired: true,
      twoAdmin: null,
      eligibleApprovers: null,
      changes: [
        {
          path: 'account',
          before: null,
          after: 'A new account',
          direction: 'loosening',
          class: 'security',
          secret: false,
        },
      ],
    });
    expect(change.labels).toEqual({ account: 'Admin account' });
  });

  it('counts as one when the document does not list the operation: the admin API decides', () => {
    expect(
      describedChange('nothing.here', { path: { realmId: REALM_ID } }, {}, []).preview.class
    ).toBe('security');
    expect(
      describedChange(
        'adminRoles.list',
        { path: { realmId: REALM_ID } },
        { 'adminRoles.list': false },
        []
      ).preview.approvalRequired
    ).toBe(false);
  });
});

/** The review in a page, as a screen shows it. */
function mountReview(
  onDone: (result: DoneResult) => void,
  onRefused?: (result: RefusedResult) => void
) {
  const container = document.createElement('div');
  document.body.append(container);
  const root = createRoot(container);
  const change = describedChange(
    'adminGrants.delete',
    {
      path: { realmId: REALM_ID, accountId: 'a-1', grantId: 'g-1' },
      headers: { 'if-match': '*' },
    },
    { 'adminGrants.delete': true },
    [
      {
        path: 'grants',
        label: 'Roles of a-1',
        before: ['viewer on Acme'],
        after: [],
        direction: 'tightening',
      },
    ]
  );
  act(() => {
    root.render(
      <I18nProvider locale="en">
        <ChangeReview
          heading="Review: remove a role"
          change={change}
          csrf="csrf-1"
          onCancel={() => undefined}
          onDone={onDone}
          {...(onRefused === undefined ? {} : { onRefused })}
        />
      </I18nProvider>
    );
  });
  return { container, root };
}

/** The button named `name`, in the document (the dialog renders outside the page's tree). */
function button(name: string): HTMLButtonElement {
  const found = [...document.querySelectorAll('button')].find(
    (candidate) => candidate.textContent?.trim() === name
  );
  if (found === undefined) throw new Error(`no button ${name}`);
  return found;
}

function answer(...results: StepUpResult[]) {
  const queue = [...results];
  vi.stubGlobal(
    'fetch',
    vi.fn(async () => new Response(JSON.stringify(queue.shift()), { status: 200 }))
  );
}

describe('the review of a change', () => {
  it('shows the diff, runs the operation through the step-up once Continue is pressed, and reports it done once', async () => {
    const onDone = vi.fn();
    const { container, root } = mountReview(onDone);
    const row = container.querySelector('tr[data-path="grants"]');
    expect(row?.getAttribute('data-direction')).toBe('tightening');
    expect(row?.getAttribute('data-class')).toBe('security');
    expect(row?.textContent).toContain('Roles of a-1');
    expect(row?.textContent).toContain('viewer on Acme');

    act(() => button('Save changes').click());
    expect(document.querySelector('[role="dialog"]')).not.toBeNull();
    expect(vi.isMockFunction(globalThis.fetch)).toBe(false);

    answer({ kind: 'done', status: 204, data: undefined });
    await act(async () => button('Continue to approval').click());
    const [url, init] = vi.mocked(fetch).mock.calls[0] ?? [];
    expect(url).toBe('/actions/step-up');
    expect(JSON.parse(String(init?.body))).toMatchObject({
      action: 'start',
      operation: 'adminGrants.delete',
      csrf: 'csrf-1',
      request: {
        path: { realmId: REALM_ID, accountId: 'a-1', grantId: 'g-1' },
        headers: { 'if-match': '*' },
      },
    });
    expect(onDone).toHaveBeenCalledTimes(1);
    expect(onDone).toHaveBeenCalledWith({ kind: 'done', status: 204 });
    act(() => root.unmount());
  });

  it('keeps Back disabled while the change waits for its approval, with the approval page under the diff, and reports it done once approved', async () => {
    const onDone = vi.fn();
    const { container, root } = mountReview(onDone);
    act(() => button('Save changes').click());
    let approve: (result: StepUpResult) => void = () => undefined;
    const approval = {
      approvalId: 'ap-1',
      approvalUrl: 'https://operator.example/approvals/ap-1',
      twoAdmin: 'recommended' as const,
      approvalsRequired: 1,
      eligibleApprovers: 1,
      title: null,
      expiresAt: '2026-12-16T10:05:00Z',
    };
    vi.stubGlobal(
      'fetch',
      vi
        .fn()
        .mockResolvedValueOnce(
          new Response(JSON.stringify({ kind: 'approval', approval }), { status: 200 })
        )
        .mockReturnValueOnce(
          new Promise<Response>((resolve) => {
            approve = (result) => resolve(new Response(JSON.stringify(result), { status: 200 }));
          })
        )
    );
    await act(async () => button('Continue to approval').click());
    // The change can still run: going back would drop its answer.
    expect(button('Back to editing').disabled).toBe(true);
    const link = [...container.querySelectorAll('a')].find(
      (anchor) => anchor.textContent === 'Open the approval page'
    );
    expect(link?.getAttribute('href')).toBe(approval.approvalUrl);
    expect(onDone).not.toHaveBeenCalled();

    await act(async () => approve({ kind: 'done', status: 204, data: undefined }));
    expect(onDone).toHaveBeenCalledTimes(1);
    expect(button('Back to editing').disabled).toBe(false);
    act(() => root.unmount());
  });

  it('keeps a refused operation on the page, and reports nothing done', async () => {
    const onDone = vi.fn();
    const { container, root } = mountReview(onDone);
    act(() => button('Save changes').click());
    answer({ kind: 'refused', status: 409, code: 'admin_has_grants' });
    await act(async () => button('Continue to approval').click());
    expect(onDone).not.toHaveBeenCalled();
    expect(container.textContent).toContain('admin_has_grants');
    act(() => root.unmount());
  });

  it('tells the page of a refusal once, with its status', async () => {
    const onDone = vi.fn();
    const onRefused = vi.fn();
    const { root } = mountReview(onDone, onRefused);
    act(() => button('Save changes').click());
    answer({ kind: 'refused', status: 412, code: 'precondition_failed' });
    await act(async () => button('Continue to approval').click());
    expect(onDone).not.toHaveBeenCalled();
    expect(onRefused).toHaveBeenCalledTimes(1);
    expect(onRefused).toHaveBeenCalledWith({
      kind: 'refused',
      status: 412,
      code: 'precondition_failed',
    });
    act(() => root.unmount());
  });
});

describe('the preview of a security operation', () => {
  it('asks the step-up function for it, and reads a console that stopped answering as no preview', async () => {
    answer({ kind: 'refused', status: 422, code: 'invalid_policy' });
    const request = { path: { realmId: REALM_ID }, body: { admin: { workloadIssuers: [] } } };
    expect(
      await previewOperation(
        { operation: 'realms.policies.update', request },
        { csrf: 'csrf-1', returnTo: '/service-accounts' }
      )
    ).toEqual({ kind: 'refused', status: 422, code: 'invalid_policy' });
    const [, init] = vi.mocked(fetch).mock.calls[0] ?? [];
    expect(JSON.parse(String(init?.body))).toEqual({
      csrf: 'csrf-1',
      returnTo: '/service-accounts',
      action: 'preview',
      operation: 'realms.policies.update',
      request,
    });
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new TypeError('Failed to fetch');
      })
    );
    expect(
      await previewOperation(
        { operation: 'realms.policies.update', request },
        { csrf: 'csrf-1', returnTo: '/service-accounts' }
      )
    ).toBeUndefined();
  });
});
