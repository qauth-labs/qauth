import { I18nProvider } from '@qauth-labs/ui/i18n';
import { describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import type { StepUpResult } from '../server/step-up';
import {
  ChangeReview,
  describedChange,
  type DoneResult,
  type RefusedResult,
} from './administration';
import { publicKeysOf } from './public-keys';
import { previewOperation } from './step-up';

const REALM_ID = '7d1e2f3a-4b5c-4d6e-8f70-81a2b3c4d5e6';

describe('the public keys of a new service account', () => {
  const publicKey = { kty: 'OKP', crv: 'Ed25519', x: 'abc', kid: 'ci-1' };

  it('are taken when every key is public', () => {
    expect(publicKeysOf(JSON.stringify({ keys: [publicKey] }))).toEqual({
      keys: [publicKey],
    });
  });

  it('are refused, never sent, when any key holds a private or a symmetric member', () => {
    for (const member of [
      'd',
      'p',
      'q',
      'dp',
      'dq',
      'qi',
      'oth',
      'k',
      'priv',
    ]) {
      expect(
        publicKeysOf(
          JSON.stringify({ keys: [publicKey, { ...publicKey, [member]: 'x' }] })
        ),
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
      describedChange('nothing.here', { path: { realmId: REALM_ID } }, {}, [])
        .preview.class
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
async function mountReview(
  onDone: (result: DoneResult) => void,
  onRefused?: (result: RefusedResult) => void
) {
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
  const { container } = await render(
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
  return container;
}

const button = (name: string) => page.getByRole('button', { name });
/** Back is on the page behind the step-up dialog while that is open, hidden from assistive tech. */
const back = page.getByRole('button', {
  name: 'Back to editing',
  includeHidden: true,
});

function answer(...results: StepUpResult[]) {
  const queue = [...results];
  vi.stubGlobal(
    'fetch',
    vi.fn(
      async () => new Response(JSON.stringify(queue.shift()), { status: 200 })
    )
  );
}

describe('the review of a change', () => {
  it('shows the diff, runs the operation through the step-up once Continue is pressed, and reports it done once', async () => {
    const onDone = vi.fn();
    const container = await mountReview(onDone);
    const row = container.querySelector('tr[data-path="grants"]');
    expect(row?.getAttribute('data-direction')).toBe('tightening');
    expect(row?.getAttribute('data-class')).toBe('security');
    expect(row?.textContent).toContain('Roles of a-1');
    expect(row?.textContent).toContain('viewer on Acme');

    await userEvent.click(button('Save changes'));
    await expect.element(page.getByRole('dialog')).toBeVisible();
    expect(vi.isMockFunction(globalThis.fetch)).toBe(false);

    answer({ kind: 'done', status: 204, data: undefined });
    await userEvent.click(button('Continue to approval'));
    await vi.waitFor(() => expect(onDone).toHaveBeenCalled());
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
  });

  it('keeps Back disabled while the change waits for its approval, with the approval page under the diff, and reports it done once approved', async () => {
    const onDone = vi.fn();
    const container = await mountReview(onDone);
    await userEvent.click(button('Save changes'));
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
          new Response(JSON.stringify({ kind: 'approval', approval }), {
            status: 200,
          })
        )
        .mockReturnValueOnce(
          new Promise<Response>((resolve) => {
            approve = (result) =>
              resolve(new Response(JSON.stringify(result), { status: 200 }));
          })
        )
    );
    await userEvent.click(button('Continue to approval'));
    // The change can still run: going back would drop its answer.
    await expect.element(back).toBeDisabled();
    const link = () =>
      [...container.querySelectorAll('a')].find(
        (anchor) => anchor.textContent === 'Open the approval page'
      );
    await expect
      .poll(() => link()?.getAttribute('href'))
      .toBe(approval.approvalUrl);
    expect(onDone).not.toHaveBeenCalled();

    approve({ kind: 'done', status: 204, data: undefined });
    await vi.waitFor(() => expect(onDone).toHaveBeenCalledTimes(1));
    await expect.element(back).toBeEnabled();
  });

  it('keeps a refused operation on the page, and reports nothing done', async () => {
    const onDone = vi.fn();
    const container = await mountReview(onDone);
    await userEvent.click(button('Save changes'));
    answer({ kind: 'refused', status: 409, code: 'admin_has_grants' });
    await userEvent.click(button('Continue to approval'));
    await expect
      .poll(() => container.textContent)
      .toContain('admin_has_grants');
    expect(onDone).not.toHaveBeenCalled();
  });

  it('tells the page of a refusal once, with its status', async () => {
    const onDone = vi.fn();
    const onRefused = vi.fn();
    await mountReview(onDone, onRefused);
    await userEvent.click(button('Save changes'));
    answer({ kind: 'refused', status: 412, code: 'precondition_failed' });
    await userEvent.click(button('Continue to approval'));
    await vi.waitFor(() => expect(onRefused).toHaveBeenCalled());
    expect(onDone).not.toHaveBeenCalled();
    expect(onRefused).toHaveBeenCalledTimes(1);
    expect(onRefused).toHaveBeenCalledWith({
      kind: 'refused',
      status: 412,
      code: 'precondition_failed',
    });
  });
});

describe('the preview of a security operation', () => {
  it('asks the step-up function for it, and reads a console that stopped answering as no preview', async () => {
    answer({ kind: 'refused', status: 422, code: 'invalid_policy' });
    const request = {
      path: { realmId: REALM_ID },
      body: { admin: { workloadIssuers: [] } },
    };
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
