import type { AdminSchemas } from '@qauth-labs/admin';
import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import type { ReactNode } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render } from 'vitest-browser-react';

import type { RealmClientLimits, RealmSignIn } from '../server/clients';
import {
  ClientSignInForm,
  type SignInDraft,
  signInDraftOf,
  signInPatchOf,
  signInProblemsOf,
  useSignInPolicyText,
} from './client-sign-in';

/**
 * A CLIENT'S OWN SIGN-IN POLICY FORM (#1511): what it offers beside the
 * realm's, what it refuses before it asks the admin API anything, and the
 * patch it sends.
 */

// The components take values from the server's modules, whose import chain loads Node's crypto and
// async hooks, which a browser lacks. Nothing here signs or reads a request.
vi.mock('../server/csrf', () => ({ csrfValue: vi.fn(), isCsrfValue: vi.fn() }));
vi.mock('../server/request-context', () => ({ currentRequest: vi.fn() }));

const en = translatorFor('en');

type Policy = AdminSchemas.AdminClientSignInPolicy;

const REALM: RealmSignIn = {
  methods: ['password', 'passkey', 'upstream'],
  mfa: 'optional',
  passkeyFirst: false,
  stepUp: { freshSignInSeconds: 120 },
};

const NOTHING: Policy = {
  methods: null,
  mfa: null,
  passkeyFirst: null,
  stepUp: { freshSignInSeconds: null },
};

const draftOf = (
  changes: Partial<SignInDraft> = {},
  held: Policy | null = null
): SignInDraft => ({
  ...signInDraftOf(held),
  ...changes,
});

async function mount(node: ReactNode) {
  const { container } = await render(
    <I18nProvider locale="en">{node}</I18nProvider>
  );
  return container;
}

/** The form for a client that holds `signInPolicy`, in a realm of the policy `realm`. */
async function form(
  signInPolicy: Policy | null,
  realm: RealmSignIn | null = REALM
) {
  const onReview = vi.fn(() => true);
  const container = await mount(
    <ClientSignInForm
      client={{ signInPolicy } as AdminSchemas.AdminClient}
      limits={realm === null ? null : ({ signIn: realm } as RealmClientLimits)}
      locked={false}
      onReview={onReview}
    />
  );
  const row = (setting: string) =>
    container.querySelector(
      `[data-setting="signInPolicy.${setting}"]`
    ) as HTMLElement;
  const values = (setting: string) =>
    [...row(setting).querySelectorAll('option')].map((option) => option.value);
  const click = async (element: Element | null) => {
    if (element === null) throw new Error('nothing to click');
    await userEvent.click(element);
  };
  const choose = (setting: string, value: string) =>
    userEvent.selectOptions(
      row(setting).querySelector('select') as HTMLSelectElement,
      value
    );
  const review = () =>
    userEvent.click(
      page.getByRole('button', { name: en.t('admin.clients.review') })
    );
  return { container, onReview, row, values, click, choose, review };
}

describe('the draft of a client’s sign-in policy', () => {
  it('sends only the members it changes, one put back to the realm’s as null', () => {
    const held: Policy = {
      ...NOTHING,
      mfa: 'required',
      stepUp: { freshSignInSeconds: 60 },
    };
    expect(signInPatchOf(held, draftOf({}, held))).toEqual({});
    expect(
      signInPatchOf(held, draftOf({ mfa: '', freshSignInSeconds: '' }, held))
    ).toEqual({
      mfa: null,
      stepUp: { freshSignInSeconds: null },
    });
    expect(
      signInPatchOf(
        null,
        draftOf({
          everyMethod: false,
          methods: ['passkey'],
          passkeyFirst: 'true',
        })
      )
    ).toEqual({ methods: ['passkey'], passkeyFirst: true });
    // The order the methods were ticked in is no change.
    const two: Policy = { ...NOTHING, methods: ['password', 'passkey'] };
    expect(
      signInPatchOf(two, draftOf({ methods: ['passkey', 'password'] }, two))
    ).toEqual({});
  });

  it('finds what is looser than the realm’s, and takes what is as strict or stricter', () => {
    const strict: RealmSignIn = {
      ...REALM,
      mfa: 'required_for_admins',
      passkeyFirst: true,
    };
    expect(
      signInProblemsOf(
        draftOf({
          everyMethod: false,
          methods: ['password', 'wallet'],
          mfa: 'optional',
          passkeyFirst: 'false',
          freshSignInSeconds: '121',
        }),
        strict
      )
    ).toEqual({
      methods: { kind: 'not-allowed', methods: ['wallet'] },
      mfa: { kind: 'looser' },
      passkeyFirst: { kind: 'looser' },
      freshSignInSeconds: { kind: 'seconds', min: 60, max: 120 },
    });
    expect(
      signInProblemsOf(
        draftOf({
          everyMethod: false,
          methods: ['passkey'],
          mfa: 'required',
          passkeyFirst: 'true',
          freshSignInSeconds: '120',
        }),
        strict
      )
    ).toEqual({});
    expect(signInProblemsOf(draftOf(), strict)).toEqual({});
  });

  it('needs a method and a window in its bounds, whether or not the realm is known', () => {
    for (const realm of [REALM, null]) {
      expect(
        signInProblemsOf(draftOf({ everyMethod: false }), realm).methods
      ).toEqual({
        kind: 'choose-one',
      });
      for (const seconds of ['59', '3601', 'soon']) {
        expect(
          signInProblemsOf(draftOf({ freshSignInSeconds: seconds }), realm)
            .freshSignInSeconds?.kind,
          seconds
        ).toBe('seconds');
      }
    }
  });
});

describe('the sign-in form', () => {
  it('offers the realm’s value and nothing looser', async () => {
    const { container, row, values, click } = await form(null);
    expect(values('mfa')).toEqual([
      '',
      'optional',
      'required_for_admins',
      'required',
    ]);
    expect(values('passkeyFirst')).toEqual(['', 'true']);
    expect(row('mfa').textContent).toContain(
      en.t('admin.clients.sign-in.realm-value', {
        value: en.t('admin.sign-in.mfa.optional'),
      })
    );
    // Unticking "every method" offers the realm's methods alone.
    await click(row('methods').querySelector('input[type="checkbox"]'));
    const offered = () =>
      [...row('methods').querySelectorAll('fieldset input')].map(
        (input) => (input as HTMLInputElement).value
      );
    await expect.poll(offered).toEqual(['password', 'passkey', 'upstream']);
    expect(container.textContent).not.toContain(
      en.t('admin.sign-in.method.wallet')
    );
  });

  it('sends a stricter policy, and says when nothing changed', async () => {
    const { container, onReview, choose, review } = await form(null);
    await review();
    await expect
      .poll(() => container.textContent)
      .toContain(en.t('admin.clients.unchanged'));
    expect(onReview).not.toHaveBeenCalled();
    await choose('mfa', 'required');
    await review();
    expect(onReview).toHaveBeenCalledExactlyOnceWith({
      signInPolicy: { mfa: 'required' },
    });
  });

  it('shows a value the realm outgrew, and asks to change it before a review', async () => {
    const { onReview, row, values, choose, review } = await form({
      ...NOTHING,
      methods: ['passkey', 'wallet'],
      mfa: 'off',
    });
    expect(values('mfa')).toContain('off');
    await choose('passkeyFirst', 'true');
    await review();
    await expect
      .poll(() => row('mfa').textContent)
      .toContain(en.t('admin.clients.sign-in.problem.looser'));
    expect(onReview).not.toHaveBeenCalled();
    expect(row('methods').textContent).toContain(
      en.t('admin.clients.sign-in.problem.not-allowed', {
        methods: en.t('admin.sign-in.method.wallet'),
      })
    );
  });

  it('offers every value when the realm could not be read', async () => {
    const { row, values } = await form(null, null);
    expect(values('mfa')).toHaveLength(5);
    expect(row('stepUp.freshSignInSeconds').textContent).toContain(
      en.t('admin.clients.sign-in.fresh-unknown')
    );
  });
});

describe('a sign-in policy in a review', () => {
  it('reads as words, or as the realm’s when the client sets nothing', async () => {
    let text: ((policy: unknown) => string) | undefined;
    function Reader() {
      text = useSignInPolicyText();
      return null;
    }
    await mount(<Reader />);
    expect(text?.(null)).toBe(en.t('admin.clients.sign-in.follows'));
    expect(
      text?.({
        methods: ['password', 'passkey'],
        mfa: 'required',
        passkeyFirst: true,
        stepUp: { freshSignInSeconds: 90 },
      })
    ).toBe(
      'Methods: Password, Passkey; MFA: Required; Start: Ask for a passkey first; Fresh sign-in: 90 seconds'
    );
  });
});
