import { I18nProvider, translatorFor } from '@qauth-labs/ui/i18n';
import type { ReactNode } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { page, userEvent } from 'vitest/browser';
import { render, renderHook } from 'vitest-browser-react';

import type { RefusedResult } from './administration';
import {
  HostForm,
  issuerFaultOf,
  issuerHostOf,
  type RealmDraft,
  RealmForm,
  type RealmRefusal,
  useHostRefusal,
  useRealmRefusal,
} from './realms';

/**
 * THE REALM FORMS (#1505): what each sends, what it refuses before it asks the
 * admin API anything, and where the admin API's refusal shows: on the field.
 */

const en = translatorFor('en');

function Providers({ children }: { readonly children: ReactNode }) {
  return <I18nProvider locale="en">{children}</I18nProvider>;
}

const mount = (node: ReactNode) => render(node, { wrapper: Providers });

/** What a hook answers, read in a component. */
async function read<T>(hook: () => T): Promise<T> {
  const { result } = await renderHook(hook, { wrapper: Providers });
  return result.current;
}

/** The field labelled `label`. */
const field = (label: string) => page.getByRole('textbox', { name: label });

/** What describes the field: its error and its help. */
const describedBy = (input: Element) =>
  (input.getAttribute('aria-describedby') ?? '')
    .split(' ')
    .map((id) => document.getElementById(id)?.textContent ?? '');

/** The field's first description: its error, when it has one. */
const firstDescription = (label: string) => () =>
  describedBy(field(label).element())[0];

const review = page.getByRole('button', {
  name: en.t('admin.administration.review'),
});

const refused = (
  status: number,
  code: string,
  issues?: RefusedResult['issues']
): RefusedResult => ({
  kind: 'refused',
  status,
  code,
  ...(issues === undefined ? {} : { issues }),
});

const NAME = en.t('admin.realms.field.name');
const ISSUER = en.t('admin.realms.field.issuer');
const HOST = en.t('admin.realms.field.endpoint-host');

describe('an issuer', () => {
  it('is https and a host name alone; plain http is for localhost', () => {
    for (const issuer of [
      'https://auth.example.com',
      'https://auth.example.com:8443',
      'https://münchen.example',
      'http://localhost:3000',
      'http://acme.localhost:3000',
    ]) {
      expect(issuerFaultOf(issuer), issuer).toBeUndefined();
    }
    const faults: Record<string, string> = {
      '': 'required',
      'auth.example.com': 'not-a-url',
      'https://': 'not-a-url',
      'https:auth.example.com': 'not-a-url',
      'https:/auth.example.com': 'not-a-url',
      'https://auth.exa mple.com': 'not-a-url',
      'http://auth.example.com': 'not-https',
      'ftp://auth.example.com': 'not-https',
      'https://auth.example.com/': 'not-an-origin',
      'https://auth.example.com/realms/acme': 'not-an-origin',
      'https://auth.example.com?x=1': 'not-an-origin',
      'https://auth.example.com#x': 'not-an-origin',
      'https://user:secret@auth.example.com': 'not-an-origin',
      'https://*.example.com': 'wildcard',
      'https://192.0.2.10': 'ip-address',
      'https://[2001:db8::1]': 'ip-address',
    };
    for (const [issuer, fault] of Object.entries(faults)) {
      expect(issuerFaultOf(issuer), issuer).toBe(fault);
    }
  });

  it('gives its host as the realm will hold it', () => {
    expect(issuerHostOf('https://Auth.Example.com:8443')).toBe(
      'auth.example.com'
    );
    expect(issuerHostOf('auth.example.com')).toBeNull();
  });
});

describe('the form of a new realm', () => {
  const form = (
    onReview: (draft: RealmDraft) => void,
    refusal: RealmRefusal = { problems: {} },
    initial: RealmDraft = { name: '', issuer: '' }
  ) =>
    mount(
      <RealmForm
        heading="New realm"
        body="Body"
        initial={initial}
        problems={refusal.problems}
        notice={refusal.notice}
        locked={false}
        onReview={onReview}
      />
    );

  it('says what is permanent and what is the operator’s before anything is saved', async () => {
    const { container } = await form(vi.fn());
    expect(container.textContent).toContain(
      en.t('admin.realms.before.permanent')
    );
    expect(container.textContent).toContain(
      en.t('admin.realms.before.dns-tls')
    );
  });

  it('names what is missing or wrong on its field, and asks for no review', async () => {
    const onReview = vi.fn();
    await form(onReview);
    // Enter submits from a field and leaves the focus there: where it goes next is the form's doing.
    const submit = () => userEvent.keyboard('{Enter}');
    await userEvent.click(review);
    await expect.element(field(NAME)).toHaveAttribute('aria-invalid', 'true');
    await expect
      .poll(firstDescription(NAME))
      .toBe(en.t('admin.realms.name.required'));
    await expect
      .poll(firstDescription(ISSUER))
      .toBe(en.t('admin.realms.issuer.required'));
    await expect.element(field(NAME)).toHaveFocus();

    await userEvent.fill(field(NAME), 'Initech');
    // The error goes with the value it was found in, and the focus stays where the admin types,
    // though the issuer is still in error.
    await expect
      .element(field(NAME))
      .not.toHaveAttribute('aria-invalid', 'true');
    await expect.element(field(ISSUER)).toHaveAttribute('aria-invalid', 'true');
    await expect.element(field(NAME)).toHaveFocus();
    // The same error again takes the focus back to its field.
    await submit();
    await expect.element(field(ISSUER)).toHaveFocus();
    expect(firstDescription(ISSUER)()).toBe(
      en.t('admin.realms.issuer.required')
    );
    await userEvent.click(field(NAME));
    await expect.element(field(NAME)).toHaveFocus();
    await submit();
    await expect.element(field(ISSUER)).toHaveFocus();

    await userEvent.fill(field(ISSUER), 'https://*.initech.example');
    await submit();
    await expect
      .poll(firstDescription(ISSUER))
      .toBe(en.t('admin.realms.issuer.wildcard'));
    await expect.element(field(ISSUER)).toHaveFocus();
    expect(onReview).not.toHaveBeenCalled();
  });

  it('hands the name and the issuer to the review, without spaces around them', async () => {
    const onReview = vi.fn();
    await form(onReview);
    await userEvent.fill(field(NAME), ' Initech ');
    await userEvent.fill(field(ISSUER), ' https://initech.example ');
    await userEvent.click(review);
    expect(onReview).toHaveBeenCalledExactlyOnceWith({
      name: 'Initech',
      issuer: 'https://initech.example',
    });
  });

  it('comes back from a refusal with what was typed, and the reason on the field', async () => {
    const draft = { name: 'Initech', issuer: 'https://initech.example' };
    const refusalOf = await read(() =>
      useRealmRefusal({ realms: [] }, 'a conflict')
    );
    const reason = 'Realm host is not a bare host';
    const refusal = refusalOf(
      refused(422, 'unprocessable_content', [
        { pointer: '/issuer', message: reason },
      ]),
      draft
    );
    await form(vi.fn(), refusal, draft);
    const issuer = field(ISSUER);
    await expect.element(issuer).toHaveValue(draft.issuer);
    await expect.element(issuer).toHaveAttribute('aria-invalid', 'true');
    expect(firstDescription(ISSUER)()).toBe(reason);
    await expect.element(issuer).toHaveFocus();
  });
});

describe('the admin API’s refusal of a new realm', () => {
  const draft = { name: 'Acme', issuer: 'https://acme-2.example' };
  const acme = {
    id: 'a',
    name: 'Acme',
    issuer: 'https://acme.example',
    operator: false,
    sandboxOf: null,
  };

  it('is told on the name when a realm the admin sees has it, else on the issuer', async () => {
    const taken = refused(409, 'already_exists');
    const withAcme = await read(() => useRealmRefusal({ realms: [acme] }, 'x'));
    expect(withAcme(taken, draft)).toEqual({
      problems: { name: en.t('admin.realms.name.taken') },
    });
    const withNone = await read(() => useRealmRefusal({ realms: [] }, 'x'));
    expect(withNone(taken, draft)).toEqual({
      problems: { issuer: en.t('admin.realms.issuer.taken') },
    });
  });

  it('is a notice when the realm’s state refuses it, and stays in the review otherwise', async () => {
    const refusalOf = await read(() =>
      useRealmRefusal({ realms: [acme] }, 'split first')
    );
    expect(refusalOf(refused(409, 'conflict'), draft)).toEqual({
      problems: {},
      notice: 'split first',
    });
    expect(
      refusalOf(refused(503, 'service_unavailable'), draft)
    ).toBeUndefined();
    expect(refusalOf(refused(403, 'forbidden'), draft)).toBeUndefined();
    expect(
      refusalOf(refused(422, 'unprocessable_content'), draft)
    ).toBeUndefined();
  });
});

describe('the form of an endpoint host', () => {
  it('asks for a host, then hands it over without spaces around it', async () => {
    const onReview = vi.fn();
    await mount(
      <HostForm
        initial=""
        problem={undefined}
        locked={false}
        onReview={onReview}
      />
    );
    await userEvent.click(review);
    await expect
      .poll(firstDescription(HOST))
      .toBe(en.t('admin.realms.host.required'));
    await userEvent.fill(field(HOST), ' auth.internal ');
    await userEvent.click(review);
    expect(onReview).toHaveBeenCalledExactlyOnceWith('auth.internal');
  });

  it('shows the admin API’s reason on the field: a wildcard, or a host a realm has', async () => {
    const reasonOf = await read(() => useHostRefusal());
    const wildcard = 'Realm host is a wildcard; a realm owns exact hosts only';
    expect(
      reasonOf(
        refused(422, 'unprocessable_content', [
          { pointer: '/host', message: wildcard },
        ])
      )
    ).toBe(wildcard);
    expect(reasonOf(refused(422, 'unprocessable_content'))).toBe(
      en.t('admin.realms.host.refused')
    );
    expect(reasonOf(refused(400, 'invalid_request'))).toBe(
      en.t('admin.realms.host.refused')
    );
    // Not the host's fault: the review says it.
    expect(reasonOf(refused(409, 'conflict'))).toBeUndefined();
    expect(reasonOf(refused(403, 'forbidden'))).toBeUndefined();

    const taken = reasonOf(refused(409, 'already_exists'));
    expect(taken).toBe(en.t('admin.realms.host.taken'));
    await mount(
      <HostForm
        initial="acme.example"
        problem={taken}
        locked={false}
        onReview={vi.fn()}
      />
    );
    const host = field(HOST);
    await expect.element(host).toHaveValue('acme.example');
    await expect.element(host).toHaveAttribute('aria-invalid', 'true');
    expect(firstDescription(HOST)()).toBe(taken);
    await expect.element(host).toHaveFocus();
  });
});
